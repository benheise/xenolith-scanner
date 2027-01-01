package unpack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Hosts without 7-Zip, innoextract or unblob can run them from a container image that
// BuildHelperImage makes on the spot with Docker or Podman. A helper that is used that way
// has the "path" inImage + its name. The image is built by the person who scans and is
// published nowhere, and a scan never pulls or builds one: that would be network use
// nobody asked for.

const inImage = "image:"

// What the image has, by the names of helperNames.
var imageTools = map[string]string{"7z": "7z", "innoextract": "innoextract", "unblob": "unblob"}

//go:embed helperimage/Containerfile helperimage/requirements.txt
var imageFiles embed.FS

// HelperImageTag names the image after what it is built from, so a newer scanner doesn't use an older one's.
func HelperImageTag() string {
	h := sha256.New()
	for _, n := range []string{"Containerfile", "requirements.txt"} {
		b, _ := imageFiles.ReadFile("helperimage/" + n)
		h.Write(b)
	}
	return "localhost/xenolith-scan-helpers:" + hex.EncodeToString(h.Sum(nil))[:12]
}

// InImage says whether a helper's path means the one in the image.
func InImage(p string) bool { return strings.HasPrefix(p, inImage) }

var errNoRuntime = errors.New("neither Docker nor Podman is installed and running")

// containerRuntime is the first of docker and podman that answers.
var containerRuntime = sync.OnceValue(func() string {
	for _, name := range []string{"docker", "podman"} {
		bin, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = exec.CommandContext(ctx, bin, "ps", "-q").Run() // fails when the daemon isn't there or may not be used
		cancel()
		if err == nil {
			return bin
		}
	}
	return ""
})

// HelperImage gives the container program and the image, or why there is none.
func HelperImage() (bin, tag string, err error) {
	bin, tag = containerRuntime(), HelperImageTag()
	if bin == "" {
		return "", "", errNoRuntime
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, bin, "image", "inspect", tag).Run() != nil {
		return "", "", fmt.Errorf("the image %s is not there; `xenolith-scan helpers build` makes it", tag)
	}
	return bin, tag, nil
}

// findInImage fills in the helpers that are missing, if the image has been built.
func findInImage(found map[string]string) {
	missing := false
	for name := range imageTools {
		missing = missing || found[name] == ""
	}
	if !missing {
		return
	}
	if _, _, err := HelperImage(); err != nil {
		return
	}
	for name, tool := range imageTools {
		if found[name] == "" {
			found[name] = inImage + tool
		}
	}
}

// containerCommand runs a helper in the image: no network, no capabilities, a read-only
// root, the input read-only and only workdir writable. Host paths mean nothing in there
// (least of all Windows ones), so inputs and workdir get fixed places and the arguments
// that name them are rewritten.
func containerCommand(ctx context.Context, workdir string, ro []string, tool string, args ...string) *exec.Cmd {
	bin, tag := containerRuntime(), HelperImageTag()
	id := make([]byte, 6)
	_, _ = rand.Read(id)
	name := "xenolith-scan-" + hex.EncodeToString(id)
	full := []string{"run", "--rm", "--name", name, "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--security-opt", "label=disable", "--pids-limit", "512", "--tmpfs", "/tmp:rw,nosuid,nodev,size=2g", "--env", "HOME=/tmp"}
	full = append(full, containerUser(bin, workdir, ro)...)
	// The longest path first: the input can lie inside workdir.
	type place struct{ host, inside string }
	var places []place
	for i, p := range ro {
		places = append(places, place{p, path.Join("/in", fmt.Sprint(i), filepath.Base(p))})
		full = append(full, "--mount", mount(p, places[i].inside)+",readonly")
	}
	if workdir != "" {
		places = append(places, place{workdir, "/out"})
		full = append(full, "--mount", mount(workdir, "/out"), "--workdir", "/out")
	}
	full = append(full, tag, tool)
	for _, a := range args {
		for _, p := range places {
			if rest, ok := strings.CutSuffix(a, p.host); ok && (rest == "" || strings.HasPrefix(rest, "-")) {
				a = rest + p.inside
				break
			}
		}
		full = append(full, a)
	}
	cmd := exec.CommandContext(ctx, bin, full...)
	running.Store(name, bin)
	if stopping.Load() {
		cmd.Err = errors.New("the scan is being stopped")
		running.Delete(name)
	}
	context.AfterFunc(ctx, func() { running.Delete(name) }) // every caller cancels its context when the helper has ended
	// Ending the client leaves the container running.
	cmd.Cancel = func() error {
		stop, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = exec.CommandContext(stop, bin, "kill", name).Run()
		return cmd.Process.Kill()
	}
	return cmd
}

// containerUser says whom the helper runs as: somebody who can read the input and write to
// workdir, without root where that is possible. The container has no capabilities, so root
// in it can't read what another user keeps private.
func containerUser(bin, workdir string, ro []string) []string {
	uid, gid := os.Getuid(), os.Getgid()
	if uid < 0 { // Windows: Docker Desktop's mounts are open to every user
		return nil
	}
	if uid == 0 {
		uid, gid = 65532, 65532
		for _, p := range ro {
			if st, err := os.Stat(p); err == nil && st.Mode().Perm()&0o004 == 0 {
				uid, gid = owner(st) // root's own private file leaves root
			}
		}
		if workdir != "" && os.Chown(workdir, uid, gid) != nil {
			uid, gid = 0, 0
		}
		user := []string{"--user", fmt.Sprintf("%d:%d", uid, gid)}
		if dockerUsers(bin) == "userns" {
			user = append(user, "--userns", "host")
		}
		return user
	}
	user := []string{"--user", fmt.Sprintf("%d:%d", uid, gid)} // the output belongs to whoever scans
	switch how := dockerUsers(bin); {
	case isPodman(bin):
		return append(user, "--userns", "keep-id")
	case how == "rootless":
		return []string{"--user", "0:0"} // in a rootless Docker that is the person who runs it
	case how == "userns":
		return append(user, "--userns", "host")
	}
	return user
}

// dockerUsers says whether Docker gives containers other user ids than the host's.
var dockerUsers = func(bin string) string {
	if isPodman(bin) {
		return ""
	}
	dockerUsersOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, _ := exec.CommandContext(ctx, bin, "info", "--format", "{{.SecurityOptions}}").Output()
		for _, how := range []string{"rootless", "userns"} {
			if strings.Contains(string(out), "name="+how) {
				dockerUsersFound = how
				return
			}
		}
	})
	return dockerUsersFound
}

var (
	dockerUsersOnce  sync.Once
	dockerUsersFound string
)

// running holds the containers that have been started and not been seen to end: name to program.
var running sync.Map

// StopContainers ends the helpers that run in containers, which would outlive the scanner.
// No helper starts after it. One that Docker is still creating can't be killed yet, so it asks
// again until Docker knows none of them, for ten seconds at most.
func StopContainers() {
	stopping.Store(true)
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		left := false
		running.Range(func(name, bin any) bool {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if exec.CommandContext(ctx, bin.(string), "kill", name.(string)).Run() == nil {
				running.Delete(name)
			} else {
				left = true
			}
			return true
		})
		if !left {
			return
		}
	}
}

var stopping atomic.Bool

// mount is a --mount value. It is read as CSV, so a path with a comma, a quote or a line break is quoted.
func mount(src, dst string) string {
	field := func(s string) string {
		if strings.ContainsAny(s, ",\"\r\n") {
			return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
		}
		return s
	}
	return "type=bind," + field("source="+src) + "," + field("target="+dst)
}

func isPodman(bin string) bool {
	return strings.HasPrefix(strings.TrimSuffix(strings.ToLower(filepath.Base(bin)), ".exe"), "podman")
}

// BuildHelperImage builds the image with Docker or Podman. It downloads the base image, Wolfi
// packages and Python packages. caFile holds the certificate of a proxy that opens TLS.
func BuildHelperImage(caFile string, hostNetwork bool, stdout, stderr io.Writer) (string, error) {
	bin := containerRuntime()
	if bin == "" {
		return "", errNoRuntime
	}
	var ca []byte
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			return "", err
		}
		if !bytes.Contains(b, []byte("-----BEGIN CERTIFICATE-----")) {
			return "", fmt.Errorf("%s holds no PEM certificate", caFile)
		}
		ca = append([]byte("\n"), b...)
	}
	dir, err := os.MkdirTemp("", "xenolith-helpers-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	files := map[string][]byte{"extra-ca.crt": ca}
	for _, n := range []string{"Containerfile", "requirements.txt"} {
		if files[n], err = imageFiles.ReadFile("helperimage/" + n); err != nil {
			return "", err
		}
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
			return "", err
		}
	}
	tag := HelperImageTag()
	args := []string{"build", "--file", filepath.Join(dir, "Containerfile"), "--tag", tag}
	for _, v := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if os.Getenv(v) != "" && (runtime.GOOS != "windows" || v == strings.ToUpper(v)) {
			args = append(args, "--build-arg", v) // without a value: taken from the environment, and kept off the command line
		}
	}
	if hostNetwork {
		args = append(args, "--network", "host")
	}
	cmd := exec.Command(bin, append(args, dir)...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s build: %w", filepath.Base(bin), err)
	}
	return tag, nil
}
