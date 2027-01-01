package unpack

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeRuntime puts a "docker" that writes down its arguments in place of the real one.
func fakeRuntime(t *testing.T, body string) (log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	dir := t.TempDir()
	bin, log := filepath.Join(dir, "docker"), filepath.Join(dir, "log")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$*\" >> '"+log+"'\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	old := containerRuntime
	containerRuntime = func() string { return bin }
	t.Cleanup(func() { containerRuntime = old })
	return log
}

func TestContainerCommand(t *testing.T) {
	fakeRuntime(t, "")
	r := &Result{Helpers: map[string]string{"bwrap": "/usr/bin/bwrap"}}
	in, work := "/tmp/work/in, one.cab", "/tmp/work"
	cmd := r.helperCommand(t.Context(), work, []string{in}, "image:7z", "x", "-o"+work, in)
	got := cmd.Args
	for _, want := range []string{"none", "--read-only", "ALL", "no-new-privileges", "never",
		`type=bind,"source=/tmp/work/in, one.cab","target=/in/0/in, one.cab",readonly`, "type=bind,source=/tmp/work,target=/out"} {
		if !slices.Contains(got, want) {
			t.Errorf("%q is missing from %q", want, got)
		}
	}
	tail := got[slices.Index(got, HelperImageTag())+1:]
	if want := []string{"7z", "x", "-o/out", "/in/0/in, one.cab"}; !slices.Equal(tail, want) {
		t.Errorf("the helper's own arguments: %q, want %q", tail, want)
	}
}

func TestHelperModes(t *testing.T) {
	t.Setenv("PATH", "") // nothing installed
	for _, c := range []struct {
		mode, body string
		want       string
	}{
		{"auto", "exit 0", "image:7z"},
		{"container", "exit 0", "image:7z"},
		{"none", "exit 0", ""},
		{"auto", "exit 1", ""}, // the image was never built
	} {
		fakeRuntime(t, c.body)
		if got := findHelpers(c.mode)["7z"]; got != c.want {
			t.Errorf("%s with %q: 7z is %q, want %q", c.mode, c.body, got, c.want)
		}
	}
}

// Ending the docker client leaves its container running, so a helper that is out of time has to be ended by name.
func TestContainerIsKilled(t *testing.T) {
	log := fakeRuntime(t, "[ \"$1\" = run ] && exec sleep 60\nexit 0\n")
	ctx, cancel := context.WithCancel(t.Context())
	cmd := containerCommand(ctx, t.TempDir(), nil, "unblob")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if b, _ := os.ReadFile(log); len(b) > 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the stand-in never started")
		}
	}
	cancel()
	_ = cmd.Wait()
	b, _ := os.ReadFile(log)
	name := cmd.Args[slices.Index(cmd.Args, "--name")+1]
	if !strings.Contains(string(b), "kill "+name) {
		t.Errorf("the container was not ended: %s", b)
	}
}

// A scan that gets a signal doesn't leave its helpers behind.
func TestStopContainers(t *testing.T) {
	log := fakeRuntime(t, "exit 0\n")
	ctx, cancel := context.WithCancel(t.Context())
	cmd := containerCommand(ctx, "", nil, "unblob")
	name := cmd.Args[slices.Index(cmd.Args, "--name")+1]
	t.Cleanup(func() { stopping.Store(false) })
	StopContainers()
	if containerCommand(ctx, "", nil, "unblob").Start() == nil {
		t.Error("a helper started while the scan was stopping")
	}
	if b, _ := os.ReadFile(log); !strings.Contains(string(b), "kill "+name) {
		t.Errorf("not stopped: %s", b)
	}
	cancel()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, still := running.Load(name); !still {
			break
		}
		if time.Now().After(end) {
			t.Fatal("a helper that ended counts as running")
		}
	}
}

// Root reads another user's private file as that user: without capabilities it couldn't.
func TestContainerUserForRoot(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("not root")
	}
	in := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(in, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		uid  int
		mode os.FileMode
		want string
	}{{1000, 0o600, "1000:1000"}, {0, 0o600, "0:0"}, {0, 0o644, "65532:65532"}} {
		if err := errors.Join(os.Chown(in, c.uid, c.uid), os.Chmod(in, c.mode)); err != nil {
			t.Fatal(err)
		}
		if got := containerUser("docker", t.TempDir(), []string{in}); got[1] != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

// TestHelperImageRuns unpacks a real archive in the real image, where it has been built.
func TestHelperImageRuns(t *testing.T) {
	if _, _, err := HelperImage(); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "a, b.txt")
	if err := os.WriteFile(in, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Result{Helpers: map[string]string{}}
	work := t.TempDir()
	if out, err := r.helperCommand(t.Context(), work, []string{in}, "image:7z", "a", filepath.Join("t.7z"), in).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	back := t.TempDir()
	if out, err := r.helperCommand(t.Context(), back, []string{filepath.Join(work, "t.7z")}, "image:7z", "x", "-o"+back, filepath.Join(work, "t.7z")).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if b, err := os.ReadFile(filepath.Join(back, "a, b.txt")); err != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, err)
	}
	for _, name := range []string{"7z", "innoextract", "unblob"} {
		if c := CheckHelper(name, inImage+name); c.Version == "" && name != "unblob" {
			t.Errorf("%s in the image: %+v", name, c)
		}
	}
	if err := r.helperCommand(t.Context(), work, nil, "image:sh", "-c", "true").Run(); err == nil {
		t.Error("the image has a shell")
	}
}
