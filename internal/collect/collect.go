// Package collect copies what a scan needs off a running appliance: one shell script, run
// over ssh, whose output is a tar. Nothing is installed or written there.
package collect

import (
	"archive/tar"
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"
)

// Script is what runs on the appliance.
//
//go:embed collect.sh
var Script string

// Options say where to collect from and what to take.
type Options struct {
	Target   string   // user@host, or a name from the ssh configuration
	SSH      []string // options for ssh, such as -p 2222 or -J jump
	Sudo     bool     // run the script with sudo, which must not ask for a password
	Paths    []string // more directories to search
	MaxBytes int64
	Stderr   io.Writer
}

// ErrTooLarge says that the appliance sent more than MaxBytes.
var ErrTooLarge = errors.New("the appliance sent more than --max-bytes allows")

// Args are ssh's arguments for o.
func Args(o Options) ([]string, error) {
	if o.Target == "" || strings.HasPrefix(o.Target, "-") || strings.ContainsAny(o.Target, " \t\r\n") {
		return nil, fmt.Errorf("%q is not a host to connect to", o.Target)
	}
	remote := "sh -s --"
	if o.Sudo {
		remote = "sudo -n " + remote
	}
	for _, p := range o.Paths {
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\r\n\x00") {
			return nil, fmt.Errorf("--path %q: give an absolute path", p)
		}
		remote += " '" + strings.ReplaceAll(p, "'", `'\''`) + "'"
	}
	// -T: a terminal would change the bytes. No forwarding of the caller's keys or screen.
	args := append([]string{"-T", "-a", "-x"}, o.SSH...)
	return append(args, "--", o.Target, remote), nil
}

// Run writes the appliance's tar to out and returns how many files it holds.
func Run(ctx context.Context, o Options, out *os.File) (int, error) {
	args, err := Args(o)
	if err != nil {
		return 0, err
	}
	bin, err := exec.LookPath("ssh")
	if err != nil {
		return 0, errors.New("there is no ssh on PATH; `xenolith-scan collect --script` prints what to run on the appliance by hand")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin, cmd.Stderr = strings.NewReader(Script), plain{o.Stderr}
	cmd.WaitDelay = 5 * time.Second // a connection that ssh keeps for later holds its stderr open
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	var in io.Reader = pipe
	if o.MaxBytes > 0 {
		in = io.LimitReader(pipe, o.MaxBytes+1)
	}
	n, copyErr := io.Copy(out, in)
	tooLarge := o.MaxBytes > 0 && n > o.MaxBytes
	if tooLarge || copyErr != nil {
		cancel()
	}
	runErr := cmd.Wait()
	if errors.Is(runErr, exec.ErrWaitDelay) { // ssh itself ended well
		runErr = nil
	}
	switch {
	case tooLarge:
		return 0, ErrTooLarge
	case copyErr != nil:
		return 0, copyErr
	case runErr != nil:
		return 0, fmt.Errorf("ssh: %w", runErr)
	}
	return Check(out)
}

// Check reads the tar through: a connection that broke off, or a login message in front
// of it, must not pass for an appliance with few programs.
func Check(f *os.File) (int, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	files, end, names := 0, int64(0), map[string]bool{}
	for r := tar.NewReader(f); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err == nil && (h.Typeflag == tar.TypeGNUSparse || sparse(h.PAXRecords)) {
			// The script's tar writes none, and one can claim to be larger than anything.
			return files, fmt.Errorf("what the appliance sent has a sparse file, %q", h.Name)
		}
		if err == nil {
			_, err = io.Copy(io.Discard, r)
		}
		if err != nil {
			return files, fmt.Errorf("what the appliance sent is not a whole tar: %w", err)
		}
		if end, err = f.Seek(0, io.SeekCurrent); err != nil {
			return files, err
		}
		if h.Typeflag == tar.TypeReg {
			names[h.Name] = true // a file can be in two of the places that were searched
		}
	}
	files = len(names)
	if files == 0 {
		return 0, errors.New("the appliance sent no files")
	}
	// Two empty blocks end a tar. Go's reader takes a file that just stops for a whole one.
	mark := make([]byte, 1024)
	if _, err := f.ReadAt(mark, (end+511)/512*512); err != nil || !bytes.Equal(mark, make([]byte, 1024)) {
		return files, errors.New("the tar has no end: the connection broke off")
	}
	return files, nil
}

func sparse(records map[string]string) bool {
	for k := range records {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return true
		}
	}
	return false
}

// plain passes on what the appliance says without the control characters that would steer the terminal.
type plain struct{ w io.Writer }

func (p plain) Write(b []byte) (int, error) {
	clean := bytes.Map(func(r rune) rune {
		if r == '\r' {
			return -1
		}
		if r != '\n' && r != '\t' && unicode.IsControl(r) {
			return '?'
		}
		return r
	}, b)
	if _, err := p.w.Write(clean); err != nil {
		return 0, err
	}
	return len(b), nil
}
