package collect

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestArgs(t *testing.T) {
	got, err := Args(Options{Target: "root@fw", SSH: []string{"-o", "Port=2222"}, Sudo: true, Paths: []string{"/data/it's; rm -rf x"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `-T -a -x -o Port=2222 -- root@fw sudo -n sh -s -- '/data/it'\''s; rm -rf x'`; strings.Join(got, " ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
	for _, o := range []Options{{}, {Target: "-oProxyCommand=x"}, {Target: "a b"}, {Target: "fw", Paths: []string{"data"}}, {Target: "fw", Paths: []string{"/a\nb"}}} {
		if _, err := Args(o); err == nil {
			t.Errorf("%+v was accepted", o)
		}
	}
}

func sample(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	body := bytes.Repeat([]byte("x"), 3000)
	_ = w.WriteHeader(&tar.Header{Name: "usr/bin/a", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = w.Write(body)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// run collects from a stand-in for ssh that sends what is in reply and ends with code.
func run(t *testing.T, reply []byte, code string, limit int64) (int, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "reply"), reply, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\ncat > '"+dir+"/script'\ncat '"+dir+"/reply'\nexit "+code+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	out, err := os.Create(filepath.Join(dir, "out.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	n, err := Run(t.Context(), Options{Target: "fw", MaxBytes: limit, Stderr: io.Discard}, out)
	if b, _ := os.ReadFile(filepath.Join(dir, "script")); string(b) != Script {
		t.Error("the appliance didn't get the script")
	}
	return n, err
}

func TestRun(t *testing.T) {
	whole := sample(t)
	if n, err := run(t, whole, "0", 1<<20); n != 1 || err != nil {
		t.Errorf("a whole tar: %d %v", n, err)
	}
	if _, err := run(t, whole, "0", 2000); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
	for name, c := range map[string]struct {
		reply []byte
		code  string
	}{
		"broken off in a file":   {whole[:2000], "0"},
		"broken off at the end":  {whole[:len(whole)-1024], "0"},
		"a greeting in front":    {append([]byte("Welcome to ACME\n"), whole...), "0"},
		"nothing":                {nil, "0"},
		"no files":               {make([]byte, 1024), "0"},
		"ssh says it went wrong": {whole, "255"},
	} {
		if _, err := run(t, c.reply, c.code, 1<<20); err == nil {
			t.Errorf("%s: passed for a whole collection", name)
		}
	}
}

var changes = regexp.MustCompile(`(?:^|[\s;|&({])(?:rm|mv|cp|ln|dd|tee|chmod|chown|mkdir|touch|mktemp|curl|wget|nc|eval|kill|service|systemctl|-delete|-exec\w*|-fprint\w*)(?:\s|$)`)

// What the script may do on somebody's appliance: no redirection into a file there, and no program that changes one.
func TestScriptOnlyReads(t *testing.T) {
	for i, line := range strings.Split(Script, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		bare := strings.NewReplacer("2>/dev/null", "", ">/dev/null 2>&1", "", ">&2", "").Replace(line)
		if strings.Contains(bare, ">") {
			t.Errorf("line %d writes somewhere: %s", i+1, line)
		}
		if w := changes.FindString(bare); w != "" {
			t.Errorf("line %d has %q: %s", i+1, w, line)
		}
	}
}
