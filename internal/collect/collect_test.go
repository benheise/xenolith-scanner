package collect

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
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

// A tar that breaks off after a file which ends in zeros doesn't have its end for that.
func TestCheckIsNotFooledByZeros(t *testing.T) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	_ = w.WriteHeader(&tar.Header{Name: "a", Mode: 0o644, Size: 4000, Typeflag: tar.TypeReg})
	_, _ = w.Write(make([]byte, 4000))
	_ = w.Close()
	for cut, whole := range map[int]bool{0: true, 1024: false} {
		f, err := os.Create(filepath.Join(t.TempDir(), "x.tar"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write(b.Bytes()[:b.Len()-cut])
		if _, err := Check(f); (err == nil) != whole {
			t.Errorf("%d bytes short: %v", cut, err)
		}
		_ = f.Close()
	}
}

func TestCheckRefusesAFileThatClaimsToBeHuge(t *testing.T) {
	// GNU's old sparse format: 512 bytes that stand for 2^60.
	var h [512]byte
	copy(h[0:], "huge")
	copy(h[100:], "0000644\x000000000\x000000000\x0000000001000\x0000000000000\x00")
	h[156] = 'S'
	copy(h[257:], "ustar  \x00")
	copy(h[386:], "00000000000\x0000000001000\x00")
	h[483], h[487] = 0x80, 0x10 // real size, base 256
	sum := 8 * int(' ')
	for i, c := range h {
		if i < 148 || i >= 156 {
			sum += int(c)
		}
	}
	copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
	f, err := os.Create(filepath.Join(t.TempDir(), "x.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, _ = f.Write(append(h[:], make([]byte, 512+1024)...))
	if _, err := Check(f); err == nil || !strings.Contains(err.Error(), "sparse") {
		t.Errorf("%v", err)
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

var redirect = regexp.MustCompile(`[^-\s]?>{1,2}\s*[^\s;)]+`)

// writes runs a script where find, tar, head and id are the only programs there are, and lists what it
// does beside reading: a file it opens, another program, an option of find's or a use of tar that changes something.
func writes(t *testing.T, script string) (found []string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	for name, does := range map[string]string{"find": "echo /etc/hosts", "tar": "exec " + must(exec.LookPath("tar")) + ` "$@"`, "head": "read -r a; echo \"$a\"", "id": "echo 0"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!"+sh+"\necho \""+name+" $*\" >> '"+log+"'\n"+does+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(script, "\\\n", ""), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, r := range redirect.FindAllString(line, -1) {
			if !regexp.MustCompile(`^.?>\s*(?:/dev/null|&[123])$`).MatchString(r) {
				found = append(found, "opens "+r)
			}
		}
		if p := regexp.MustCompile(`(?:^|[;|&({]|\bdo |\bthen )\s*(/\S+/\S+)`).FindStringSubmatch(line); p != nil && !strings.Contains(p[1], "*") { // a pattern of a case
			found = append(found, "runs "+p[1])
		}
	}
	// A branch that the run below doesn't take, and the shell's own commands.
	if w := regexp.MustCompile(`(?m)(?:^|[;|&({]|\b(?:do|then|else)\b)[ \t]*(?:rm|mv|cp|ln|dd|kill|trap|eval|sed|tee|chmod|chown|mkdir|touch|mktemp|reboot|sort|\.)\s`).FindString(script); w != "" {
		found = append(found, "runs "+w)
	}
	if len(found) > 0 {
		return found // and don't run it
	}
	cmd := exec.Command(sh, "-s", "--", dir)
	cmd.Stdin, cmd.Env = strings.NewReader(script), []string{"PATH=" + dir}
	var said bytes.Buffer
	cmd.Stderr = &said
	if err := cmd.Run(); err != nil {
		found = append(found, "ends with "+err.Error())
	}
	for _, line := range strings.Split(said.String(), "\n") {
		if strings.Contains(line, "not found") {
			found = append(found, line)
		}
	}
	b, _ := os.ReadFile(log)
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "tar ") && line != "tar -cf - -T /dev/stdin" && line != "tar -cf /dev/null -T /dev/stdin" {
			found = append(found, line)
		}
		if strings.HasPrefix(line, "find ") && regexp.MustCompile(` -(?:delete|exec|ok|fls|fprint)`).MatchString(line) {
			found = append(found, line)
		}
	}
	return found
}

func must(s string, _ error) string { return s }

// What the script may do on somebody's appliance is read. CI compares a container's files before and after as well.
func TestScriptOnlyReads(t *testing.T) {
	if found := writes(t, Script); found != nil {
		t.Errorf("the script does more than read: %q", found)
	}
	for _, more := range []string{"rm -rf /opt", "/bin/rm -rf /opt", "echo x > /etc/motd", "echo x >>/etc/motd", "sort -o /etc/passwd /dev/null",
		"sed -i s/a/b/ /etc/hosts", "find /opt -fls /tmp/x", "find /opt -name x -delete", "tar -xf - -C /etc", "tar -cf /etc/x /bin", "reboot", "true | tee /etc/motd", "kill -9 1", "if [ x = y ]; then rm -rf /opt; fi"} {
		if writes(t, "say() { :; }\n"+more+"\n") == nil {
			t.Errorf("%q passes for reading", more)
		}
	}
}

func TestTerminalIsLeftAlone(t *testing.T) {
	var b bytes.Buffer
	if n, err := (plain{&b}).Write([]byte("a\x1b]0;x\x07\tb\n")); n != 10 || err != nil || b.String() != "a?]0;x?\tb\n" {
		t.Errorf("%d %v %q", n, err, b.String())
	}
}
