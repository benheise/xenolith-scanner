package detect

import "testing"

func TestSplitImageRef(t *testing.T) {
	for ref, want := range map[string][2]string{
		"docker:nginx:1.29":              {"docker", "nginx:1.29"},
		"registry:ghcr.io/a/b@sha256:00": {"registry", "ghcr.io/a/b@sha256:00"},
		"oci-archive:/tmp/a.tar":         {"oci-archive", "/tmp/a.tar"},
		"firmware.bin":                   {"", "firmware.bin"},
		`C:\firmware.bin`:                {"", `C:\firmware.bin`},
		"docker:":                        {"", "docker:"},
	} {
		if from, name := SplitImageRef(ref); from != want[0] || name != want[1] {
			t.Errorf("%s: %q %q", ref, from, name)
		}
	}
}
