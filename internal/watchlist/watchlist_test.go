package watchlist

import "testing"

func TestMatch(t *testing.T) {
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ group, name, version, want string }{
		{"org.jenkins-ci.main", "jenkins-core", "2.580.2", "jenkins"},
		{"org.apache.shiro", "shiro-core", "1.13.0", "shiro"},
		{"", "struts", "1.3.10", "struts1"},
		{"", "struts", "6.4.0", "struts2"},
		{"com.thoughtworks.xstream", "xstream", "1.4.21", "xstream"},
		{"", "Grafana", "13.4.0", "grafana"},
		{"org.tukaani", "xz", "1.9", ""}, // XZ for Java is not XZ Utils
		{"", "curl", "0.4.44", ""},       // the Rust crate, ruled out by its version
		{"", "curl", "8.5.0", "curl"},
		{"", "left-pad", "1.3.0", ""},
	}
	for _, c := range cases {
		if got := Match(c.group, c.name, c.version); got != c.want {
			t.Errorf("Match(%q, %q, %q) = %q, want %q", c.group, c.name, c.version, got, c.want)
		}
	}
}

// Link: a versioned fingerprint finding is matched as the census matches a submitted
// component; an unversioned one by name alone (zlib's version rule only separates the C
// library from same-named packages, which a fingerprint's evidence already rules out).
func TestLink(t *testing.T) {
	if got := Link("", "zlib", "1.2.13"); got != "zlib" {
		t.Errorf("zlib 1.2.13: %q", got)
	}
	if got := Link("", "zlib", "3.0.0"); got != "" {
		t.Errorf("zlib 3.0.0 is Ruby's gem, not the C library: %q", got)
	}
	if got := Link("", "zlib", ""); got != "zlib" {
		t.Errorf("unversioned zlib from a fingerprint: %q", got)
	}
	if got := Match("", "zlib", ""); got != "" {
		t.Errorf("Match keeps the census's version rule for named components: %q", got)
	}
	if got := Link("", "sqlite", "3.45.1"); got != "" {
		t.Errorf("sqlite is not on the watchlist: %q", got)
	}
}
