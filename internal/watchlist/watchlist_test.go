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
// component; an unversioned one by name alone. Tested on a snapshot written here, so that
// what the census tracks can change without touching this test.
func TestLink(t *testing.T) {
	comps, err := parse([]byte(`[["zlib", "zlib", [["zlib", "^1\\.", ""]]],
		["curl", "curl", [["curl", "", "^(?:v?0\\.|9\\.)"]]],
		["nodejs", "Node.js", [["node(?:\\.?js)?", "", ""], ["node[-_ ]js", "", ""]]]]`))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, version, want string
	}{
		{"zlib", "1.2.13", "zlib"},
		{"zlib", "3.0.0", ""},     // Ruby's zlib gem: the version rule applies when there is a version
		{"zlib", "", "zlib"},      // a fingerprint finding without a version: by name alone
		{"curl", "8.5.0", "curl"}, // a negated rule with alternation binds both branches
		{"curl", "0.4.44", ""},
		{"curl", "9.1.0", ""},
		{"node\u00a0js", "26.1.0", "nodejs"}, // a no-break space, as Python's \s treats it
		{"sqlite", "3.45.1", ""},
	}
	for _, c := range cases {
		if got := matchIn(comps, "", c.name, c.version, c.version != ""); got != c.want {
			t.Errorf("Link(%q, %q) = %q, want %q", c.name, c.version, got, c.want)
		}
	}
	if got := matchIn(comps, "", "zlib", "", true); got != "" {
		t.Errorf("Match keeps the census's version rule for an unversioned name: %q", got)
	}
}
