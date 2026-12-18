package fingerprint_test

import (
	"strings"
	"testing"

	"github.com/benheise/xenolith-scanner/internal/fingerprint"
	"github.com/benheise/xenolith-scanner/internal/watchlist"
)

// The census decides what is on the watchlist; the pack follows. When the census's snapshot
// links a name a fingerprint reports, it must link it to that fingerprint's own id, so a
// finding and its xenolith:component property name the same thing. A census change that
// breaks this fails here, in the Sync from Xenolith run, and the pack is changed to match;
// nothing in the census waits for the scanner.
func TestFingerprintNamesMatchWatchlist(t *testing.T) {
	pack, err := fingerprint.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := watchlist.Load(); err != nil {
		t.Fatal(err)
	}
	// components whose watchlist entry is tied to a version range
	samples := map[string]string{"brotli": "1.1.0", "xz": "5.4.5", "log4j-1": "1.2.17", "log4j-core": "2.14.1", "samba": "4.17.12"}
	linked := 0
	for _, fp := range pack.Components {
		names := map[string]bool{fp.Name: true}
		for _, s := range fp.Strings {
			if s.Name != "" {
				names[s.Name] = true
			}
		}
		if fp.ID == "react-server-components" {
			names["react-server-dom-turbopack"] = true
		}
		version := samples[fp.ID]
		if version == "" {
			version = "1.0.0"
		}
		for n := range names {
			for _, v := range []string{version, ""} {
				got := watchlist.Link(fp.Group, n, v)
				if got != "" && got != fp.ID {
					t.Errorf("%s reports %q (group %q, version %q), which the census links to %q; rename the entry or the name to follow the census", fp.ID, n, fp.Group, v, got)
				}
				if got == fp.ID && v != "" {
					linked++
				}
			}
		}
	}
	if linked == 0 {
		t.Fatal("no fingerprint is linked to the census watchlist; is the snapshot empty?")
	}
}

// A fingerprint finding is linked when, and only when, the census snapshot tracks the
// component; the pack has no say.
func TestFindingsAreLinkedByTheCensus(t *testing.T) {
	pack, err := fingerprint.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	elfHead := append([]byte("\x7fELF"), make([]byte, 60)...)
	cases := []struct {
		file, data string
		component  string
	}{
		{"libexpat.so", "expat_2.9.0\x00", "expat"},
		{"libcurl.so.4", "libcurl/7.88.1\x00", "curl"},
		{"libjpeg.so", "libjpeg-turbo version 3.0.0 (build 20230915)\x00", ""},
	}
	for _, c := range cases {
		s := fingerprint.New(pack)
		s.Binary(append(append([]byte{}, elfHead...), c.data...), c.file)
		if len(s.Findings) == 0 {
			t.Fatalf("%s: no finding; the sample no longer exercises the link", c.file)
		}
		for _, f := range s.Findings {
			want := watchlist.Link(f.Group, f.Name, f.Version)
			if c.component == "" && f.Watchlist {
				t.Errorf("%s: %s is not tracked by the census but was linked", c.file, f.Component)
			}
			if f.Watchlist != (want != "") {
				t.Errorf("%s: %s %s watchlist = %v, census link %q", c.file, f.Component, f.Version, f.Watchlist, want)
			}
			if c.component != "" && f.Component == c.component && want != c.component {
				t.Errorf("%s: %s should be linked to %q, got %q", c.file, f.Component, c.component, want)
			}
		}
	}
	// a pack that still says watchlist: is refused, so the flag cannot come back
	if _, err := fingerprint.Load([]byte("version: 2\ncomponents:\n  foo:\n    name: foo\n    watchlist: false\n    strings:\n      - {contains: \"foo \", regex: 'foo (?P<v>\\d+\\.\\d+)'}\n")); err == nil || !strings.Contains(err.Error(), "watchlist key is no longer used") {
		t.Errorf("a pack with a watchlist key should be refused, got %v", err)
	}
}
