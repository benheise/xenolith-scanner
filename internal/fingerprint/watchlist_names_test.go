package fingerprint_test

import (
	"testing"

	"github.com/benheise/xenolith-scanner/internal/fingerprint"
	"github.com/benheise/xenolith-scanner/internal/watchlist"
)

// Every fingerprint that is not detect-only must report a name that the census watchlist
// (the embedded snapshot of Xenolith's catalog/components.yaml) links back to its own id,
// and a detect-only fingerprint must not be something the watchlist already tracks.
// Xenolith's Python suite runs the same check on its synced copy of the pack.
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
	for _, fp := range pack.Components {
		if !fp.Watchlist {
			if got := watchlist.Match(fp.Group, fp.Name, "1.0.0"); got != "" {
				t.Errorf("%s is on the watchlist as %q; drop watchlist: false", fp.ID, got)
			}
			continue
		}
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
			if got := watchlist.Match(fp.Group, n, version); got != fp.ID {
				t.Errorf("%s reports %q (group %q), which the watchlist links to %q", fp.ID, n, fp.Group, got)
			}
		}
	}
}
