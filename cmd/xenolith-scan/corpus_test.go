package main

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Every corpus artifact records the page that links it (found_at), so anyone can
// see where the download came from; a bare download URL is not enough. This check
// ran in Xenolith's Python suite until the corpus moved here.
func TestCorpusFoundAt(t *testing.T) {
	b, err := os.ReadFile("../../corpus/manifest.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Artifacts) == 0 {
		t.Fatal("corpus/manifest.yaml lists no artifacts")
	}
	for _, e := range c.Artifacts {
		if !strings.HasPrefix(e.FoundAt, "https://") {
			t.Errorf("%s %s: found_at missing or not https", e.Product, e.Version)
		}
		if e.FoundAt == e.Artifact {
			t.Errorf("%s %s: found_at repeats the download URL; give the page that links it", e.Product, e.Version)
		}
	}
}
