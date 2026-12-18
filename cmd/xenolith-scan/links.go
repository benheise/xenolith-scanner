package main

import (
	"fmt"
	"sort"

	"github.com/benheise/xenolith-scanner/internal/fingerprint"
	"github.com/benheise/xenolith-scanner/internal/watchlist"
)

// cmdLinks prints one line per name a fingerprint reports: the fingerprint's id, the name, and
// the census component the embedded watchlist snapshot links it to ("-" for none). The census
// decides what is tracked; the Sync from Xenolith workflow diffs this listing before and after a
// new snapshot, so a census change that adds or drops a fingerprint's link is visible.
func cmdLinks() error {
	pack, err := fingerprint.LoadEmbedded()
	if err != nil {
		return err
	}
	if _, err := watchlist.Load(); err != nil {
		return err
	}
	for _, fp := range pack.Components {
		names := map[string]bool{fp.Name: true}
		for _, s := range fp.Strings {
			if s.Name != "" {
				names[s.Name] = true
			}
		}
		sorted := make([]string, 0, len(names))
		for n := range names {
			sorted = append(sorted, n)
		}
		sort.Strings(sorted)
		for _, n := range sorted {
			link := watchlist.Link(fp.Group, n, "")
			if link == "" {
				link = "-"
			}
			full := n
			if fp.Group != "" {
				full = fp.Group + ":" + n
			}
			fmt.Printf("%s\t%s\t%s\n", fp.ID, full, link)
		}
	}
	return nil
}
