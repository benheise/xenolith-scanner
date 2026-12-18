// Package watchlist embeds the census watchlist's name patterns so a scan can link a
// finding to its Xenolith component by name, the same way the census does when it reads
// a submitted SBOM. Fingerprints cover components that carry no usable name (a statically
// linked library, a runtime inside a larger binary); this covers everything a package
// manifest, a jar or a notices file already names.
package watchlist

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"unicode"
)

//go:embed watchlist.min.json
var raw []byte

type pattern struct {
	name, version, notVersion *regexp.Regexp
}

// Component is one watchlist entry.
type Component struct {
	ID, Name string
	patterns []pattern
}

var (
	once sync.Once
	all  []Component
	err  error
)

// Python's \s, which the census uses, also matches Unicode spaces (U+00A0 and the rest of Z).
var space = regexp.MustCompile(`[\s\p{Z}]+`)

// Load parses the embedded snapshot once.
func Load() ([]Component, error) {
	once.Do(func() { all, err = parse(raw) })
	return all, err
}

func parse(data []byte) ([]Component, error) {
	var rows [][]json.RawMessage
	if e := json.Unmarshal(data, &rows); e != nil {
		return nil, e
	}
	out := make([]Component, 0, len(rows))
	for _, r := range rows {
		var c Component
		var pats [][3]string
		if e := json.Unmarshal(r[0], &c.ID); e != nil {
			return nil, e
		}
		if e := json.Unmarshal(r[1], &c.Name); e != nil {
			return nil, e
		}
		if e := json.Unmarshal(r[2], &pats); e != nil {
			return nil, e
		}
		for _, p := range pats {
			var cp pattern
			var e error
			if cp.name, e = regexp.Compile("(?i)^(?:" + p[0] + ")$"); e != nil {
				return nil, e
			}
			if p[1] != "" {
				if cp.version, e = regexp.Compile("(?i)^(?:" + p[1] + ")"); e != nil {
					return nil, e
				}
			}
			if p[2] != "" {
				if cp.notVersion, e = regexp.Compile("(?i)" + p[2]); e != nil {
					return nil, e
				}
			}
			c.patterns = append(c.patterns, cp)
		}
		out = append(out, c)
	}
	return out, nil
}

// Normalize lowercases, trims and collapses whitespace, as the census does.
func Normalize(name string) string {
	return space.ReplaceAllString(strings.ToLower(strings.TrimFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.In(r, unicode.Z) })), " ")
}

// Match returns the id of the watchlist component a finding belongs to, or "". The name
// is "group:name" when the finding has a group, the bare name otherwise: the form an
// SBOM component takes when the census ingests it.
func Match(group, name, version string) string {
	return match(group, name, version, true)
}

// Link returns the census component a fingerprint finding belongs to, or "". The census
// decides which components are on the watchlist; the fingerprint pack only says how to
// recognise them. A finding with a version is matched the way the census matches a submitted
// component, version rules included. One without a version (presence from symbols or
// markers) is matched by name alone: the version rules tell a component from another
// project with the same package name (zlib the C library from Ruby's zlib gem), and a
// fingerprint's evidence is the component's own code, so that question does not arise.
func Link(group, name, version string) string {
	return match(group, name, version, strings.TrimSpace(version) != "")
}

func match(group, name, version string, useVersion bool) string {
	comps, e := Load()
	if e != nil {
		return ""
	}
	return matchIn(comps, group, name, version, useVersion)
}

func matchIn(comps []Component, group, name, version string, useVersion bool) string {
	full := Normalize(name)
	if group != "" {
		full = Normalize(group + ":" + name)
	}
	for _, c := range comps {
		for _, p := range c.patterns {
			if !p.name.MatchString(full) {
				continue
			}
			if useVersion && p.version != nil && !p.version.MatchString(version) {
				continue
			}
			if useVersion && p.notVersion != nil && p.notVersion.MatchString(version) {
				continue
			}
			return c.ID
		}
	}
	return ""
}
