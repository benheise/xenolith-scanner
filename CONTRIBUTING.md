# Contributing to xenolith-scan

This repository holds the scanner, its fingerprint pack and the fingerprint factory. The census
itself (the watchlist, vendor statements, submissions) is
[benheise/Xenolith](https://github.com/benheise/Xenolith); to submit a scan of a product, follow
[its CONTRIBUTING.md §3](https://github.com/benheise/Xenolith/blob/main/CONTRIBUTING.md#3-submit-an-sbom).

## Add or improve a fingerprint

[`catalog/fingerprints.yaml`](catalog/fingerprints.yaml) tells `xenolith-scan` how to recognise
each component: version strings in executables, functions a library defines, the constant its
version function returns, static data only it contains, and package metadata paths inside
archives. Xenolith's `python -m xenolith fingerprint` reads a copy of the same file.

- Write the pattern from the component's own source, and give it, in the pack itself, a
  `source` line saying where it comes from, `tests` (samples that must match with their
  version, and near misses that must not), and `checked` (the builds it was tried on).
- Patterns are not copied from other scanners' signature sets, which carry their own licences.
  GPL sets (cve-bin-tool, EMBA, FACT) may be used as a checklist of what to cover, never as a
  source of patterns.
- Rules marked `watchlist: false` are detect-only. Every other fingerprint must report a name
  that Xenolith's watchlist matches; the tests check it against the embedded watchlist snapshot.
- A component that package metadata already names (a jar's coordinates, a dpkg or npm name)
  needs no fingerprint: findings are linked to the watchlist by Xenolith's `notices_names`.
- Path rules can read a version from the matched file itself (`version: content` with
  `content_regex`).
- After editing the pack, run `make test` (it copies the pack into
  `internal/fingerprint/pack.yaml`, which the binary embeds, and runs the tests).

For a library that distributions package, add it to [`catalog/factory.yaml`](catalog/factory.yaml)
and run `go run ./cmd/xenolith-factory validate -only <id>`: it downloads the packages of every
listed version and architecture, runs the pack and reports found, wrong-version and missed
builds. `go run ./cmd/xenolith-factory negative` checks that unrelated packages stay quiet. The
*Fingerprint factory* workflow runs both and opens a pull request with
`catalog/fingerprint_checks.json` and `catalog/fingerprint_negative.json`.

When a pack change is merged, sync the copy in Xenolith with `python tools/sync_fingerprints.py`
there.

## Snapshots from the census

The binary embeds two files exported from Xenolith: the watchlist name matcher
(`internal/watchlist/watchlist.min.json`, from `catalog/components.yaml`) and the product
registry (`internal/registry/products.min.json`, from `docs/data/products.json`). Refresh them
with a Xenolith checkout beside this one:

```
make snapshots XENOLITH=../xenolith
```

The *Sync from Xenolith* workflow does the same every Monday and opens a pull request when they
changed. CI warns when the watchlist snapshot is behind.

## Code changes

Go 1.26 or newer. `make test` and `make vet` before a pull request; CI also runs the tests on
Linux, macOS and Windows, a smoke scan, Xenolith's intake check on a submission, official
CycloneDX and SPDX schema validation, and an sbomqs quality floor.

## Releasing

Push a `vX.Y.Z` tag on `main`. The *Release xenolith-scan* workflow tests, builds every target
with GoReleaser, signs the checksums with Sigstore cosign, attaches SBOMs and SLSA provenance,
and publishes the GitHub release. Run it from the Actions tab with no tag for a snapshot build
that publishes nothing.
