# Changelog

Releases are tagged `vX.Y.Z` in this repository. Releases 0.1.0 to 0.4.0 were published from
[benheise/Xenolith](https://github.com/benheise/Xenolith/releases) as `scan/vX.Y.Z`; their full
notes are in [Xenolith's change log](https://github.com/benheise/Xenolith/blob/main/CHANGELOG.md).

## Unreleased

**Helpers from a container image.** `xenolith-scan helpers build` builds an image with 7-Zip,
innoextract and unblob for Docker or Podman, and scans use it for helpers that aren't on `PATH`
(`--helpers container`: only the image). It is built on your machine and published nowhere; a scan
never pulls or builds it. See the README for what it lacks.

**Read-only collection from a running appliance.** `xenolith-scan collect user@host --authorized`
copies programs, libraries and package lists over ssh into a tar to scan. `--script` prints what
it runs.

**Image references work.** `docker:`, `registry:` and the other prefixes were passed to Syft as
part of the image's name, so every one of them failed. An image in a file or directory goes into
the submission by file name, without its path.

**The census decides what is tracked** (Ben's decision, 18 December 2026). The fingerprint pack
used to mark components `watchlist: false`, and both repositories' tests failed when the census
added a component the pack marked that way, so a census change had to wait for a scanner change
(Node.js, CVE-2026-143945, waited a day). Now:
- The pack has no `watchlist:` key; the loader refuses one. 113 entries lost it.
- A fingerprint finding is linked to a census component by the embedded snapshot of Xenolith's
  `catalog/components.yaml` (`watchlist.Link`): with a version, exactly as the census matches a
  submitted component; without one, by name alone, since a fingerprint's evidence is the
  component's own code and the census's version rules only separate same-named packages.
- The tests never list which components the census tracks; they read it from the snapshot. The
  one rule left is that a name the census links must be linked to the fingerprint's own id. A
  census change that breaks it fails the sync, and the pack changes to follow.
- **Sync from Xenolith now delivers.** It never had: both scheduled runs passed the tests and
  then failed because this repository does not let GitHub Actions open pull requests, so the
  embedded watchlist snapshot stayed at 5 December (104 components; the census has 123). The job
  now runs daily at 09:17 UTC, commits the snapshots to `main` when the tests pass (releases are
  built only from tags, so this publishes nothing), and otherwise opens or updates one issue with
  the failing tests. Its commit message lists the fingerprint names whose census link changed.
  The branches `sync/xenolith-11d8aa0` and `sync/xenolith-6d5acf4` from the failed runs are left
  for Ben to delete.
- `xenolith-scan links` lists each fingerprint name and the census component it links to.
- `tools/export_watchlist.py` writes a negated version rule with alternation as `^(?:A|B)`; it
  wrote `^A|B`, which anchored only the first branch. No current census rule had alternation.
- Names are normalised with Unicode spaces too (U+00A0 and the rest), as the census's Python does.
- `xenolith-scan eval`: an inventory entry counts towards watchlist recall when the census
  matches its name and version, as well as by the fingerprint names; numbers from earlier
  evaluations are not directly comparable.

## 0.5.0 (6 December 2026)

**Own repository.** The scanner moved out of `scan/` in benheise/Xenolith, with its history.
- The Go module is `github.com/benheise/xenolith-scanner` (`go install
  github.com/benheise/xenolith-scanner/cmd/xenolith-scan@latest`), and the GitHub Action is
  `benheise/xenolith-scanner/action`.
- This repository now owns the fingerprint pack and the factory: `catalog/fingerprints.yaml`,
  `catalog/factory.yaml` and the factory results. Xenolith's Python reference scanner reads a
  copy synced from here.
- The watchlist and product-registry snapshots still come from the census: `make snapshots
  XENOLITH=../xenolith` exports them from a Xenolith checkout, and the weekly *Sync from
  Xenolith* workflow opens a pull request when they change. Building and testing no longer need
  a Xenolith checkout.
- Releases use plain `vX.Y.Z` tags, so the release workflow no longer needs a local tag for
  GoReleaser. Archives now include the licence.
- The Action's scan attestation type is now
  `https://github.com/benheise/xenolith-scanner/attestation/v1`.

**Fixes from a test on 500 commercial apps** (348 Windows installers, 152 macOS builds; see
`docs/design.md`, *A test on 500 commercial apps*)
- DMGs compressed with bzip2 are opened as disk images: the UDIF trailer is read first.
- macOS package payloads in "odc" cpio format are read by a built-in reader.
- Other Windows installers (Squirrel, Chromium-style 7z payloads, WiX Burn) are opened when
  7-Zip says a program of 1 MB or more holds an archive.
- `xenolith-scan helpers` shows the 7-Zip and innoextract versions and warns about versions too
  old for current formats (7-Zip before 24.01, innoextract before 1.10); scans log the same.

**Factory and corpus misses closed, Node.js SEA, blint deep mode** (see `docs/design.md`,
*Closing the gaps*)
- Factory: 113 components on 875 builds, 803 found at the upstream version, none wrong, none
  missed. New evidence types: data-pointer rules, pointer probes, buffer-writing and
  info-struct version functions, vcpkg build paths.
- 14 more components, 153 in all.
- Corpus: 593 of 600 listed components found, 568 of 574 at the maker's version, 100 %
  precision on adjudicated findings.
- Node.js single executable applications are opened; `--blint` adds OWASP blint as a fourth
  detection layer in the helper sandbox.
- With bubblewrap installed, 0.2.0 to 0.4.0 could not run any helper; fixed.

## 0.4.0 and earlier

Published from benheise/Xenolith: fingerprint pack v2 and the factory (0.2.0), firmware and
installer formats, more architectures, CycloneDX 1.7 and SPDX 3.0.1 (0.3.0), exposure hints and
application bundles (0.4.0). See Xenolith's change log entries of 5 December 2026 and earlier.
