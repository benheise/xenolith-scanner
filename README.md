# xenolith-scan

The scanner for [Xenolith](https://github.com/benheise/Xenolith), the open census of which
commercial products embed which third-party components.

What third-party components are inside a commercial product? Point this at the artifact
customers receive (an installer, a firmware image, an appliance disk image, an archive, a
container image) and get two things back:

- `submission.cdx.json`: a minimal CycloneDX 1.6 SBOM (`--cyclonedx 1.7` for 1.7) that
  passes Xenolith's `python -m xenolith community --check`: product identity, artifact
  hash, the component list with how each one was found and how sure the tool is, the
  product-to-component dependency record and a post-build lifecycle. No file paths, no
  evidence strings. Safe for a public pull request. `submission.spdx.json` carries the
  same list as SPDX 3.0.1 JSON-LD.
- `report.html`: everything, for your eyes: where each component was found, the string
  or symbol that identified it, and `not-inspected.txt`, the list of what the tool could
  not open (encrypted partitions, formats without a helper). A scan shows what is
  present; it never claims something is absent.

```
xenolith-scan scan acme-fw-7.2.9.bin               # unpack, detect, write ./xenolith-out/
xenolith-scan scan acme-app.apk --blint            # deep mode: blint as a fourth layer
xenolith-scan review xenolith-out                  # keep or drop low-confidence findings (--source-url to add the download link)
xenolith-scan submit xenolith-out --attest         # open the pull request (gh) or print the upload path
xenolith-scan diff old-scan/ new-scan/             # what changed between two versions
xenolith-scan eval corpus/manifest.yaml            # recall and version accuracy on the evaluation corpus
xenolith-scan helpers                              # which optional unpackers (and blint) are installed
xenolith-scan helpers build                        # build an image with the unpackers, for Docker or Podman
xenolith-scan collect admin@fw --authorized        # copy a running appliance's programs over ssh, to scan
```

When it runs in a terminal, `scan` asks where the file can be downloaded (skip with Enter, or
pass `--source-url https://…`). The link goes into the submission next to the file's SHA-256, so
anyone can fetch the same bytes and check the result; it also becomes the first step of the
record's discovery path on the site. `review --source-url` adds it to an existing scan.

## Install

Download a signed binary for your platform from
[Releases](https://github.com/benheise/xenolith-scanner/releases) (the notes say how to verify
it), or build from source with Go 1.26 or newer:

```
go install github.com/benheise/xenolith-scanner/cmd/xenolith-scan@latest
```

Releases up to 0.4.0 were published from the Xenolith repository as `scan/vX.Y.Z`.

Design and rationale: [`docs/design.md`](docs/design.md).
Fingerprints, the factory and code changes: [CONTRIBUTING.md](CONTRIBUTING.md).
Submitting a scan to the census: [Xenolith's CONTRIBUTING.md §3](https://github.com/benheise/Xenolith/blob/main/CONTRIBUTING.md#3-submit-an-sbom).

## How it works

1. **Unpack**, recursively and statically, into a private temporary tree: zip/jar, tar,
   gzip, bzip2, xz, zstd, lzma, 7z, ar/deb, rpm, cpio, squashfs, ISO 9660, ext4, raw disk
   images (MBR/GPT), AppImage, Electron asar, and squashfs carved out of firmware blobs
   (router `.chk`/`.trx` images). Also built in, for firmware and appliances: Linux kernel
   images (bzImage, zImage, with the initramfs), U-Boot uImage and FIT images, Android
   sparse, boot, super and OTA `payload.bin` images, UEFI firmware volumes, Intel HEX and
   S-records, macOS packages (xar with gzip or pbzx payloads in either cpio format), and
   makeself/`.run` archives; and for
   applications: PyInstaller one-file executables, .NET single-file bundles and Node.js
   single executable applications (the bundled libraries, `dist-info` metadata,
   `.deps.json`, the application's main script and its assets come out and are
   scanned).
   UPX-packed executables and high-entropy (likely encrypted) firmware are labelled in
   `not-inspected.txt`, not opened. Optional helpers found on `PATH`: 7-Zip (MSI, CAB,
   NSIS, InstallShield, DMG, VMDK, qcow2, VHD, and any other Windows installer of 1 MB or
   more that carries an archive, such as Squirrel, WiX Burn and Chromium-style installers;
   MSI files get their installed paths back from the MSI tables), innoextract (Inno
   Setup), unblob (firmware blobs, UBI, JFFS2, cramfs). Use 7-Zip 24.01 or later: older
   versions can't decompress DMGs compressed with XZ (ULMO), or ZIP, SquashFS and RPM
   archives compressed with Zstandard. innoextract 1.9, its latest release, reads Inno
   Setup only up to 6.0.5; 1.10 built from upstream source reads up to 6.3.3, and nothing
   yet reads 6.4.2 and later. `xenolith-scan helpers` shows each helper's version and
   warns about older ones, and so does the scan log. Helpers that aren't installed can
   run from a container image (below). Helpers run inside bubblewrap when it is installed and usable (read-only
   host, private `/tmp`, no network; `XENOLITH_SANDBOX=off` turns it off; a host that
   refuses it new namespaces gets a note in the log). Nothing from the artifact is executed,
   mounted or emulated. Depth, byte and file limits bound the extraction; traversal
   names, links and device files are refused.
2. **Detect** with three layers (four with `--blint`) and merge the evidence per
   component:
   - [Syft](https://github.com/anchore/syft) (embedded as a library): package databases
     (dpkg, rpm, apk...), language manifests, Go/Rust/.NET/Java binaries, version-string
     classifiers for common native binaries.
   - the Xenolith **fingerprint pack** (`catalog/fingerprints.yaml`, pinned into the
     binary, `--fingerprints` for a newer one; 153 components): version strings, static
     data markers, defined ELF symbols, PE exports and Mach-O symbols, and what version
     functions return (a constant or a literal) on x86, x86-64, AArch64, ARM and Thumb-2,
     MIPS (o32, n64 and MIPS16e), PowerPC (32- and 64-bit) and RISC-V, for the watchlist
     components and for common libraries beyond them (SQLite, libpng, BusyBox, dropbear,
     mbedTLS, wolfSSL, json-c, systemd, U-Boot, Electron, front-end JavaScript libraries and
     others). The pack says how to recognise a component, not whether it is tracked: that is
     the census's call (below), and `xenolith-scan links` lists which fingerprint names the
     embedded snapshot links today. Binaries stripped of their section headers (OpenWrt's
     `sstrip`) are read through their dynamic segment. Where a version has no fixed
     neighbour, the pack follows data pointers: the string an exported pointer
     variable points to (libxml2's `xmlParserVersion`), the pointer next to a pointer
     to a recognisable string (wget's `version_string` beside its compile command), or
     the integer stored next to one (OpenLDAP's feature table). It also reads version
     functions that copy their answer into the caller's buffer with immediate stores,
     and ones that return an info struct (nghttp2/nghttp3). Rust programs give up the
     crates they were built from through the source paths in their panic messages,
     and vcpkg builds through the port source directories in their assertion paths.
     Every literal in the pack is found in one pass per file, and a rule's regular
     expression runs only around a hit. This is what finds a statically
     linked Brotli or OpenSSL with no package metadata, and a Java runtime a product
     bundles: HotSpot's `libjvm.so` / `jvm.dll` carries its build string ("OpenJDK
     64-Bit Server VM (17.0.15+6) for linux-amd64 JRE (17.0.15+6)"), reported as
     `openjdk` with the full Java version. IBM Semeru's OpenJ9 VM is reported
     separately as `eclipse openj9`, since it isn't HotSpot.
   - **notices files inside the product** (THIRD-PARTY-NOTICES, LICENSES.chromium.html,
     embedded CycloneDX/SPDX files). A name such a file gives without a version is kept
     as a lead (0.6): credits files also list what the product was built with.
   - with `--blint`, [blint](https://github.com/owasp-dep-scan/blint) (`pip install
     blint`, found on `PATH`) runs once over the unpacked files in the same sandbox as
     the helpers. It adds what binaries say about their own dependencies that the other
     layers miss, above all Android apps (every AndroidX and other library's
     `.version` file: NewPipe's APK gives 100 libraries with blint, none without) and
     Go, Rust and .NET binaries. What blint read from build metadata counts 0.8; its
     guesses stay leads. blint's symbol database (blintdb, a downloaded dataset) is
     never used.

   Every finding is then **linked to the census watchlist by name**, with the same
   patterns the census uses when it reads a submission (Xenolith's `catalog/components.yaml`,
   embedded as `internal/watchlist/watchlist.min.json`; `make snapshots` refreshes it from a
   Xenolith checkout, and the *Sync from Xenolith* workflow commits it each day the census
   has changed and the tests pass). Fingerprint findings are linked the same way, so when the census
   adds a component the scanner already recognises, its findings are linked from the next
   snapshot with no change to the pack. So a
   `jenkins-core` jar, a `shiro-core` jar or a dpkg `bind9` is marked as a watchlist
   component without a fingerprint of its own. Fingerprints stay for what has no usable
   name: statically linked libraries, runtimes inside a larger binary, and files that
   state their own version (Gecko's `platform.ini`, `Image/ExifTool.pm`).
3. **Identify the product** from what the artifact says (PE VERSIONINFO, Info.plist,
   os-release, image labels, the file name), match it against Xenolith's product registry
   (embedded snapshot, so the result lands on the existing page with its CPE), and confirm
   with you. Nothing is submitted under a guessed name: `--supplier/--product/--version`
   for CI, prompts otherwise.
4. **Emit** the submission and the local report. Findings below 0.7 confidence stay in
   the report unless `review` keeps them. Xenolith reads the confidence and makes
   statements only from findings at or above that line. The local report also lists the
   libraries that implement cryptography (a starting point for a cryptographic bill of
   materials), which programs load each component's library and which of those a
   systemd unit or init script starts, and the hardening of the programs (PIE, RELRO,
   NX, stack canary, fortify). Those are triage hints for your eyes, never part of a
   submission, and they say nothing about whether vulnerable code is reachable.

| Evidence | Confidence |
|---|---|
| Installed-package database, embedded build info, exact version string | 0.9 |
| Version probe (constant returned by a version function), Syft binary classifier | 0.8 |
| Version read through a data pointer, a buffer-writing or info-struct version function | 0.8 |
| blint, from build metadata (Android `.version` files, Go/Rust/.NET build info) | 0.8 |
| Build path in the binary (vcpkg port directory, Rust crate source path) | 0.7 |
| Notices file shipped in the product | 0.75 |
| Name in a notices file with no version (a lead only) | 0.6 |
| Declared manifest (lock file) not confirmed by an installed copy | 0.7 |
| Defined symbols (presence, no version) | 0.7 |
| Static data marker, class file present | 0.6 |
| File name written by the build (Spring Boot `BOOT-INF/lib`) | 0.7 |
| File name only | 0.5 |

Some things Syft reports are not evidence of what ships and are handled accordingly: the
dependencies declared in the `pom.xml` of a bundled library are ignored (counted in
`not-inspected.txt`), a declared dependency without a resolved version drops to 0.5, and
an in-tree kernel module with no version of its own drops to 0.6.

## Checking fingerprints against real builds

Each fingerprint in pack v2 records where its pattern comes from in the upstream source
(`source`), synthetic samples that must and must not match (`tests`, run by the Go and
Python test suites), and the builds it was checked on (`checked`). `xenolith-factory`
does the checking:

```
go run ./cmd/xenolith-factory validate [-only zlib,curl]   # distro packages of every version and architecture
go run ./cmd/xenolith-factory negative                     # packages that must not match anything
go run ./cmd/xenolith-factory propose <file>...            # candidate version strings from builds you have
```

`validate` downloads the packages named in `catalog/factory.yaml` from Debian, Alpine,
OpenWrt and npm (signed indexes, each file checked against its index hash), unpacks
them, runs the pack, and compares what it finds with the package's upstream version;
results go to `catalog/fingerprint_checks.json`. The latest run covers 113 components
on 875 builds (OpenWrt back to 21.02): 803 found at the right version, 72 found where
the binaries carry no version (libxcb, giflib, snappy and the like), none at a wrong
version and none missed. `negative` runs the pack
over 154 packages that contain none of its components and records anything it reports
in `catalog/fingerprint_negative.json` (nothing at present). Only derived results are
committed, never the packages. The *Fingerprint factory* GitHub workflow runs both on
demand and opens a pull request with the refreshed files; the network is used there and
nowhere in a scan.

## Evaluation

`corpus/manifest.yaml` lists 32 public artifacts (Debian packages, Python wheels
for Linux and macOS, npm and Maven packages, OpenWrt images for x86-64, MIPS and ARM
routers, Splunk's Universal Forwarder, Visual Studio Code, Wireshark's Windows
installers, Elasticsearch, a Temurin JRE) with ground truth the maker published. The
Windows installers need 7-Zip on `PATH`. Five OpenWrt entries are scanned with the
package database removed (`hide`), so they measure what the binaries alone give away.
`xenolith-scan eval` downloads them, checks the hashes, scans and prints recall, version
accuracy and watchlist recall per artifact, and precision over the findings whose
presence has been checked by hand (`adjudicated` in the manifest); `eval.json` has the
missed, wrong-version and unlisted lists and `components.json` the per-component tally.
December 2026 (0.5.0): 593 of 600 listed components found, 568 of 574 versions right,
and 100 % precision on the 593 adjudicated findings. The six wrong versions are where the
maker's build script and the shipped DLL disagree (Wireshark's c-ares, nghttp3 and
speexdsp), and the seven misses are components the artifact does not carry. Results and
the defects the corpus found are in the
[design doc](docs/design.md#closing-the-gaps-050-december-2026).

## Building

Go 1.26 or newer. From the repository root:

```
make build                           # copies the fingerprint pack in, builds ./xenolith-scan
make test
make snapshots XENOLITH=../xenolith  # refresh the watchlist and product-registry snapshots from a Xenolith checkout
```

Releases are built by `.github/workflows/release.yml` on tags `vX.Y.Z`:
linux, macOS and Windows on amd64 and arm64 plus linux arm/riscv64/ppc64le/s390x, signed
with Sigstore cosign (keyless), with checksums, SLSA build provenance and the tool's own SBOM.
Vendors can run the same binary in CI with the composite action in [`action/`](action/),
which can also sign the scan with a Sigstore attestation (`attest-scan: true`).
CI validates every submission against the official CycloneDX 1.6 and 1.7 and SPDX 3.0.1
schemas and holds a minimum sbomqs quality score.

## Helpers from a container image

Without 7-Zip, innoextract or unblob on the machine, Docker or Podman can supply them:

```
xenolith-scan helpers build        # once; uses the network
xenolith-scan scan acme-setup.msi  # uses the image for the helpers that aren't on PATH
```

`helpers build` builds the image on your machine from a Containerfile inside the binary: a
Wolfi base image pinned by digest, Wolfi's packages of the day, and unblob with its Python
packages pinned by hash. Nobody publishes the image, and a scan never builds or pulls it. Each
helper runs in a container of its own with no network, no capabilities and a read-only root;
it sees the input read-only and one extraction directory, and the image has no shell.
`--helpers container` uses only the image, `--helpers none` neither. Behind a proxy that opens
TLS, add `--ca proxy.pem`; for a proxy on localhost, `--host-network`.

The image can't do all that a full installation can: Wolfi has no sasquatch (SquashFS with
vendor changes), lzop, unar, lziprecover, partclone or simg2img, so unblob skips what needs
them, and its innoextract is 1.9. blint isn't in it. To run Docker you usually need rights that
amount to root on the host; where that matters, install the helpers and bubblewrap instead.

## Collecting from a running appliance

When there is no firmware file or disk image to scan, and you can log in:

```
xenolith-scan collect admin@192.0.2.10 --authorized --sudo   # writes 192.0.2.10.tar
xenolith-scan scan 192.0.2.10.tar --type device
```

**Only on an appliance that is yours, or with its owner's written permission.** Logging in to
somebody else's system without it can be a crime (in the United States, under the Computer
Fraud and Abuse Act), and a support contract may forbid shell access even to your own. That is
what `--authorized` states; the command doesn't connect without it.

It runs one shell script over your own `ssh`, with your `ssh` configuration and host key checks.
The script only reads: it installs, writes and starts nothing, and its output is a tar of
programs, shared libraries, Java, Python, .NET and Node.js packages, package databases, and
license and notices files. It searches `/bin`, `/sbin`, `/lib*`, `/usr`, `/opt`, `/app` and
`/firmware`, plus each `--path`, without crossing into other filesystems; it names those it
leaves out, links to directories elsewhere, and the files it can't read. Files with a backslash
or a line break in their name are left out. It doesn't take home directories, keys, certificates,
logs, and files named like configuration, nor anything in a directory called `private`,
`secrets`, `logs` or `backup`. That is by name and place: **a program or script with a
password written into it is still copied**, and so is an executable file whose name says
nothing of what it holds. Treat the tar as confidential. Only the component list ever goes into a submission.
`find` and `tar` read every file it takes, which a small device will notice.

The appliance needs `sh`, `find`, `head` and a `tar` that takes `-T`; BusyBox has them.
Appliances that give you only a vendor's command line can't be read this way. Where `ssh` can't
reach, `xenolith-scan collect --script` prints the script to run there by hand; the tar is whole only if the script's last
line is `collect: done`. Without root, files that only root can read are missing. `--ssh-option Port=2222` and
the like go to `ssh`.

## Privacy and safety

- No network during a scan (the one exception: an image reference such as `registry:` or
  `docker:` may be pulled by Syft). `helpers build` downloads, and `collect` connects to the
  appliance you name. `submit` talks to GitHub only when you run it; nothing else phones home.
- The submission carries the artifact's SHA-256 and file name, never its path, and never
  host paths, user names or build directories from the machine that ran the scan.
- Helpers run with a timeout, an empty environment and the extraction directory as
  their working directory, inside a bubblewrap sandbox (read-only host, no network,
  only the extraction directory writable) when `bwrap` is installed. Encrypted content is listed as not inspected; the tool holds
  no keys and attempts no decryption.
- Get permission before scanning and before submitting: see the contributor workflow.
