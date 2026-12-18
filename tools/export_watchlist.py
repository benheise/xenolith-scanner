"""Write the watchlist name matcher xenolith-scan embeds.

    python tools/export_watchlist.py [--xenolith ../xenolith]

Reads catalog/components.yaml from a checkout of benheise/Xenolith (the census owns the
watchlist) and writes internal/watchlist/watchlist.min.json in this repository:
[[id, name, [[pattern, version, not_version], ...]], ...]. The scanner uses it to link a
finding to its census component by name, the way the census does when it ingests an
SBOM, so every component on the watchlist is recognised without a fingerprint of its own.
Go's regexp has no lookahead, so a version rule of the form ^(?!X) is exported as the
negated pattern ^X.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DST = ROOT / "internal" / "watchlist" / "watchlist.min.json"


def xenolith_dir(arg: str | None) -> Path:
    """The Xenolith checkout: --xenolith, then $XENOLITH_DIR, then ../xenolith beside this repo."""
    return Path(arg or os.environ.get("XENOLITH_DIR") or ROOT.parent / "xenolith").resolve()
LOOK = re.compile(r"\(\?<?[!=]|\\[1-9]|\(\?P=")


def rows(src: Path) -> list:
    """The snapshot as data; raises ValueError for a pattern Go cannot compile."""
    rows = []
    for c in yaml.safe_load(src.read_text(encoding="utf-8"))["components"]:
        pats = []
        for e in c.get("notices_names") or []:
            pattern, version = (e["pattern"], e.get("version", "")) if isinstance(e, dict) else (e, "")
            negated = ""
            if m := re.fullmatch(r"\^\(\?!(.+)\)", version):
                version, negated = "", "^(?:" + m.group(1) + ")"
            if LOOK.search(pattern) or LOOK.search(version) or LOOK.search(negated):
                raise ValueError(f"{c['id']}: pattern needs a construct Go's regexp lacks: {pattern!r} {version!r}")
            pats.append([pattern, version, negated])
        rows.append([c["id"], c["name"], pats])
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--xenolith", help="path to a benheise/Xenolith checkout (default $XENOLITH_DIR or ../xenolith)")
    ap.add_argument("--check", action="store_true", help="only report whether the shipped snapshot is current")
    args = ap.parse_args()
    src = xenolith_dir(args.xenolith) / "catalog" / "components.yaml"
    if not src.exists():
        print(f"error: {src} not found; pass --xenolith with a checkout of benheise/Xenolith")
        return 2
    try:
        data = rows(src)
    except ValueError as e:
        print(f"error: {e}")
        return 2
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n"
    if args.check:
        current = DST.exists() and DST.read_text(encoding="utf-8") == text
        print(f"{DST.relative_to(ROOT)} is {'current' if current else 'out of date; run make snapshots'}")
        return 0 if current else 1
    DST.parent.mkdir(parents=True, exist_ok=True)
    DST.write_text(text, encoding="utf-8")
    print(f"wrote {DST.relative_to(ROOT)}: {len(data)} components, {sum(len(r[2]) for r in data)} name patterns")
    return 0


if __name__ == "__main__":
    sys.exit(main())
