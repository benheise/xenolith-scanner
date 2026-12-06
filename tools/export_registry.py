"""Write the product-registry snapshot xenolith-scan embeds for product identity.

    python tools/export_registry.py [--xenolith ../xenolith]   # after `python -m xenolith build` there

Reads docs/data/products.json from a checkout of benheise/Xenolith (every product the
census knows, with CPE vendor:product pairs where the registry has them) and writes a
compact JSON array to internal/registry/products.min.json in this repository: [key, supplier, product, [cpes], kev]. Only
products with some signal are kept (an inventory, a statement, a KEV entry or a CPE), so
the file stays small enough to ship inside the scanner.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DST = ROOT / "internal" / "registry" / "products.min.json"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--xenolith", help="path to a benheise/Xenolith checkout (default $XENOLITH_DIR or ../xenolith)")
    args = ap.parse_args()
    src = Path(args.xenolith or os.environ.get("XENOLITH_DIR") or ROOT.parent / "xenolith").resolve() / "docs" / "data" / "products.json"
    if not src.exists():
        print(f"error: {src} missing; run `python -m xenolith build` in the Xenolith checkout first")
        return 2
    items = json.loads(src.read_text(encoding="utf-8"))
    rows = []
    for p in items:
        if not (p.get("n") or p.get("inv") or p.get("kev") or p.get("cpe") or p.get("w")):
            continue
        rows.append([p["k"], p["s"], p["p"], sorted(p.get("cpe") or [])[:4], int(p.get("kev") or 0)])
    rows.sort(key=lambda r: r[0])
    DST.parent.mkdir(parents=True, exist_ok=True)
    DST.write_text(json.dumps(rows, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"wrote {DST.relative_to(ROOT)}: {len(rows)} products ({DST.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
