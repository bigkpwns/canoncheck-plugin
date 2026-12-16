#!/usr/bin/env python3
"""Sync a standalone copy of `canoncheck` core into `vendor/canoncheck`.

Run this before tagging a self-contained GitHub release of `canoncheck-plugin`
so `hermes plugins install <owner>/canoncheck-plugin --enable` works in one
command without requiring a separate `pip install canoncheck`.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SRC = PLUGIN_ROOT.parent / "canoncheck" / "src" / "canoncheck"
VENDOR_DST = PLUGIN_ROOT / "vendor" / "canoncheck"


def sync_vendor(src: Path, dst: Path) -> int:
    if not (src / "__init__.py").is_file():
        print(f"Source package not found: {src}", file=sys.stderr)
        return 2
    if dst.exists():
        shutil.rmtree(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    print(f"Vendored {src} -> {dst}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Vendor canoncheck core for standalone plugin release")
    parser.add_argument("--src", default=str(DEFAULT_SRC), help="Path to canoncheck/src/canoncheck")
    parser.add_argument("--clean", action="store_true", help="Remove vendor/canoncheck")
    args = parser.parse_args()
    if args.clean:
        if VENDOR_DST.exists():
            shutil.rmtree(VENDOR_DST)
            print(f"Removed {VENDOR_DST}")
        return 0
    return sync_vendor(Path(args.src), VENDOR_DST)


if __name__ == "__main__":
    sys.exit(main())
