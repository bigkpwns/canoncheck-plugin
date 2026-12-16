#!/usr/bin/env python3
"""Sync or verify `vendor/canoncheck` and `skills/canoncheck/SKILL.md` from `canoncheck`."""
from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SRC = PLUGIN_ROOT.parent / "canoncheck" / "src" / "canoncheck"
DEFAULT_SKILL = PLUGIN_ROOT.parent / "canoncheck" / "skills" / "canoncheck" / "SKILL.md"
VENDOR_DST = PLUGIN_ROOT / "vendor" / "canoncheck"
PLUGIN_SKILL_DST = PLUGIN_ROOT / "skills" / "canoncheck" / "SKILL.md"


def _file_hashes(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not root.is_dir():
        return out
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if "__pycache__/" in rel or rel.endswith((".pyc", ".pyo")):
            continue
        out[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def check_vendor(src: Path, dst: Path, *, skill_src: Path | None = None, skill_dst: Path | None = None) -> int:
    if not (src / "__init__.py").is_file():
        print(f"Source package not found: {src}", file=sys.stderr)
        return 2
    src_map = _file_hashes(src)
    dst_map = _file_hashes(dst)
    drifted = False
    if src_map != dst_map:
        drifted = True
        only_src = sorted(set(src_map) - set(dst_map))
        only_dst = sorted(set(dst_map) - set(src_map))
        changed = sorted(k for k in set(src_map) & set(dst_map) if src_map[k] != dst_map[k])
        print("Vendor drift detected:", file=sys.stderr)
        for k in only_src:
            print(f"  missing in vendor: {k}", file=sys.stderr)
        for k in only_dst:
            print(f"  extra in vendor:   {k}", file=sys.stderr)
        for k in changed:
            print(f"  modified:          {k}", file=sys.stderr)

    if skill_src and skill_dst and skill_src.is_file():
        s_hash = hashlib.sha256(skill_src.read_bytes()).hexdigest()
        d_hash = hashlib.sha256(skill_dst.read_bytes()).hexdigest() if skill_dst.is_file() else ""
        if s_hash != d_hash:
            drifted = True
            print(f"Skill drift detected: {skill_src} != {skill_dst}", file=sys.stderr)

    if drifted:
        return 1
    print(f"Vendor and SKILL.md in sync ({len(dst_map)} core files + SKILL.md).")
    return 0


def sync_vendor(src: Path, dst: Path, *, skill_src: Path | None = None, skill_dst: Path | None = None) -> int:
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
    if skill_src and skill_dst and skill_src.is_file():
        skill_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(skill_src, skill_dst)
        print(f"Synced {skill_src} -> {skill_dst}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync canoncheck core and canonical SKILL.md into plugin")
    parser.add_argument("--src", default=str(DEFAULT_SRC), help="Path to canoncheck/src/canoncheck")
    parser.add_argument("--skill-src", default=str(DEFAULT_SKILL), help="Path to canonical SKILL.md")
    parser.add_argument("--check", action="store_true", help="Exit 1 if vendor/ or SKILL.md differs from core")
    parser.add_argument("--clean", action="store_true", help="Remove vendor/canoncheck")
    args = parser.parse_args()
    if args.clean:
        if VENDOR_DST.exists():
            shutil.rmtree(VENDOR_DST)
            print(f"Removed {VENDOR_DST}")
        return 0
    if args.check:
        return check_vendor(
            Path(args.src),
            VENDOR_DST,
            skill_src=Path(args.skill_src),
            skill_dst=PLUGIN_SKILL_DST,
        )
    return sync_vendor(
        Path(args.src),
        VENDOR_DST,
        skill_src=Path(args.skill_src),
        skill_dst=PLUGIN_SKILL_DST,
    )


if __name__ == "__main__":
    sys.exit(main())
