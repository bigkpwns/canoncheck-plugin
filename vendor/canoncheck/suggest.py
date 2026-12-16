"""Zero-token deterministic fact discovery (`canoncheck suggest <dir>`)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml

from .models import AuditSettings
from .security import validate_path
from .stores.markdown import is_excluded_path, iter_active_lines, parse_frontmatter

_LOCAL_URL_PAT = re.compile(r"https?://(?:127\.0\.0\.1|localhost):(\d{2,5})(?:/[^\s)`'\"]*)?")
_LAN_HOSTPORT_PAT = re.compile(r"\b([a-zA-Z0-9_-]+\.lan):(\d{2,5})\b")


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return s[:48] or "item"


def suggest_config(target_dir: str | Path, *, settings: AuditSettings | None = None) -> str:
    cfg = settings or AuditSettings()
    root = validate_path(target_dir, cfg.deny_path_substrings)
    if not root.is_dir():
        raise ValueError(f"Directory not found: {root}")

    stores: dict[str, Any] = {
        "docs": {
            "type": "markdown",
            "root": root.as_posix(),
            "ttl_days_default": 30,
        }
    }
    facts: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_skills = False
    local_ports: dict[int, str] = {}
    lan_targets: dict[tuple[str, int], str] = {}

    for cur_root, dirs, files in os.walk(root):
        cur_path = Path(cur_root)
        rel_dir = cur_path.relative_to(root).as_posix()
        kept: list[str] = []
        for d in sorted(dirs, key=str.lower):
            child = d if rel_dir == "." else f"{rel_dir}/{d}"
            if not is_excluded_path(f"{child}/", cfg.exclude_paths):
                kept.append(d)
        dirs[:] = kept

        for fname in sorted(files, key=str.lower):
            if not fname.lower().endswith(".md"):
                continue
            fpath = cur_path / fname
            rel = fpath.relative_to(root).as_posix()
            if is_excluded_path(rel, cfg.exclude_paths):
                continue
            if fname.lower() == "skill.md":
                seen_skills = True
                continue
            try:
                if fpath.stat().st_size > cfg.max_file_bytes:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            fm, _ = parse_frontmatter(text)
            if "last_verified" in fm:
                fid = f"doc.{_slug(Path(rel).stem)}.freshness"
                if fid not in seen_ids:
                    seen_ids.add(fid)
                    facts.append(
                        {
                            "id": fid,
                            "description": f"Verify freshness of {rel}",
                            "probe": None,
                            "stores": [
                                {
                                    "store": "docs",
                                    "file": rel,
                                    "max_age_days": 30,
                                }
                            ],
                        }
                    )

            for _, line in iter_active_lines(text, cfg.exclude_sections):
                for m in _LOCAL_URL_PAT.finditer(line):
                    port = int(m.group(1))
                    if 1 <= port <= 65535 and port not in local_ports:
                        local_ports[port] = rel
                for m in _LAN_HOSTPORT_PAT.finditer(line):
                    host = m.group(1).lower()
                    port = int(m.group(2))
                    if 1 <= port <= 65535 and (host, port) not in lan_targets:
                        lan_targets[(host, port)] = rel

    if seen_skills:
        stores["skills"] = {
            "type": "skills",
            "root": root.as_posix(),
            "check_broken_refs": True,
        }

    for port, rel in sorted(local_ports.items()):
        fid = f"local.port_{port}"
        if fid not in seen_ids:
            seen_ids.add(fid)
            facts.append(
                {
                    "id": fid,
                    "description": f"Local service port {port} referenced in {rel}",
                    "probe": {
                        "type": "tcp_port",
                        "host": "127.0.0.1",
                        "port": port,
                        "expect_open": True,
                        "reachability": "soft",
                    },
                    "stores": [],
                }
            )

    for (host, port), rel in sorted(lan_targets.items()):
        fid = f"lan.{_slug(host)}_{port}"
        if fid not in seen_ids:
            seen_ids.add(fid)
            facts.append(
                {
                    "id": fid,
                    "description": f"LAN endpoint {host}:{port} referenced in {rel}",
                    "probe": {
                        "type": "tcp_port",
                        "host": host,
                        "port": port,
                        "expect_open": True,
                        "reachability": "soft",
                    },
                    "stores": [],
                }
            )

    payload = {
        "version": 1,
        "settings": {
            "exclude_paths": list(cfg.exclude_paths),
            "exclude_sections": list(cfg.exclude_sections),
            "deny_path_substrings": list(cfg.deny_path_substrings),
            "redact_secrets": True,
        },
        "stores": stores,
        "facts": facts,
    }
    header = (
        f"# Suggested starter config generated by `canoncheck suggest` (0-token scan of {root.name}).\n"
        "# Review, trim, and add retired tombstones before enabling in cron.\n"
    )
    return header + yaml.safe_dump(payload, sort_keys=False)
