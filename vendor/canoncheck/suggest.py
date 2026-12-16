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
_PRIVATE_IP_PORT_PAT = re.compile(
    r"\b((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[0-1])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d{1,3}\.\d{1,3}):(\d{2,5})\b"
)
_HTTPS_HOST_PAT = re.compile(r"https://([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]{2,})+)")
_SSH_CMD_PAT = re.compile(
    r"\bssh(?:\s+-[46AaCfGgKkMNnqsTtVvXxYy]+|\s+-[a-zA-Z]\s+\S+)*\s+((?:[a-zA-Z0-9._-]+@)?(?:[a-zA-Z0-9_-]+\.lan|(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[0-1])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d{1,3}\.\d{1,3}))\b"
)
_IGNORED_PUBLIC_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.test",
        "github.com",
        "raw.githubusercontent.com",
        "api.github.com",
        "gitlab.com",
        "pypi.org",
        "npmjs.com",
        "registry.npmjs.org",
        "nodejs.org",
        "python.org",
        "docs.python.org",
        "developer.mozilla.org",
        "cloudflare.com",
        "developers.cloudflare.com",
        "letsencrypt.org",
        "anthropic.com",
        "openai.com",
        "google.com",
        "developers.google.com",
        "cloud.google.com",
        "hermesagent.com",
        "w3.org",
        "ietf.org",
        "schema.org",
        "json-schema.org",
        "shields.io",
        "img.shields.io",
        "youtube.com",
        "youtu.be",
        "linkedin.com",
        "reddit.com",
        "wikipedia.org",
        "en.wikipedia.org",
        "x.com",
        "twitter.com",
        "npmjs.org",
        "docker.com",
        "hub.docker.com",
        "tailscale.com",
    }
)


def _is_candidate_public_domain(host: str) -> bool:
    h = host.lower().strip(".")
    if not h or "." not in h or h.endswith((".lan", ".local", ".internal", ".test", ".invalid", ".localhost")):
        return False
    if h in _IGNORED_PUBLIC_DOMAINS:
        return False
    if any(h.endswith(f".{d}") for d in _IGNORED_PUBLIC_DOMAINS):
        return False
    if re.fullmatch(r"\d+(?:\.\d+){3}", h):
        return False
    return True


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
    private_targets: dict[tuple[str, int], str] = {}
    https_domains: dict[str, set[str]] = {}
    ssh_targets: dict[str, str] = {}
    dated_doc_pat = re.compile(r"\b20\d{2}-\d{2}-\d{2}\b")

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
            if "last_verified" in fm and not dated_doc_pat.search(Path(rel).stem):
                fid = f"doc.{_slug(Path(rel).stem)}.freshness"
                if fid not in seen_ids:
                    seen_ids.add(fid)
                    facts.append(
                        {
                            "id": fid,
                            "description": f"Verify freshness of {rel}",
                            "tags": ["docs"],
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
                for m in _PRIVATE_IP_PORT_PAT.finditer(line):
                    host = m.group(1)
                    port = int(m.group(2))
                    if 1 <= port <= 65535 and (host, port) not in private_targets:
                        private_targets[(host, port)] = rel
                for m in _HTTPS_HOST_PAT.finditer(line):
                    host = m.group(1).lower()
                    if _is_candidate_public_domain(host):
                        https_domains.setdefault(host, set()).add(rel)
                for m in _SSH_CMD_PAT.finditer(line):
                    target = m.group(1).strip()
                    if target and target not in ssh_targets:
                        ssh_targets[target] = rel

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
                    "tags": ["fleet"],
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
                    "tags": ["fleet"],
                    "probe": {
                        "type": "tcp_port",
                        "host": host,
                        "port": port,
                        "expect_open": True,
                        "ipv4_only": True,
                        "reachability": "soft",
                    },
                    "stores": [],
                }
            )

    for (host, port), rel in sorted(private_targets.items())[:8]:
        fid = f"net.{_slug(host)}_{port}"
        if fid not in seen_ids:
            seen_ids.add(fid)
            facts.append(
                {
                    "id": fid,
                    "description": f"Private/VPN endpoint {host}:{port} referenced in {rel}",
                    "tags": ["fleet"],
                    "probe": {
                        "type": "tcp_port",
                        "host": host,
                        "port": port,
                        "expect_open": True,
                        "ipv4_only": True,
                        "reachability": "soft",
                    },
                    "stores": [],
                }
            )

    for target, rel in sorted(ssh_targets.items())[:6]:
        fid = f"ssh.{_slug(target)}"
        if fid not in seen_ids:
            seen_ids.add(fid)
            facts.append(
                {
                    "id": fid,
                    "description": f"SSH reachability for {target} referenced in {rel}",
                    "tags": ["fleet"],
                    "probe": {
                        "type": "ssh_command",
                        "hosts": [target],
                        "ipv4_only": True,
                        "reachability": "soft",
                        "cmd": "hostname",
                    },
                    "stores": [],
                }
            )

    # Prefer domains referenced across multiple notes (self-hosted/core services over one-off citations).
    ranked_domains = sorted(https_domains.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    multi_doc_domains = [(h, sorted(rels)) for h, rels in ranked_domains if len(rels) > 1]
    selected_domains = multi_doc_domains[:6] if multi_doc_domains else [(h, sorted(rels)) for h, rels in ranked_domains[:6]]

    for host, rels in selected_domains:
        rel_desc = rels[0] if len(rels) == 1 else f"{rels[0]} (+{len(rels) - 1} more)"
        tls_id = f"edge.tls_{_slug(host)}"
        if tls_id not in seen_ids:
            seen_ids.add(tls_id)
            facts.append(
                {
                    "id": tls_id,
                    "description": f"TLS certificate validity for {host} referenced in {rel_desc} (raise min_days_valid for 90-day certs)",
                    "tags": ["edge", "security"],
                    "probe": {
                        "type": "tls_cert",
                        "host": host,
                        "port": 443,
                        "min_days_valid": 2,
                        "ipv4_only": True,
                        "reachability": "soft",
                    },
                    "stores": [],
                }
            )
        dns_id = f"edge.dns_{_slug(host)}"
        if dns_id not in seen_ids:
            seen_ids.add(dns_id)
            facts.append(
                {
                    "id": dns_id,
                    "description": f"Public DoH A record resolves for {host} referenced in {rel_desc}",
                    "tags": ["edge"],
                    "probe": {
                        "type": "dns_doh",
                        "name": host,
                        "record_type": "A",
                        "provider": "cloudflare",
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
        "# Review, trim to the 5-15 invariants that matter, tune min_days_valid for short-lived certs, and add retired tombstones.\n"
    )
    return header + yaml.safe_dump(payload, sort_keys=False)
