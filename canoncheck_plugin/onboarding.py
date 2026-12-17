"""Zero-secret Hermes profile auto-onboarding for `hermes canoncheck init --hermes`."""

from __future__ import annotations

import json
import re
import urllib.parse
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

_CRITICAL_CRON_PAT = re.compile(r"\b(backup|canoncheck|security|health|update|watchdog)\b", re.IGNORECASE)
_ENDPOINT_PAT = re.compile(
    r"\b(127\.0\.0\.1|localhost|[a-zA-Z0-9_-]+\.lan|(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[0-1])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d{1,3}\.\d{1,3}):(\d{2,5})\b"
)
_HTTPS_HOST_PAT = re.compile(r"https://([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]{2,})+)")
_IGNORED_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.test",
        "github.com",
        "raw.githubusercontent.com",
        "gitlab.com",
        "pypi.org",
        "npmjs.com",
        "python.org",
        "cloudflare.com",
        "letsencrypt.org",
        "anthropic.com",
        "openai.com",
        "google.com",
        "hermesagent.com",
        "tailscale.com",
        "linkedin.com",
        "youtube.com",
    }
)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:40] or "item"


def _is_custom_https_host(host: str) -> bool:
    h = host.lower().strip(".")
    if not h or "." not in h or h.endswith((".lan", ".local", ".internal", ".test", ".localhost")):
        return False
    if h in _IGNORED_DOMAINS or any(h.endswith(f".{d}") for d in _IGNORED_DOMAINS):
        return False
    return not bool(re.fullmatch(r"\d+(?:\.\d+){3}", h))


def _safe_yaml_load(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
        return loaded if isinstance(loaded, dict) else {}
    except (OSError, yaml.YAMLError):
        return {}


def _load_jobs(jobs_path: Path) -> list[dict[str, Any]]:
    if not jobs_path.is_file():
        return []
    try:
        data = json.loads(jobs_path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    raw = data.get("jobs", []) if isinstance(data, dict) else data if isinstance(data, list) else []
    return [j for j in raw if isinstance(j, dict)]


def _detect_cron_timezone(jobs_path: Path) -> tuple[bool, str]:
    if not jobs_path.is_file():
        return False, ""
    jobs = _load_jobs(jobs_path)
    tzs = [
        str(j.get("timezone")).strip()
        for j in jobs
        if j.get("enabled") and j.get("timezone")
    ]
    if not tzs:
        return True, ""
    most_common = Counter(tzs).most_common(1)[0][0]
    return True, most_common


def _https_host_from_url(raw_url: str) -> str | None:
    if not raw_url.startswith("https://"):
        return None
    parsed = urllib.parse.urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    return host if _is_custom_https_host(host) else None


def _detect_store_https_host(sname: str, sspec: dict[str, Any]) -> str | None:
    """Extract only the public HTTPS hostname from store config (never reads api_key)."""
    endpoint = str(sspec.get("endpoint") or "").strip()
    if endpoint:
        return _https_host_from_url(endpoint)
    if sname == "openviking" and sspec.get("config_path"):
        conf_path = Path(str(sspec["config_path"])).expanduser()
        if conf_path.is_file():
            try:
                data = json.loads(conf_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(data, dict):
                    return _https_host_from_url(str(data.get("url") or "").strip())
            except (OSError, json.JSONDecodeError):
                return None
    return None


def _detect_external_memory_store(home: Path, cfg: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """Detect the active `memory.provider` without ever reading `.env` or copying secrets."""
    mem = cfg.get("memory")
    if not isinstance(mem, dict):
        return None
    provider = str(mem.get("provider") or "").strip().lower()

    if provider == "openviking" or (not provider and isinstance(mem.get("openviking"), dict)):
        ov = mem.get("openviking") if isinstance(mem.get("openviking"), dict) else {}
        raw_path = str(ov.get("ovcli_config_path") or "").strip()
        store: dict[str, Any] = {
            "type": "openviking",
            "limit": 10,
            "score_threshold": 0.15,
            "timeout": 10,
            "reachability": "soft",
            "exclude_uri_substrings": ["/memories/events/"],
        }
        if raw_path and Path(raw_path).expanduser().is_file():
            store["config_path"] = Path(raw_path).expanduser().as_posix()
            return "openviking", store
        endpoint = str(ov.get("endpoint") or "").strip()
        if endpoint.startswith(("http://", "https://")) and "@" not in endpoint:
            store["endpoint"] = endpoint
            return "openviking", store
        if provider == "openviking":
            return "openviking", store
        return None

    if provider == "mem0":
        m0 = mem.get("mem0") if isinstance(mem.get("mem0"), dict) else {}
        store = {
            "type": "mem0",
            "api_key_env": "MEM0_API_KEY",
            "reachability": "soft",
        }
        user_id = str(m0.get("user_id") or "").strip()
        if user_id:
            store["user_id"] = user_id
        return "mem0", store

    if provider == "supermemory":
        return "supermemory", {
            "type": "supermemory",
            "api_key_env": "SUPERMEMORY_API_KEY",
            "reachability": "soft",
        }

    if provider == "hindsight":
        hs = mem.get("hindsight") if isinstance(mem.get("hindsight"), dict) else {}
        store = {
            "type": "hindsight",
            "api_key_env": "HINDSIGHT_API_KEY",
            "reachability": "soft",
        }
        endpoint = str(hs.get("endpoint") or hs.get("base_url") or "").strip()
        if endpoint.startswith(("http://", "https://")) and "@" not in endpoint:
            bank = str(hs.get("bank_id") or "default").strip()
            store["endpoint"] = f"{endpoint.rstrip('/')}/v1/default/banks/{bank}/memories/recall"
        return "hindsight", store

    if provider == "holographic":
        holo_dir = home / "holographic"
        if holo_dir.is_dir():
            dbs = sorted(
                list(holo_dir.glob("*.db")) + list(holo_dir.glob("*.sqlite")) + list(holo_dir.glob("*.sqlite3"))
            )
            if dbs:
                return "holographic", {
                    "type": "sqlite_query",
                    "db_path": dbs[0].as_posix(),
                    "query": "SELECT id, content FROM memories WHERE content LIKE :pattern",
                    "reachability": "soft",
                }
        return None

    return None


def generate_hermes_config(hermes_home: Path, *, user_home: Path | None = None) -> str:
    """Inspect a Hermes profile read-only and emit a ready-to-run canoncheck.yaml.

    Never reads `.env` or copies secrets into the generated YAML.
    """
    home = hermes_home.expanduser().resolve(strict=False)
    uhome = (user_home or Path.home()).expanduser().resolve(strict=False)
    cfg = _safe_yaml_load(home / "config.yaml")

    stores: dict[str, Any] = {}
    facts: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _add_fact(fact: dict[str, Any]) -> None:
        fid = str(fact.get("id") or "")
        if fid and fid not in seen_ids:
            seen_ids.add(fid)
            facts.append(fact)

    skills_dir = home / "skills"
    if skills_dir.is_dir():
        stores["hermes_skills"] = {
            "type": "skills",
            "root": skills_dir.as_posix(),
            "check_broken_refs": False,
        }

    # Sibling agent stores (Antigravity / Claude Code) when present on host
    agy_dir = uhome / ".gemini" / "config"
    agy_skills = agy_dir / "skills"
    if agy_skills.is_dir():
        stores["agy_skills"] = {
            "type": "skills",
            "root": agy_skills.as_posix(),
            "check_broken_refs": False,
        }
    agy_core_paths = [
        p.as_posix()
        for p in (
            agy_dir / "mcp_config.json",
            agy_dir / "plugins" / "canoncheck" / "mcp_config.json",
            agy_dir / "rules" / "swarm-hermes.md",
        )
        if p.is_file()
    ]
    if agy_core_paths:
        _add_fact(
            {
                "id": "agy.core_files",
                "description": "Verify local Antigravity plugin/MCP config files exist",
                "tags": ["agy"],
                "probe": {"type": "file_exists", "paths": agy_core_paths},
                "stores": [],
            }
        )

    claude_md = uhome / ".claude" / "CLAUDE.md"
    if claude_md.is_file():
        stores["claude_memory"] = {
            "type": "flat_memory",
            "files": [claude_md.as_posix()],
        }

    mem_file = home / "memories" / "MEMORY.md"
    if mem_file.is_file():
        stores["hermes_memory"] = {
            "type": "flat_memory",
            "files": [mem_file.as_posix()],
        }

    detected = _detect_external_memory_store(home, cfg)
    if detected is not None:
        sname, sspec = detected
        stores[sname] = sspec
        tls_host = _detect_store_https_host(sname, sspec)
        if tls_host:
            _add_fact(
                {
                    "id": f"edge.tls_{_slug(sname)}",
                    "description": f"TLS certificate validity for {sname} ({tls_host}; raise min_days_valid for 90-day certs)",
                    "tags": ["edge", "security"],
                    "probe": {
                        "type": "tls_cert",
                        "host": tls_host,
                        "port": 443,
                        "min_days_valid": 2,
                        "ipv4_only": True,
                        "reachability": "soft",
                    },
                    "stores": [],
                }
            )

    req_paths: list[str] = []
    if (home / "config.yaml").is_file():
        req_paths.append((home / "config.yaml").as_posix())
    if mem_file.is_file():
        req_paths.append(mem_file.as_posix())
    if req_paths:
        _add_fact(
            {
                "id": "hermes.profile_files",
                "description": "Verify core Hermes profile config and memory files exist",
                "tags": ["hermes"],
                "probe": {"type": "file_exists", "paths": req_paths},
                "stores": [],
            }
        )

    jobs_path = home / "cron" / "jobs.json"
    has_jobs, common_tz = _detect_cron_timezone(jobs_path)
    if has_jobs and common_tz:
        _add_fact(
            {
                "id": "hermes.cron_timezone",
                "description": f"Every enabled cron job pins {common_tz} timezone",
                "tags": ["hermes", "cron"],
                "probe": {
                    "type": "file_value",
                    "path": jobs_path.as_posix(),
                    "json_all_match": {
                        "where": {"enabled": True},
                        "assert": {"timezone": common_tz},
                        "min_matches": 1,
                    },
                },
                "stores": [],
            }
        )

    # Surface up to 3 critical enabled crons (backup/security/health/update/canoncheck)
    crit_added = 0
    for job in _load_jobs(jobs_path):
        if crit_added >= 3:
            break
        jid = str(job.get("id") or "").strip()
        jname = str(job.get("name") or "").strip()
        if jid and jname and job.get("enabled") and _CRITICAL_CRON_PAT.search(jname):
            _add_fact(
                {
                    "id": f"hermes.cron.{_slug(jname)}",
                    "description": f"Verify critical cron '{jname}' ({jid}) stays enabled",
                    "tags": ["hermes", "cron"],
                    "probe": {
                        "type": "file_value",
                        "path": jobs_path.as_posix(),
                        "json_all_match": {
                            "where": {"id": jid},
                            "assert": {"enabled": True},
                            "min_matches": 1,
                        },
                    },
                    "stores": [],
                }
            )
            crit_added += 1

    # Scan MEMORY.md (read-only) for LAN/Tailscale service ports & self-hosted HTTPS domains
    if mem_file.is_file():
        try:
            mem_text = mem_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            mem_text = ""
        endpoints: list[tuple[str, int]] = []
        seen_ep: set[tuple[str, int]] = set()
        for m in _ENDPOINT_PAT.finditer(mem_text):
            ep_host = "127.0.0.1" if m.group(1).lower() == "localhost" else m.group(1).lower()
            ep_port = int(m.group(2))
            if 1 <= ep_port <= 65535 and (ep_host, ep_port) not in seen_ep:
                seen_ep.add((ep_host, ep_port))
                endpoints.append((ep_host, ep_port))
        for ep_host, ep_port in endpoints[:4]:
            _add_fact(
                {
                    "id": f"fleet.port_{_slug(ep_host)}_{ep_port}",
                    "description": f"Service endpoint {ep_host}:{ep_port} referenced in MEMORY.md",
                    "tags": ["fleet"],
                    "probe": {
                        "type": "tcp_port",
                        "host": ep_host,
                        "port": ep_port,
                        "expect_open": True,
                        "ipv4_only": True,
                        "reachability": "soft",
                    },
                    "stores": [],
                }
            )

        domains: list[str] = []
        seen_dom: set[str] = set()
        for m in _HTTPS_HOST_PAT.finditer(mem_text):
            dom = m.group(1).lower()
            if _is_custom_https_host(dom) and dom not in seen_dom:
                seen_dom.add(dom)
                domains.append(dom)
        for dom in domains[:3]:
            _add_fact(
                {
                    "id": f"edge.tls_{_slug(dom)}",
                    "description": f"TLS certificate validity for {dom} referenced in MEMORY.md (raise min_days_valid for 90-day certs)",
                    "tags": ["edge", "security"],
                    "probe": {
                        "type": "tls_cert",
                        "host": dom,
                        "port": 443,
                        "min_days_valid": 2,
                        "ipv4_only": True,
                        "reachability": "soft",
                    },
                    "stores": [],
                }
            )

    if not facts:
        _add_fact(
            {
                "id": "hermes.home_check",
                "description": "Starter static assertion (customize with your docs and tombstones)",
                "tags": ["hermes"],
                "probe": {"type": "static", "value": "ok"},
                "stores": [],
            }
        )

    doc = {
        "version": 1,
        "settings": {
            "exclude_paths": [
                "**/40_Archive/**",
                "**/Retired/**",
                "**/.obsidian/**",
                "**/.git/**",
            ],
            "exclude_sections": [
                "History",
                "Changelog",
                "Archive",
                "Pre-Migration",
                "Retired",
            ],
            "deny_path_substrings": ["OneDrive"],
            "redact_secrets": True,
            "default_timeout_seconds": 8,
        },
        "stores": stores,
        "facts": facts,
    }
    header = (
        "# Auto-generated by `hermes canoncheck init --hermes` (read-only inspection, zero secrets).\n"
        "# Next steps:\n"
        "#   1. Run `hermes canoncheck suggest <path-to-obsidian-or-docs>` to discover runbook freshness, SSH, and TLS checks.\n"
        "#   2. Keep 5-20 hard invariants that actually break things, tune min_days_valid for short-lived certs, and add retired tombstones.\n"
        "#   3. Use `/canoncheck pending` (or `/canoncheck pending review`) to vet staged Hermes background-review memory edits before approving.\n"
        "#   4. For coding repos, run `canoncheck init --repo` inside each repo to audit AGENTS.md / CLAUDE.md / README.md.\n"
    )
    return header + yaml.safe_dump(doc, sort_keys=False)
