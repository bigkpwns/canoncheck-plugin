"""Repo-aware starter config generation (`canoncheck init --repo`).

Scans pyproject.toml, package.json, docker-compose.yml, .env.example, Makefile,
and agent instruction files to emit a lean starter canoncheck.yaml. Never emits
secret values: env facts capture key names only.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

import yaml

from .models import AuditSettings, StoreSpec
from .security import validate_path
from .stores.repo_refs import (
    DEFAULT_DOC_PATTERNS,
    RepoRefsStore,
    _iter_make_targets,
    _iter_run_commands,
    iter_command_texts,
    iter_doc_lines,
    iter_package_script_refs,
    parse_env_keys,
    parse_makefile,
    parse_package_json,
    parse_pyproject,
)

_MAX_FACTS = 8
_MAX_SCRIPT_FACTS = 2
_MAX_PORT_FACTS = 2
_MAX_ENV_FACTS = 2

_PY_DOC_PATTERN = r"(?i)\bpython\s+(?P<value>\d+\.\d+)"
_PY_DOC_RE = re.compile(_PY_DOC_PATTERN)
_NODE_DOC_PATTERN = r"(?i)\bnode(?:\.js)?\s+v?(?P<value>\d+)"
_NODE_DOC_RE = re.compile(_NODE_DOC_PATTERN)
_LOCAL_PORT_PATTERN = r"(?:localhost|127\.0\.0\.1):(?P<value>\d{1,5})\b"
_LOCAL_PORT_RE = re.compile(_LOCAL_PORT_PATTERN)
_SCRIPT_PORT_RE = re.compile(r"(?:--port(?:=|\s+)|-p\s+|PORT=)(?P<value>\d{1,5})\b")

_COMPOSE_NAMES = (
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
)
_NODE_VERSION_FILES = (".nvmrc", ".node-version")


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return s[:40] or "item"


def _read_text(path: Path) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _valid_port(raw: str) -> str | None:
    if not raw.isdigit():
        return None
    port = int(raw)
    if 1 <= port <= 65535:
        return str(port)
    return None


def generate_repo_config(
    directory: str | Path = ".", *, settings: AuditSettings | None = None
) -> str:
    cfg = settings or AuditSettings()
    root = validate_path(directory, cfg.deny_path_substrings)
    if not root.is_dir():
        raise ValueError(f"Directory not found: {root}")

    # Discover instruction docs using the same rules as the repo_refs store.
    probe_store = RepoRefsStore(
        StoreSpec(
            name="repo_refs",
            type="repo_refs",
            raw={"root": str(root)},
        ),
        cfg,
    )
    docs = probe_store.docs_files()
    doc_texts: list[tuple[str, str, str]] = []
    for rel, fpath in docs:
        text = _read_text(fpath)
        if text is None:
            continue
        active = "\n".join(
            line for _, line, _, _ in iter_doc_lines(text, cfg.exclude_sections)
        )
        doc_texts.append((rel, text, active))
    docs_text = "\n".join(active for _, _, active in doc_texts)

    stores: dict[str, Any] = {
        "repo_refs": {
            "type": "repo_refs",
            "root": ".",
            "docs": list(DEFAULT_DOC_PATTERNS),
        }
    }
    if doc_texts:
        stores["instructions"] = {
            "type": "flat_memory",
            "files": [rel for rel, _, _ in doc_texts],
        }

    facts: list[dict[str, Any]] = []
    used_ids: set[str] = set()

    def add_fact(fact: dict[str, Any]) -> None:
        if len(facts) >= _MAX_FACTS or fact["id"] in used_ids:
            return
        used_ids.add(fact["id"])
        facts.append(fact)

    # ---- runtime versions ------------------------------------------------
    py_raw = _read_text(root / "pyproject.toml")
    py_data: dict[str, Any] = {}
    if py_raw:
        try:
            loaded = tomllib.loads(py_raw)
            if isinstance(loaded, dict):
                py_data = loaded
        except (tomllib.TOMLDecodeError, ValueError):
            py_data = {}

    python_toml_path: str | None = None
    project = py_data.get("project")
    if isinstance(project, dict) and isinstance(project.get("requires-python"), str):
        python_toml_path = "project.requires-python"
    else:
        tool = py_data.get("tool")
        poetry = tool.get("poetry") if isinstance(tool, dict) else None
        if isinstance(poetry, dict):
            deps = poetry.get("dependencies")
            if isinstance(deps, dict) and isinstance(deps.get("python"), str):
                python_toml_path = "tool.poetry.dependencies.python"

    if doc_texts and _PY_DOC_RE.search(docs_text):
        if python_toml_path:
            add_fact(
                {
                    "id": "repo.python_version",
                    "description": "Documented Python version matches pyproject.toml",
                    "probe": {
                        "type": "file_value",
                        "path": "pyproject.toml",
                        "toml_path": python_toml_path,
                        "regex": r"[^\d]*(?P<value>\d+\.\d+)",
                    },
                    "stores": [
                        {"store": "instructions", "pattern": _PY_DOC_PATTERN}
                    ],
                }
            )
        else:
            for name in (".python-version",):
                raw_ver = _read_text(root / name)
                if raw_ver and re.search(r"\d+\.\d+", raw_ver):
                    add_fact(
                        {
                            "id": "repo.python_version",
                            "description": f"Documented Python version matches {name}",
                            "probe": {
                                "type": "file_value",
                                "path": name,
                                "regex": r"[^\d]*(?P<value>\d+\.\d+)",
                            },
                            "stores": [
                                {"store": "instructions", "pattern": _PY_DOC_PATTERN}
                            ],
                        }
                    )
                    break

    pkg_raw = _read_text(root / "package.json")
    pkg_data: dict[str, Any] = {}
    if pkg_raw:
        try:
            loaded = json.loads(pkg_raw)
            if isinstance(loaded, dict):
                pkg_data = loaded
        except (json.JSONDecodeError, ValueError):
            pkg_data = {}

    node_probe: dict[str, Any] | None = None
    node_desc = ""
    engines = pkg_data.get("engines")
    if isinstance(engines, dict) and isinstance(engines.get("node"), str):
        node_probe = {
            "type": "file_value",
            "path": "package.json",
            "json_path": "engines.node",
            "regex": r"[^\d]*(?P<value>\d+)",
        }
        node_desc = "Documented Node major version matches package.json engines.node"
    else:
        for name in _NODE_VERSION_FILES:
            raw_node = _read_text(root / name)
            if raw_node and re.search(r"\d+", raw_node):
                node_probe = {
                    "type": "file_value",
                    "path": name,
                    "regex": r"[^\d]*(?P<value>\d+)",
                }
                node_desc = f"Documented Node major version matches {name}"
                break
    if doc_texts and node_probe and _NODE_DOC_RE.search(docs_text):
        add_fact(
            {
                "id": "repo.node_version",
                "description": node_desc,
                "probe": node_probe,
                "stores": [{"store": "instructions", "pattern": _NODE_DOC_PATTERN}],
            }
        )

    # ---- declared scripts ------------------------------------------------
    pkg_scripts: set[str] = set()
    if pkg_raw:
        pkg_scripts, _ = parse_package_json(pkg_raw)
    py_scripts: set[str] = set()
    py_script_paths: dict[str, str] = {}
    if isinstance(project, dict) and isinstance(project.get("scripts"), dict):
        for name in project["scripts"]:
            key = str(name)
            py_scripts.add(key)
            py_script_paths[key] = f"project.scripts.{key}"
    tool = py_data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict) and isinstance(poetry.get("scripts"), dict):
        for name in poetry["scripts"]:
            key = str(name)
            py_scripts.add(key)
            py_script_paths.setdefault(key, f"tool.poetry.scripts.{key}")
    make_name: str | None = None
    make_targets: set[str] = set()
    for candidate in ("Makefile", "makefile", "GNUmakefile"):
        raw_make = _read_text(root / candidate)
        if raw_make is not None:
            make_name = candidate
            make_targets = parse_makefile(raw_make)
            break

    pkg_refs: list[str] = []
    py_refs: list[str] = []
    make_refs: list[str] = []
    for _, raw_text, _active in doc_texts:
        for _, cmd in iter_command_texts(raw_text, cfg.exclude_sections):
            for _manager, name in iter_package_script_refs(cmd):
                if name in pkg_scripts and name not in pkg_refs:
                    pkg_refs.append(name)
            for name in _iter_run_commands(cmd):
                if name in py_scripts and name not in py_refs:
                    py_refs.append(name)
            if make_targets:
                for target in _iter_make_targets(cmd):
                    if target in make_targets and target not in make_refs:
                        make_refs.append(target)

    script_facts = 0
    for name in pkg_refs:
        if script_facts >= _MAX_SCRIPT_FACTS or "." in name:
            continue
        add_fact(
            {
                "id": f"repo.script.pkg_{_slug(name)}",
                "description": f"Documented package.json script '{name}' is declared",
                "probe": {
                    "type": "file_value",
                    "path": "package.json",
                    "json_path": f"scripts.{name}",
                },
                "stores": [],
            }
        )
        script_facts += 1
    for name in py_refs:
        if script_facts >= _MAX_SCRIPT_FACTS or "." in name:
            continue
        add_fact(
            {
                "id": f"repo.script.py_{_slug(name)}",
                "description": f"Documented pyproject console script '{name}' is declared",
                "probe": {
                    "type": "file_value",
                    "path": "pyproject.toml",
                    "toml_path": py_script_paths[name],
                },
                "stores": [],
            }
        )
        script_facts += 1
    for target in make_refs:
        if script_facts >= _MAX_SCRIPT_FACTS:
            continue
        add_fact(
            {
                "id": f"repo.script.make_{_slug(target)}",
                "description": f"Documented Makefile target '{target}' is declared",
                "probe": {
                    "type": "file_value",
                    "path": make_name or "Makefile",
                    "regex": rf"(?m)^\s*{re.escape(target)}\s*::?",
                },
                "stores": [],
            }
        )
        script_facts += 1

    # ---- dev ports -------------------------------------------------------
    doc_port_files: dict[str, list[str]] = {}
    documented_ports: set[str] = set()
    for rel, _, active in doc_texts:
        found: list[str] = []
        for m in _LOCAL_PORT_RE.finditer(active):
            port = _valid_port(m.group("value"))
            if port and port not in found:
                found.append(port)
        if found:
            doc_port_files[rel] = found
            documented_ports.update(found)

    port_facts = 0
    emitted_ports: set[str] = set()

    def add_port_fact(
        label: str,
        fact_id: str,
        description: str,
        probe: dict[str, Any],
        port: str,
    ) -> None:
        nonlocal port_facts
        if port_facts >= _MAX_PORT_FACTS or port in emitted_ports:
            return
        assertions: list[dict[str, Any]] = []
        for rel, ports in sorted(doc_port_files.items()):
            if port in ports:
                assertions.append(
                    {
                        "store": "instructions",
                        "file": rel,
                        "pattern": _LOCAL_PORT_PATTERN,
                        "match_mode": "any",
                    }
                )
        if not assertions:
            return
        add_fact(
            {
                "id": fact_id,
                "description": description,
                "probe": probe,
                "stores": assertions,
            }
        )
        emitted_ports.add(port)
        port_facts += 1

    compose_name = next(
        (n for n in _COMPOSE_NAMES if _read_text(root / n) is not None), None
    )
    if compose_name:
        compose_raw = _read_text(root / compose_name) or ""
        try:
            compose_data = yaml.safe_load(compose_raw)
        except yaml.YAMLError:
            compose_data = None
        services = (
            compose_data.get("services") if isinstance(compose_data, dict) else None
        )
        if isinstance(services, dict):
            for svc_name in sorted(services, key=str):
                if "." in str(svc_name):
                    continue
                svc = services[svc_name]
                ports = svc.get("ports") if isinstance(svc, dict) else None
                if not isinstance(ports, list):
                    continue
                for idx, item in enumerate(ports):
                    port: str | None = None
                    probe: dict[str, Any] | None = None
                    if isinstance(item, dict):
                        published = item.get("published")
                        if published is not None:
                            m = re.search(r"\d+", str(published))
                            if m:
                                port = _valid_port(m.group(0))
                            if port:
                                probe = {
                                    "type": "file_value",
                                    "path": compose_name,
                                    "yaml_path": f"services.{svc_name}.ports.{idx}.published",
                                    "regex": r"(?P<value>\d+)",
                                }
                    elif isinstance(item, (str, int)):
                        raw_item = str(item).split("/", 1)[0].strip()
                        if ":" in raw_item and "[" not in raw_item:
                            parts = raw_item.split(":")
                            if len(parts) >= 2:
                                port = _valid_port(parts[-2])
                            if port:
                                probe = {
                                    "type": "file_value",
                                    "path": compose_name,
                                    "yaml_path": f"services.{svc_name}.ports.{idx}",
                                    "regex": r"(?:^|:)(?P<value>\d+)(?=:)",
                                }
                    if not port or not probe or port not in documented_ports:
                        continue
                    label = f"{compose_name} service '{svc_name}'"
                    add_port_fact(
                        label,
                        f"repo.port.compose_{_slug(str(svc_name))}_{port}",
                        f"Documented local port {port} matches {label}",
                        probe,
                        port,
                    )

    pkg_scripts_raw = pkg_data.get("scripts")
    if isinstance(pkg_scripts_raw, dict):
        for name in sorted(pkg_scripts_raw, key=str):
            if "." in str(name) or port_facts >= _MAX_PORT_FACTS:
                continue
            command = str(pkg_scripts_raw[name])
            m = _SCRIPT_PORT_RE.search(command)
            if not m:
                continue
            port = _valid_port(m.group("value"))
            if not port or port not in documented_ports:
                continue
            add_port_fact(
                f"package.json script '{name}'",
                f"repo.port.script_{_slug(str(name))}_{port}",
                f"Documented local port {port} matches package.json script '{name}'",
                {
                    "type": "file_value",
                    "path": "package.json",
                    "json_path": f"scripts.{name}",
                    "regex": r"(?:--port(?:=|\s+)|-p\s+|PORT=)(?P<value>\d{1,5})\b",
                },
                port,
            )

    # ---- .env.example keys (names only, never values) -------------------
    env_raw = _read_text(root / ".env.example")
    env_keys = parse_env_keys(env_raw) if env_raw is not None else []
    if env_keys:
        documented_keys = [
            key
            for key in env_keys
            if re.search(
                rf"(?<![A-Za-z0-9_]){re.escape(key)}(?![A-Za-z0-9_])", docs_text
            )
        ]
        env_fact_count = 0
        for key in documented_keys[:_MAX_ENV_FACTS]:
            add_fact(
                {
                    "id": f"repo.env.{_slug(key)}",
                    "description": f"Documented env var {key} is declared in .env.example",
                    "probe": {
                        "type": "file_value",
                        "path": ".env.example",
                        "regex": rf"(?m)^(?:#\s*)?(?:export\s+)?(?P<value>{re.escape(key)})\s*=",
                    },
                    "stores": [
                        {"store": "instructions", "expect_present": True}
                    ],
                }
            )
            env_fact_count += 1
        if env_fact_count == 0:
            add_fact(
                {
                    "id": "repo.env_keys",
                    "description": ".env.example declares environment keys (names only)",
                    "probe": {
                        "type": "file_value",
                        "path": ".env.example",
                        "regex": r"(?m)^(?:#\s*)?(?:export\s+)?(?P<value>[A-Za-z_][A-Za-z0-9_]*)\s*=",
                    },
                    "stores": [],
                }
            )

    if env_raw is not None:
        stores["repo_refs"]["env_file"] = ".env.example"

    payload = {
        "version": 1,
        "settings": {
            "exclude_sections": list(cfg.exclude_sections),
            "redact_secrets": True,
            "default_timeout_seconds": 5,
        },
        "stores": stores,
        "facts": facts[:_MAX_FACTS],
    }
    header = (
        "# Starter config generated by `canoncheck init --repo` (0-token scan).\n"
        "# Review fact ids and add ignore_patterns before enabling in CI or hooks.\n"
    )
    return header + yaml.safe_dump(payload, sort_keys=False, allow_unicode=False)
