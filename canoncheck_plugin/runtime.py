"""Profile-scoped config resolution and lazy core `canoncheck` library loader."""

from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path
from typing import Any

import yaml

PLUGIN_NAME = "canoncheck"
DEFAULT_CONFIG_NAME = "canoncheck.yaml"
_PLUGIN_ROOT = Path(__file__).resolve().parent.parent


class CoreLibraryMissingError(RuntimeError):
    """Raised when the standalone `canoncheck` library cannot be imported."""


def get_hermes_home() -> Path:
    try:
        from hermes_constants import get_hermes_home as _hermes_home

        return Path(_hermes_home())
    except Exception:
        pass
    explicit = os.environ.get("HERMES_HOME")
    if explicit:
        return Path(explicit).expanduser()
    local = os.environ.get("LOCALAPPDATA")
    if local and (Path(local) / "hermes").is_dir():
        return Path(local) / "hermes"
    return Path.home() / ".hermes"


def load_plugin_settings(*, hermes_home: Path | None = None) -> dict[str, Any]:
    home = hermes_home or get_hermes_home()
    cfg_file = home / "config.yaml"
    settings: dict[str, Any] = {}
    if cfg_file.is_file():
        try:
            data = yaml.safe_load(cfg_file.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            data = None
        if isinstance(data, dict):
            plugins_block = data.get("plugins")
            if isinstance(plugins_block, dict):
                entries = plugins_block.get("entries")
                if isinstance(entries, dict) and isinstance(entries.get(PLUGIN_NAME), dict):
                    entry_settings = entries[PLUGIN_NAME].get("settings")
                    if isinstance(entry_settings, dict):
                        settings.update(entry_settings)
                p_cfg = plugins_block.get("config")
                if isinstance(p_cfg, dict) and isinstance(p_cfg.get(PLUGIN_NAME), dict):
                    settings.update(p_cfg[PLUGIN_NAME])
            if isinstance(data.get(PLUGIN_NAME), dict):
                settings.update(data[PLUGIN_NAME])
    return settings


def ensure_core_importable(*, settings: dict[str, Any] | None = None) -> Any:
    """Import and return the `canoncheck` core package, searching configured/dev paths."""
    try:
        return importlib.import_module("canoncheck")
    except ModuleNotFoundError:
        pass

    cfg = settings if settings is not None else load_plugin_settings()
    candidates: list[Path] = []
    env_src = os.environ.get("CANONCHECK_SRC_PATH", "").strip()
    if env_src:
        candidates.append(Path(env_src).expanduser())
    cfg_src = str(cfg.get("canoncheck_src_path", "") or "").strip()
    if cfg_src:
        candidates.append(Path(cfg_src).expanduser())
    candidates.append(_PLUGIN_ROOT.parent / "canoncheck" / "src")
    candidates.append(_PLUGIN_ROOT / "vendor")

    for candidate in candidates:
        resolved = candidate.resolve(strict=False)
        if (resolved / "canoncheck" / "__init__.py").is_file():
            as_str = str(resolved)
            if as_str not in sys.path:
                sys.path.insert(0, as_str)
            try:
                return importlib.import_module("canoncheck")
            except ModuleNotFoundError:
                continue

    raise CoreLibraryMissingError(
        "Core `canoncheck` package is not installed. Install `canoncheck` into this Python "
        "environment or set `canoncheck_src_path` (or CANONCHECK_SRC_PATH) to `canoncheck/src`."
    )


def resolve_config_path(
    explicit_path: str | None = None,
    *,
    hermes_home: Path | None = None,
    settings: dict[str, Any] | None = None,
    cwd: Path | None = None,
) -> Path:
    """Resolve the active canoncheck YAML path with profile isolation and path guards."""
    home = hermes_home or get_hermes_home()
    cfg = settings if settings is not None else load_plugin_settings(hermes_home=home)

    raw = (
        (explicit_path or "").strip()
        or os.environ.get("CANONCHECK_CONFIG", "").strip()
        or str(cfg.get("config_path", "") or "").strip()
        or DEFAULT_CONFIG_NAME
    )

    p = Path(raw).expanduser()
    if not p.is_absolute():
        if explicit_path and cwd is not None:
            candidate = cwd / p
            if candidate.is_file():
                p = candidate
            else:
                p = home / p
        else:
            p = home / p

    resolved = p.resolve(strict=False)
    if "\x00" in str(raw) or "onedrive" in resolved.as_posix().lower():
        raise ValueError(f"Config path blocked by safety guard: {raw}")
    return resolved


def resolve_session_cwd() -> Path | None:
    try:
        from agent.runtime_cwd import resolve_agent_cwd

        raw = resolve_agent_cwd()
        return Path(raw) if raw else None
    except Exception:
        return None
