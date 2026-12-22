"""Profile-scoped config resolution and lazy core `canoncheck` library loader."""

from __future__ import annotations

import contextlib
import importlib
import json
import os
import sys
import tempfile
import threading
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Iterator

import yaml

PLUGIN_NAME = "canoncheck"
DEFAULT_CONFIG_NAME = "canoncheck.yaml"
DEFAULT_ACKS_NAME = "canoncheck-acks.json"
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
        mod = importlib.import_module("canoncheck")
        if getattr(mod, "__file__", None):
            importlib.import_module("canoncheck.config")
            return mod
        # Evict PEP 420 empty namespace package (e.g., cwd contains a `canoncheck/` repo dir).
        for key in list(sys.modules):
            if key == "canoncheck" or key.startswith("canoncheck."):
                sys.modules.pop(key, None)
    except ModuleNotFoundError:
        for key in list(sys.modules):
            if key == "canoncheck" or key.startswith("canoncheck."):
                sys.modules.pop(key, None)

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
    candidates.append(Path(__file__).resolve().parent / "vendor")

    for candidate in candidates:
        resolved = candidate.resolve(strict=False)
        if (resolved / "canoncheck" / "__init__.py").is_file():
            as_str = str(resolved)
            if as_str not in sys.path:
                sys.path.insert(0, as_str)
            try:
                mod = importlib.import_module("canoncheck")
                if getattr(mod, "__file__", None):
                    return mod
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


def acks_path(*, hermes_home: Path | None = None) -> Path:
    return (hermes_home or get_hermes_home()) / DEFAULT_ACKS_NAME


def load_acks(*, hermes_home: Path | None = None) -> dict[str, dict[str, str]]:
    p = acks_path(hermes_home=hermes_home)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    acks = data.get("acks") if isinstance(data, dict) else None
    if not isinstance(acks, dict):
        return {}
    return {
        str(k): {
            "accepted_until": str(v.get("accepted_until", "")),
            "reason": str(v.get("reason", "")),
        }
        for k, v in acks.items()
        if isinstance(v, dict) and v.get("accepted_until")
    }


_ACKS_THREAD_LOCK = threading.Lock()


@contextlib.contextmanager
def _acks_lock(acks_file: Path) -> Iterator[None]:
    acks_file.parent.mkdir(parents=True, exist_ok=True)
    lock_file = acks_file.with_suffix(".json.lock")
    with _ACKS_THREAD_LOCK:
        with open(lock_file, "a+b") as fh:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                if fh.tell() == 0 and os.fstat(fh.fileno()).st_size == 0:
                    fh.write(b"\0")
                    fh.flush()
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _write_acks_atomic(p: Path, acks: dict[str, dict[str, str]]) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"acks": acks}, indent=2, sort_keys=True) + "\n"
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=p.parent,
            prefix=".canoncheck-acks-",
            suffix=".tmp",
            delete=False,
        ) as tmp:
            tmp.write(payload)
            tmp.flush()
            os.fsync(tmp.fileno())
            tmp_name = tmp.name
        os.replace(tmp_name, p)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def save_ack(
    fact_id: str,
    days: int,
    reason: str = "",
    *,
    hermes_home: Path | None = None,
    today: date | None = None,
) -> str:
    if days < 1 or days > 365:
        raise ValueError("Ack duration must be between 1 and 365 days")
    until = ((today or date.today()) + timedelta(days=days)).isoformat()
    p = acks_path(hermes_home=hermes_home)
    with _acks_lock(p):
        acks = load_acks(hermes_home=hermes_home)
        acks[fact_id] = {"accepted_until": until, "reason": reason.strip()}
        _write_acks_atomic(p, acks)
    return until


def remove_ack(fact_id: str, *, hermes_home: Path | None = None) -> bool:
    p = acks_path(hermes_home=hermes_home)
    with _acks_lock(p):
        acks = load_acks(hermes_home=hermes_home)
        if fact_id not in acks:
            return False
        del acks[fact_id]
        _write_acks_atomic(p, acks)
    return True
