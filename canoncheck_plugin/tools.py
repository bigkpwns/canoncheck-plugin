"""Read-only Hermes tool handlers for canoncheck."""

from __future__ import annotations

import json
from typing import Any

from . import pending, runtime


def _error_json(message: str) -> str:
    return json.dumps({"ok": False, "status": "error", "error": message}, sort_keys=True)


def _as_str_list(raw: Any) -> list[str] | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        val = raw.strip()
        return [val] if val else None
    if isinstance(raw, list):
        items = [str(x).strip() for x in raw if str(x).strip()]
        return items or None
    return None


def handle_run(params: dict[str, Any] | None = None, **kwargs: Any) -> str:
    del kwargs
    args = params or {}
    try:
        settings = runtime.load_plugin_settings()
        runtime.ensure_core_importable(settings=settings)
        from canoncheck.config import load_config
        from canoncheck.engine import run_audit
        from canoncheck.formatters import format_json
        from canoncheck.models import CanonCheckError

        cfg_path = runtime.resolve_config_path(
            args.get("config"),
            settings=settings,
            cwd=runtime.resolve_session_cwd(),
        )
        config = load_config(cfg_path)
        raw_workers = args.get("workers")
        workers = max(1, min(int(raw_workers), 16)) if raw_workers is not None else 4
        report = run_audit(
            config,
            fact_filter=_as_str_list(args.get("fact_ids")),
            store_filter=_as_str_list(args.get("stores")),
            tag_filter=_as_str_list(args.get("tags")),
            offline=bool(args.get("offline", False)),
            workers=workers,
            extra_acks=runtime.load_acks(),
        )
        raw = json.loads(format_json(report, redact=config.settings.redact_secrets))
        raw["ok"] = True
        raw["config_path"] = str(cfg_path)
        return json.dumps(raw, sort_keys=True)
    except (runtime.CoreLibraryMissingError, ValueError) as exc:
        return _error_json(str(exc))
    except Exception as exc:
        # Handle CanonCheckError and unexpected runtime failures without leaking secrets.
        try:
            from canoncheck.security import redact_secrets

            return _error_json(redact_secrets(str(exc)))
        except Exception:
            return _error_json(str(exc))


def handle_verify_retire(params: dict[str, Any] | None = None, **kwargs: Any) -> str:
    del kwargs
    args = params or {}
    fact_id = str(args.get("fact_id") or "").strip()
    if not fact_id:
        return _error_json("fact_id is required")
    try:
        settings = runtime.load_plugin_settings()
        runtime.ensure_core_importable(settings=settings)
        from canoncheck.config import load_config
        from canoncheck.engine import run_audit
        from canoncheck.formatters import format_json

        cfg_path = runtime.resolve_config_path(
            args.get("config"),
            settings=settings,
            cwd=runtime.resolve_session_cwd(),
        )
        config = load_config(cfg_path)
        report = run_audit(
            config,
            fact_filter=[fact_id],
            store_filter=_as_str_list(args.get("stores")),
            retired_only=True,
        )
        raw = json.loads(format_json(report, redact=config.settings.redact_secrets))
        raw["ok"] = True
        raw["fact_id"] = fact_id
        raw["config_path"] = str(cfg_path)
        return json.dumps(raw, sort_keys=True)
    except (runtime.CoreLibraryMissingError, ValueError) as exc:
        return _error_json(str(exc))
    except Exception as exc:
        try:
            from canoncheck.security import redact_secrets

            return _error_json(redact_secrets(str(exc)))
        except Exception:
            return _error_json(str(exc))


def handle_pending(params: dict[str, Any] | None = None, **kwargs: Any) -> str:
    del kwargs
    args = params or {}
    try:
        report = pending.audit_pending_memory(
            config_path=args.get("config"),
            offline=bool(args.get("offline", False)),
        )
        return pending.format_pending_json(report).strip()
    except (runtime.CoreLibraryMissingError, ValueError) as exc:
        return _error_json(str(exc))
    except Exception as exc:
        try:
            from canoncheck.security import redact_secrets

            return _error_json(redact_secrets(str(exc)))
        except Exception:
            return _error_json(str(exc))


def handle_doctor(params: dict[str, Any] | None = None, **kwargs: Any) -> str:
    del kwargs
    args = params or {}
    try:
        settings = runtime.load_plugin_settings()
        core = runtime.ensure_core_importable(settings=settings)
        from canoncheck.config import load_config
        from canoncheck.engine import run_doctor
        from canoncheck.formatters import format_doctor

        cfg_path = runtime.resolve_config_path(
            args.get("config"),
            settings=settings,
            cwd=runtime.resolve_session_cwd(),
        )
        config = load_config(cfg_path)
        checks = run_doctor(config)
        raw = json.loads(format_doctor(checks, as_json=True))
        raw["config_path"] = str(cfg_path)
        raw["core_version"] = getattr(core, "__version__", "unknown")
        return json.dumps(raw, sort_keys=True)
    except (runtime.CoreLibraryMissingError, ValueError) as exc:
        return _error_json(str(exc))
    except Exception as exc:
        try:
            from canoncheck.security import redact_secrets

            return _error_json(redact_secrets(str(exc)))
        except Exception:
            return _error_json(str(exc))


def handle_pending(params: dict[str, Any] | None = None, **kwargs: Any) -> str:
    del kwargs
    args = params or {}
    try:
        report = pending.audit_pending_memory(
            config_path=args.get("config"),
            offline=bool(args.get("offline", False)),
        )
        return pending.format_pending_json(report).strip()
    except (runtime.CoreLibraryMissingError, ValueError) as exc:
        return _error_json(str(exc))
    except Exception as exc:
        try:
            from canoncheck.security import redact_secrets

            return _error_json(redact_secrets(str(exc)))
        except Exception:
            return _error_json(str(exc))
