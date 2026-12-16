"""Gateway slash command `/canoncheck` (0 LLM tokens, returns text directly)."""

from __future__ import annotations

import shlex
from typing import Any, Callable

from . import runtime

USAGE = (
    "Usage:\n"
    "  /canoncheck                  Run read-only drift audit\n"
    "  /canoncheck verbose          Include checked summary and soft skips\n"
    "  /canoncheck diff             Render live vs. store status table\n"
    "  /canoncheck list             List configured stores, facts, and tombstones\n"
    "  /canoncheck doctor           Validate config, stores, SSH, and OpenViking\n"
    "  /canoncheck json             Return structured JSON reconciliation manifest\n"
    "  /canoncheck verify <fact_id> Run read-only retired-value sweep for one fact\n"
    "  /canoncheck help             Show this help"
)


def make_handler(ctx: Any = None) -> Callable[..., str]:
    del ctx

    def canoncheck_command(raw_args: str = "", **kwargs: Any) -> str:
        del kwargs
        return handle(raw_args)

    return canoncheck_command


def handle(raw_args: str = "") -> str:
    try:
        tokens = shlex.split(raw_args or "")
    except ValueError:
        tokens = (raw_args or "").split()

    mode = "run"
    verbose = False
    as_json = False
    fact_id: str | None = None
    explicit_cfg: str | None = None

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if low in {"help", "-h", "--help"}:
            return USAGE
        if low in {"verbose", "-v", "--verbose"}:
            verbose = True
        elif low in {"json", "--json"}:
            as_json = True
        elif low in {"diff", "list", "doctor"}:
            mode = low
        elif low in {"verify", "verify-retire"}:
            mode = "verify"
            if i + 1 >= len(tokens):
                return "Missing <fact_id>.\n" + USAGE
            fact_id = tokens[i + 1]
            i += 1
        elif low in {"-c", "--config"}:
            if i + 1 >= len(tokens):
                return "Missing config path after --config."
            explicit_cfg = tokens[i + 1]
            i += 1
        else:
            return f"Unknown argument: {tok}\n{USAGE}"
        i += 1

    try:
        settings = runtime.load_plugin_settings()
        runtime.ensure_core_importable(settings=settings)
        from canoncheck.config import load_config
        from canoncheck.engine import run_audit, run_doctor
        from canoncheck.formatters import (
            format_diff,
            format_doctor,
            format_json,
            format_list,
            format_text,
        )

        cfg_path = runtime.resolve_config_path(
            explicit_cfg,
            settings=settings,
            cwd=runtime.resolve_session_cwd(),
        )
        config = load_config(cfg_path)

        if mode == "list":
            body = format_list(config, as_json=as_json).strip()
            return f"```json\n{body}\n```" if as_json else f"```\n{body}\n```"
        if mode == "doctor":
            checks = run_doctor(config)
            body = format_doctor(checks, as_json=as_json).strip()
            return f"```json\n{body}\n```" if as_json else body
        if mode == "diff":
            report = run_audit(config)
            body = format_diff(report, redact=config.settings.redact_secrets).strip()
            return f"```\n{body}\n```"

        if mode == "verify" and fact_id:
            report = run_audit(config, fact_filter=[fact_id], retired_only=True)
        else:
            report = run_audit(config)

        if as_json:
            body = format_json(report, redact=config.settings.redact_secrets).strip()
            return f"```json\n{body}\n```"
        return format_text(
            report,
            verbose=verbose,
            redact=config.settings.redact_secrets,
        ).strip()
    except (runtime.CoreLibraryMissingError, ValueError) as exc:
        return f"canoncheck error: {exc}"
    except Exception as exc:
        try:
            from canoncheck.security import redact_secrets

            return f"canoncheck error: {redact_secrets(str(exc))}"
        except Exception:
            return f"canoncheck error: {exc}"
