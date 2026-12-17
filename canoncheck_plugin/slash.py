"""Gateway slash command `/canoncheck` (0 LLM tokens when clean, optional reconcile handoff)."""

from __future__ import annotations

import re
import shlex
from typing import Any, Callable

from . import pending, runtime

USAGE = (
    "Usage:\n"
    "  /canoncheck                        Run read-only drift audit (0 tokens)\n"
    "  /canoncheck verbose                Include summary, soft skips, and accepted risks\n"
    "  /canoncheck offline                Run local checks only (skip network probes/stores)\n"
    "  /canoncheck tag <tag>              Filter audit to facts matching <tag>\n"
    "  /canoncheck diff                   Render live vs. store status table\n"
    "  /canoncheck list                   List configured stores, facts, and tombstones\n"
    "  /canoncheck validate               Zero-I/O config, regex, and schema preflight\n"
    "  /canoncheck doctor                 Validate config, stores, SSH, and OpenViking\n"
    "  /canoncheck pending [json|review]  Vet staged Hermes background-review memory batches (0 tokens)\n"
    "  /canoncheck json                   Return structured JSON reconciliation manifest\n"
    "  /canoncheck reconcile              0-token audit; queue agent reconciliation only on drift\n"
    "  /canoncheck verify <fact_id>       Read-only retired-value sweep for one fact\n"
    "  /canoncheck ack <id> <Nd> [reason] Accept drift on <id> for N days (1-365)\n"
    "  /canoncheck unack <id>             Remove an active acceptance\n"
    "  /canoncheck acks                   List active risk acceptances\n"
    "  /canoncheck help                   Show this help"
)

_DAYS_PAT = re.compile(r"^(\d+)d?$", re.IGNORECASE)


def make_handler(ctx: Any = None) -> Callable[..., str]:
    def canoncheck_command(
        raw_args: str = "",
        session_key: str = "",
        **kwargs: Any,
    ) -> str:
        del kwargs
        return handle(raw_args, ctx=ctx, session_key=session_key)

    return canoncheck_command


def handle(raw_args: str = "", *, ctx: Any = None, session_key: str = "") -> str:
    try:
        tokens = shlex.split(raw_args or "")
    except ValueError:
        tokens = (raw_args or "").split()

    if tokens and tokens[0].lower() == "pending":
        sub_tokens = tokens[1:]
        want_json = False
        want_offline = False
        want_review = False
        explicit_cfg = None
        idx = 0
        while idx < len(sub_tokens):
            st = sub_tokens[idx].lower()
            if st in {"json", "--json"}:
                want_json = True
            elif st in {"offline", "--offline"}:
                want_offline = True
            elif st in {"review", "reconcile"}:
                want_review = True
            elif st in {"-c", "--config"}:
                if idx + 1 >= len(sub_tokens):
                    return "Missing config path after --config."
                explicit_cfg = sub_tokens[idx + 1]
                idx += 1
            else:
                return f"Unknown argument for pending: {sub_tokens[idx]}\n{USAGE}"
            idx += 1
        try:
            rep = pending.audit_pending_memory(config_path=explicit_cfg, offline=want_offline)
            if want_review:
                if rep.is_clean:
                    return "PENDING_NONE (0 staged memory batches)"
                manifest = pending.format_pending_json(rep).strip()
                inject_fn = getattr(ctx, "inject_message", None)
                if callable(inject_fn) and session_key:
                    prompt = (
                        "Load the `canoncheck:canoncheck` skill and review the pre-vetted staged "
                        "Hermes memory batches below. Summarize the verdict for each batch, resolve "
                        "any PIN_CONFLICT by proposing a clean combined memory edit or stating which "
                        "batch to approve/discard, and recommend exact `/memory pending approve <id>` "
                        "or `/memory pending discard <id>` actions (or apply only with user confirmation).\n\n"
                        f"```json\n{manifest}\n```"
                    )
                    injected = inject_fn(prompt, role="user", session_key=session_key)
                    if injected is not False:
                        return f"Staged pending memory detected ({len(rep.batches)} batch(es)); queued agent review turn."
                    return (
                        f"Staged pending memory detected ({len(rep.batches)} batch(es)); gateway declined "
                        f"message injection. Vetted manifest:\n```json\n{manifest}\n```"
                    )
                return f"Staged pending memory ({len(rep.batches)} batch(es)):\n```json\n{manifest}\n```"
            if want_json:
                return f"```json\n{pending.format_pending_json(rep).strip()}\n```"
            return pending.format_pending_text(rep).strip()
        except (runtime.CoreLibraryMissingError, ValueError) as exc:
            return f"canoncheck error: {exc}"
        except Exception as exc:
            try:
                from canoncheck.security import redact_secrets

                return f"canoncheck error: {redact_secrets(str(exc))}"
            except Exception:
                return f"canoncheck error: {exc}"

    if tokens and tokens[0].lower() == "ack":
        if len(tokens) < 3:
            return "Usage: /canoncheck ack <fact_id> <days> [reason]"
        fact_id = tokens[1].strip()
        dm = _DAYS_PAT.match(tokens[2].strip())
        if not dm:
            return "Invalid duration; pass days like `14` or `14d`."
        days = int(dm.group(1))
        reason = " ".join(tokens[3:]).strip()
        try:
            settings = runtime.load_plugin_settings()
            runtime.ensure_core_importable(settings=settings)
            from canoncheck.config import load_config

            cfg_path = runtime.resolve_config_path(
                None,
                settings=settings,
                cwd=runtime.resolve_session_cwd(),
            )
            cfg = load_config(cfg_path)
            known_ids = {f.id for f in cfg.facts}
            if fact_id not in known_ids:
                return f"canoncheck error: unknown fact_id '{fact_id}' in {cfg_path.name}"
            until = runtime.save_ack(fact_id, days, reason)
            suffix = f" ({reason})" if reason else ""
            return f"Accepted `{fact_id}` until {until}{suffix}."
        except (runtime.CoreLibraryMissingError, ValueError) as exc:
            return f"canoncheck error: {exc}"
        except Exception as exc:
            try:
                from canoncheck.security import redact_secrets

                return f"canoncheck error: {redact_secrets(str(exc))}"
            except Exception:
                return f"canoncheck error: {exc}"

    if tokens and tokens[0].lower() == "unack":
        if len(tokens) < 2:
            return "Usage: /canoncheck unack <fact_id>"
        removed = runtime.remove_ack(tokens[1].strip())
        return f"Removed ack for `{tokens[1].strip()}`." if removed else f"No active ack for `{tokens[1].strip()}`."

    if tokens and tokens[0].lower() == "acks":
        acks = runtime.load_acks()
        if not acks:
            return "No active risk acceptances."
        lines = ["Active risk acceptances:"]
        for fid, info in sorted(acks.items()):
            reason = f" ({info['reason']})" if info.get("reason") else ""
            lines.append(f"- {fid}: until {info['accepted_until']}{reason}")
        return "\n".join(lines)

    mode = "run"
    verbose = False
    as_json = False
    offline = False
    tags: list[str] = []
    fact_id_target: str | None = None
    explicit_cfg: str | None = None

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if low in {"help", "-h", "--help"}:
            return USAGE
        if low in {"verbose", "-v", "--verbose"}:
            verbose = True
        elif low in {"offline", "--offline"}:
            offline = True
        elif low in {"json", "--json"}:
            as_json = True
        elif low in {"diff", "list", "doctor", "reconcile", "validate"}:
            mode = low
        elif low in {"tag", "--tag"}:
            if i + 1 >= len(tokens):
                return "Missing <tag> after tag.\n" + USAGE
            tags.append(tokens[i + 1])
            i += 1
        elif low in {"verify", "verify-retire"}:
            mode = "verify"
            if i + 1 >= len(tokens):
                return "Missing <fact_id>.\n" + USAGE
            fact_id_target = tokens[i + 1]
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
        from canoncheck.config import load_config, validate_config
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
        acks = runtime.load_acks()

        if mode == "validate":
            errs = validate_config(config)
            if not errs:
                return f"CONFIG_OK ({len(config.stores)} stores, {len(config.facts)} facts)"
            return "CONFIG_INVALID:\n" + "\n".join(f"- {e}" for e in errs)
        if mode == "list":
            body = format_list(config, as_json=as_json, tag_filter=tags or None).strip()
            return f"```json\n{body}\n```" if as_json else f"```\n{body}\n```"
        if mode == "doctor":
            checks = run_doctor(config)
            body = format_doctor(checks, as_json=as_json).strip()
            return f"```json\n{body}\n```" if as_json else body
        if mode == "diff":
            report = run_audit(config, tag_filter=tags or None, offline=offline, extra_acks=acks)
            body = format_diff(report, redact=config.settings.redact_secrets).strip()
            return f"```\n{body}\n```"
        if mode == "reconcile":
            report = run_audit(config, tag_filter=tags or None, offline=offline, extra_acks=acks)
            if report.is_clean:
                return "CANON_OK"
            manifest = format_json(report, redact=config.settings.redact_secrets).strip()
            inject_fn = getattr(ctx, "inject_message", None)
            if callable(inject_fn) and session_key:
                prompt = (
                    "Load the `canoncheck:canoncheck` skill and reconcile only the drift findings "
                    "below. Preserve dated history and mixed-content OpenViking entities, then "
                    "verify clean state with `canoncheck_run` / `canoncheck_verify_retire`.\n\n"
                    f"```json\n{manifest}\n```"
                )
                injected = inject_fn(prompt, role="user", session_key=session_key)
                if injected is not False:
                    return f"Drift detected ({len(report.findings)} finding(s)); queued reconciliation turn."
                return (
                    f"Drift detected ({len(report.findings)} finding(s)); gateway declined message injection. "
                    f"Reconciliation manifest:\n```json\n{manifest}\n```"
                )
            return f"Drift detected ({len(report.findings)} finding(s)). Reconciliation manifest:\n```json\n{manifest}\n```"

        if mode == "verify" and fact_id_target:
            report = run_audit(
                config, fact_filter=[fact_id_target], retired_only=True, offline=offline
            )
        else:
            report = run_audit(
                config, tag_filter=tags or None, offline=offline, extra_acks=acks
            )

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
