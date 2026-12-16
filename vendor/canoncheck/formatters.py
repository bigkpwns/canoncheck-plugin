from __future__ import annotations

import json
from typing import Sequence

from . import __version__
from .models import CanonConfig, DoctorCheck, Finding, RunReport
from .security import redact_secrets


def _format_finding_line(f: Finding, *, redact: bool) -> str:
    loc = f"{f.target}:{f.line}" if f.line is not None else f.target
    details: list[str] = []
    if f.live_value is not None:
        details.append(f"live={f.live_value}")
    if f.observed_value is not None:
        details.append(f"observed={f.observed_value}")
    if f.retire_uri is not None and f.retire_uri != f.target:
        details.append(f"retire_uri={f.retire_uri}")
    suffix = f" ({', '.join(details)})" if details else ""
    code_tag = f.code if f.severity == "error" or f.code in {"SOFT_SKIP", "ACCEPTED_RISK", "DEBOUNCED"} else f"{f.code}/{f.severity.upper()}"
    line = f"- [{code_tag}] fact={f.fact_id} store={f.store} target={loc} :: {f.message}{suffix}"
    return redact_secrets(line) if redact else line


def format_text(
    report: RunReport,
    *,
    quiet: bool = False,
    verbose: bool = False,
    redact: bool = True,
) -> str:
    if report.is_clean:
        if quiet:
            return ""
        lines = ["CANON_OK"]
        if verbose:
            lines.append(
                f"checked facts={report.facts_checked} stores={','.join(report.stores_checked)}"
            )
            for skip in report.soft_skips:
                lines.append(_format_finding_line(skip, redact=redact))
            for supp in report.suppressed:
                lines.append(_format_finding_line(supp, redact=redact))
        return "\n".join(lines) + "\n"

    lines = [f"DRIFT_FOUND count={len(report.findings)}"]
    for finding in report.findings:
        lines.append(_format_finding_line(finding, redact=redact))
    if report.retire_uris:
        lines.append(f"RETIRE_URIS count={len(report.retire_uris)}")
        for uri in report.retire_uris:
            lines.append(f"- {redact_secrets(uri) if redact else uri}")
    if verbose and report.soft_skips:
        for skip in report.soft_skips:
            lines.append(_format_finding_line(skip, redact=redact))
    if verbose and report.suppressed:
        for supp in report.suppressed:
            lines.append(_format_finding_line(supp, redact=redact))
    return "\n".join(lines) + "\n"


def format_antigravity(report: RunReport, *, redact: bool = True) -> str:
    """Format drift as an Antigravity SessionStart hook payload (empty JSON object when clean)."""
    if report.is_clean:
        return "{}\n"
    text = format_text(report, quiet=True, redact=redact).rstrip("\n")
    payload = {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": f"canoncheck drift detected:\n{text}"
                }
            }
        ]
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n"


def format_json(report: RunReport, *, redact: bool = True) -> str:
    verify_cmds = sorted({f.verify_cmd for f in report.findings if f.verify_cmd})
    payload = {
        "status": "clean" if report.is_clean else "drift",
        "count": len(report.findings),
        "facts_checked": report.facts_checked,
        "stores_checked": list(report.stores_checked),
        "retire_uris": list(report.retire_uris),
        "verify_commands": verify_cmds,
        "findings": [f.to_dict() for f in report.findings],
        "soft_skips": [s.to_dict() for s in report.soft_skips],
        "suppressed": [s.to_dict() for s in report.suppressed],
    }
    raw = json.dumps(payload, indent=2, sort_keys=True)
    return (redact_secrets(raw) if redact else raw) + "\n"


def _escape_gh_prop(val: str) -> str:
    return val.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")


def _escape_gh_msg(val: str) -> str:
    return val.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_github(report: RunReport, *, redact: bool = True) -> str:
    if report.is_clean:
        return ""
    gh_levels = {"info": "notice", "warn": "warning", "error": "error"}
    lines: list[str] = []
    for f in report.findings:
        msg = redact_secrets(f.message) if redact else f.message
        if f.live_value is not None or f.observed_value is not None:
            extra = []
            if f.live_value is not None:
                extra.append(f"live={redact_secrets(f.live_value) if redact else f.live_value}")
            if f.observed_value is not None:
                extra.append(f"observed={redact_secrets(f.observed_value) if redact else f.observed_value}")
            msg = f"{msg} ({', '.join(extra)})"
        props = [f"title={_escape_gh_prop(f'[{f.code}] {f.fact_id}')}"]
        if f.target and not f.target.startswith(("viking://", "http://", "https://", "query:")):
            props.append(f"file={_escape_gh_prop(f.target)}")
        if f.line is not None:
            props.append(f"line={f.line}")
        level = gh_levels.get(f.severity.lower(), "error")
        lines.append(f"::{level} {','.join(props)}::{_escape_gh_msg(msg)}")
    return "\n".join(lines) + "\n"


def format_sarif(report: RunReport, *, redact: bool = True) -> str:
    sarif_levels = {"info": "note", "warn": "warning", "error": "error"}
    rules_seen: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    for f in report.findings:
        rules_seen.setdefault(
            f.code,
            {"id": f.code, "shortDescription": {"text": f.code}},
        )
        msg = redact_secrets(f.message) if redact else f.message
        location: dict[str, object] = {
            "physicalLocation": {
                "artifactLocation": {"uri": f.target},
                **({"region": {"startLine": f.line}} if f.line is not None else {}),
            }
        }
        results.append(
            {
                "ruleId": f.code,
                "level": sarif_levels.get(f.severity.lower(), "error"),
                "message": {"text": f"[{f.fact_id} @ {f.store}] {msg}"},
                "locations": [location],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "canoncheck",
                        "version": __version__,
                        "rules": [rules_seen[k] for k in sorted(rules_seen)],
                    }
                },
                "results": results,
            }
        ],
    }
    raw = json.dumps(sarif, indent=2, sort_keys=True)
    return (redact_secrets(raw) if redact else raw) + "\n"


def _render_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))
    header_line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    sep_line = "  ".join("-" * widths[i] for i in range(len(headers)))
    body = [
        "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row))
        for row in rows
    ]
    return "\n".join([header_line, sep_line, *body])


def format_diff(report: RunReport, *, redact: bool = True) -> str:
    rows: list[tuple[str, str, str, str, str]] = []
    for o in report.outcomes:
        live = o.live_value if o.live_value is not None else "-"
        if len(live) > 40:
            live = live[:37] + "..."
        detail = (
            f"{o.finding_count} finding(s)"
            if o.finding_count
            else (o.note[:50] if o.note else "clean")
        )
        rows.append((o.fact_id, o.probe_type, o.status.upper(), live, detail))

    lines = [_render_table(("FACT", "PROBE", "STATUS", "LIVE", "DETAIL"), rows)]
    if report.findings:
        lines.append("")
        lines.append(f"Findings ({len(report.findings)}):")
        for f in report.findings:
            lines.append(_format_finding_line(f, redact=redact))
    out = "\n".join(lines) + "\n"
    return redact_secrets(out) if redact else out


def format_list(
    config: CanonConfig,
    *,
    as_json: bool = False,
    tag_filter: Sequence[str] | None = None,
) -> str:
    facts = config.facts
    if tag_filter:
        wanted = {t.strip().lower() for t in tag_filter if t.strip()}
        facts = tuple(f for f in facts if wanted.intersection(f.tags))
    if as_json:
        payload = {
            "config_path": config.config_path,
            "stores": [
                {"name": name, "type": spec.type}
                for name, spec in sorted(config.stores.items())
            ],
            "facts": [
                {
                    "id": f.id,
                    "probe": f.probe.get("type") if f.probe else "retired_only",
                    "severity": f.severity,
                    "tags": list(f.tags),
                    "stores": [a.store for a in f.assertions],
                    "retired_count": len(f.retired),
                    "description": f.description,
                }
                for f in facts
            ],
        }
        return json.dumps(payload, indent=2, sort_keys=True) + "\n"

    store_rows = [(name, spec.type) for name, spec in sorted(config.stores.items())]
    fact_rows = [
        (
            f.id,
            str(f.probe.get("type")) if f.probe else "retired_only",
            f.severity,
            ",".join(f.tags) or "-",
            ",".join(a.store for a in f.assertions) or "-",
            str(len(f.retired)),
        )
        for f in facts
    ]
    parts = [
        f"Stores ({len(store_rows)}):",
        _render_table(("STORE", "TYPE"), store_rows) if store_rows else "(none)",
        "",
        f"Facts ({len(fact_rows)}):",
        _render_table(("FACT", "PROBE", "SEV", "TAGS", "STORES", "RETIRED"), fact_rows)
        if fact_rows
        else "(none)",
    ]
    return "\n".join(parts) + "\n"


def format_doctor(checks: Sequence[DoctorCheck], *, as_json: bool = False) -> str:
    all_ok = all(c.ok for c in checks)
    if as_json:
        payload = {
            "ok": all_ok,
            "checks": [c.to_dict() for c in checks],
        }
        return json.dumps(payload, indent=2, sort_keys=True) + "\n"
    lines = ["DOCTOR_OK" if all_ok else "DOCTOR_ISSUES"]
    for c in checks:
        tag = c.level.upper()
        lines.append(f"- [{tag}] {c.name}: {c.detail}")
    return "\n".join(lines) + "\n"
