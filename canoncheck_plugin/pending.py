"""Read-only pre-approval auditing for Hermes `$HERMES_HOME/pending/memory/*.json` batches.

Never modifies `MEMORY.md`, `USER.md`, or staged pending JSON files. Simulates
applying each batch in RAM to detect:
- Missing or stale `matched_entry` pins (which `/memory pending approve` will reject)
- Cross-batch pin collisions (approving one batch invalidates another)
- Resurrected `retired:` tombstones from `canoncheck.yaml`
- Simulated post-patch drift (or drift fixes) against `flat_memory` assertions
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import runtime

_ENTRY_DELIM = "\n§\n"
_DESTRUCTIVE_ACTIONS = frozenset({"patch", "replace", "remove"})


@dataclass(frozen=True)
class PendingIssue:
    code: str
    severity: str
    message: str
    fact_id: str | None = None
    related_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class PendingOpSummary:
    action: str
    old_text: str
    content: str
    has_pin: bool


@dataclass(frozen=True)
class PendingBatchReport:
    batch_id: str
    file_name: str
    target: str
    target_file: str
    origin: str
    summary: str
    verdict: str
    recommended_action: str
    operations: tuple[PendingOpSummary, ...] = ()
    issues: tuple[PendingIssue, ...] = ()
    fixes_drift: tuple[str, ...] = ()
    pinned_entries: tuple[str, ...] = ()


@dataclass(frozen=True)
class PendingAuditReport:
    pending_dir: str
    config_path: str | None
    batches: tuple[PendingBatchReport, ...] = ()
    config_warning: str | None = None

    @property
    def is_clean(self) -> bool:
        return len(self.batches) == 0


def _normalize_text(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _split_entries(text: str) -> list[str]:
    norm = _normalize_text(text).strip()
    if not norm:
        return []
    return [part.strip() for part in norm.split(_ENTRY_DELIM) if part.strip()]


def _join_entries(entries: list[str]) -> str:
    return _ENTRY_DELIM.join(entries)


def _redact(text: str, *, redact_fn: Any) -> str:
    if not text:
        return ""
    try:
        return str(redact_fn(text))
    except Exception:
        return text


def _short(text: str, limit: int = 120) -> str:
    one = " ".join(text.split())
    return one if len(one) <= limit else one[: limit - 3] + "..."


def _extract_operations(payload: dict[str, Any]) -> list[dict[str, Any]]:
    action = str(payload.get("action") or "").strip().lower()
    if action == "batch":
        ops = payload.get("operations")
        return [op for op in ops if isinstance(op, dict)] if isinstance(ops, list) else []
    if action in {"add", "patch", "replace", "remove"}:
        return [
            {
                "action": action,
                "content": payload.get("content") or payload.get("new_text") or "",
                "old_text": payload.get("old_text") or "",
                "matched_entry": payload.get("matched_entry") or "",
            }
        ]
    return []


def _target_path(hermes_home: Path, target: str) -> tuple[str, Path]:
    t = target.strip().lower() or "memory"
    if t == "user":
        return "user", hermes_home / "memories" / "USER.md"
    return "memory", hermes_home / "memories" / "MEMORY.md"


def _load_memory_entries(path: Path) -> tuple[str, list[str]]:
    if not path.is_file():
        return "", []
    raw = path.read_text(encoding="utf-8", errors="replace")
    return raw, _split_entries(raw)


def _simulate_batch(
    entries: list[str],
    ops: list[dict[str, Any]],
) -> tuple[list[str], list[PendingIssue], list[str]]:
    """Simulate applying ops to a copy of entries in RAM (zero disk writes)."""
    working = list(entries)
    issues: list[PendingIssue] = []
    pins: list[str] = []

    for idx, op in enumerate(ops, start=1):
        act = str(op.get("action") or "").strip().lower()
        content = _normalize_text(str(op.get("content") or op.get("new_text") or "")).strip()
        old_text = _normalize_text(str(op.get("old_text") or "")).strip()
        pin = _normalize_text(str(op.get("matched_entry") or "")).strip()

        if act == "add":
            if content:
                working.append(content)
            continue

        if act not in _DESTRUCTIVE_ACTIONS:
            issues.append(
                PendingIssue(
                    code="UNKNOWN_ACTION",
                    severity="error",
                    message=f"Op #{idx} has unsupported action '{act}'",
                )
            )
            continue

        if not pin:
            issues.append(
                PendingIssue(
                    code="UNPINNED",
                    severity="error",
                    message=f"Op #{idx} ({act}) lacks matched_entry pin; Hermes will refuse to apply it",
                )
            )
            continue

        pins.append(pin)
        if pin not in working:
            issues.append(
                PendingIssue(
                    code="STALE_PIN",
                    severity="error",
                    message=f"Op #{idx} ({act}) matched_entry no longer matches current memory file",
                )
            )
            continue

        pos = working.index(pin)
        if act == "remove":
            working.pop(pos)
        elif act == "replace":
            working[pos] = content
        elif act == "patch":
            if not old_text:
                issues.append(
                    PendingIssue(
                        code="SPAN_MISMATCH",
                        severity="error",
                        message=f"Op #{idx} (patch) missing old_text",
                    )
                )
                continue
            occ = working[pos].count(old_text)
            if occ != 1:
                issues.append(
                    PendingIssue(
                        code="SPAN_MISMATCH",
                        severity="error",
                        message=f"Op #{idx} (patch) old_text occurs {occ} time(s) in matched_entry (must occur once)",
                    )
                )
                continue
            working[pos] = working[pos].replace(old_text, content, 1)

    return working, issues, pins


_NETWORK_PROBE_TYPES = frozenset(
    {"http_json", "http_status", "http_headers", "dns_doh", "tcp_port", "tls_cert", "ssh_command"}
)


def _evaluate_flat_memory_text(
    config: Any,
    target_file: Path,
    before_text: str,
    after_text: str,
    live_cache: dict[str, str | None],
    *,
    offline: bool,
) -> tuple[list[PendingIssue], list[str]]:
    """Compare flat_memory findings before vs. after simulated patch in RAM."""
    from canoncheck.probes import run_probe
    from canoncheck.stores.flat_memory import FlatMemoryStore

    issues: list[PendingIssue] = []
    fixes: list[str] = []
    resolved_target = target_file.resolve(strict=False)

    # Identify flat_memory stores that include target_file.
    matching_stores: dict[str, Any] = {}
    for sname, sspec in config.stores.items():
        if sspec.type.strip().lower() != "flat_memory":
            continue
        raw_files = sspec.raw.get("files") or []
        for rf in raw_files:
            try:
                if Path(str(rf)).expanduser().resolve(strict=False) == resolved_target:
                    matching_stores[sname] = sspec
                    break
            except OSError:
                continue

    if not matching_stores:
        return issues, fixes

    class _SimFlatMemoryStore(FlatMemoryStore):
        def __init__(self, spec: Any, settings: Any, override_text: str) -> None:
            super().__init__(spec, settings)
            self._override_text = override_text

        def _read_text(self, path: Path) -> str | None:
            if path.resolve(strict=False) == resolved_target:
                return self._override_text
            return super()._read_text(path)

    for fact in config.facts:
        relevant_assertions = [a for a in fact.assertions if a.store in matching_stores]
        if not relevant_assertions or fact.probe is None:
            continue
        if fact.id not in live_cache:
            ptype = str(fact.probe.get("type") or "").strip().lower()
            if offline and ptype in _NETWORK_PROBE_TYPES:
                live_cache[fact.id] = None
            else:
                res = run_probe(fact.probe, config.settings)
                live_cache[fact.id] = res.value if res.ok and not res.soft_skipped else None
        live_val = live_cache[fact.id]
        if live_val is None:
            continue

        for assertion in relevant_assertions:
            sspec = matching_stores[assertion.store]
            before_store = _SimFlatMemoryStore(sspec, config.settings, before_text)
            after_store = _SimFlatMemoryStore(sspec, config.settings, after_text)
            before_f = before_store.check_assertion(fact.id, live_val, assertion)
            after_f = after_store.check_assertion(fact.id, live_val, assertion)
            if after_f and len(after_f) > len(before_f):
                msg = after_f[0].message
                issues.append(
                    PendingIssue(
                        code="WOULD_DRIFT",
                        severity="error",
                        fact_id=fact.id,
                        message=f"Simulated patch would introduce drift on '{fact.id}': {msg}",
                    )
                )
            elif before_f and len(after_f) < len(before_f):
                fixes.append(fact.id)

    return issues, fixes


def _check_tombstones(
    config: Any,
    target_file: Path,
    ops: list[dict[str, Any]],
    *,
    redact_fn: Any,
) -> list[PendingIssue]:
    """Check whether any proposed add/patch/replace content resurrects a retired value."""
    resolved_target = target_file.resolve(strict=False)
    flat_store_names: set[str] = set()
    for sname, sspec in config.stores.items():
        if sspec.type.strip().lower() != "flat_memory":
            continue
        for rf in sspec.raw.get("files") or []:
            try:
                if Path(str(rf)).expanduser().resolve(strict=False) == resolved_target:
                    flat_store_names.add(sname)
                    break
            except OSError:
                continue

    proposed_texts = [
        _normalize_text(str(op.get("content") or op.get("new_text") or ""))
        for op in ops
        if str(op.get("action") or "").strip().lower() in {"add", "patch", "replace"}
    ]
    if not proposed_texts:
        return []

    issues: list[PendingIssue] = []
    seen: set[tuple[str, str]] = set()
    for fact in config.facts:
        for ret in fact.retired:
            if ret.sweep_stores and flat_store_names and not (set(ret.sweep_stores) & flat_store_names):
                continue
            needle = ret.value if ret.case_sensitive else ret.value.lower()
            for text in proposed_texts:
                hay = text if ret.case_sensitive else text.lower()
                if needle and needle in hay:
                    key = (fact.id, ret.value)
                    if key in seen:
                        continue
                    seen.add(key)
                    safe_val = _redact(ret.value, redact_fn=redact_fn)
                    reason = f" ({ret.reason})" if ret.reason else ""
                    issues.append(
                        PendingIssue(
                            code="RETIRED_VALUE",
                            severity="error",
                            fact_id=fact.id,
                            message=f"Proposed edit resurrects retired value '{safe_val}' from '{fact.id}'{reason}",
                        )
                    )
    return issues


def audit_pending_memory(
    *,
    hermes_home: Path | None = None,
    config_path: str | Path | None = None,
    offline: bool = False,
) -> PendingAuditReport:
    """Inspect all `$HERMES_HOME/pending/memory/*.json` batches read-only."""
    home = (hermes_home or runtime.get_hermes_home()).expanduser().resolve(strict=False)
    pending_dir = home / "pending" / "memory"

    settings = runtime.load_plugin_settings(hermes_home=home)
    runtime.ensure_core_importable(settings=settings)
    from canoncheck.config import load_config
    from canoncheck.security import redact_secrets

    config = None
    resolved_cfg: str | None = None
    config_warning: str | None = None
    try:
        cfg_file = runtime.resolve_config_path(
            str(config_path) if config_path else None,
            hermes_home=home,
            settings=settings,
            cwd=runtime.resolve_session_cwd(),
        )
        if cfg_file.is_file():
            config = load_config(cfg_file)
            resolved_cfg = str(cfg_file)
    except Exception as exc:
        config_warning = redact_secrets(str(exc))

    if not pending_dir.is_dir():
        return PendingAuditReport(
            pending_dir=str(pending_dir),
            config_path=resolved_cfg,
            batches=(),
            config_warning=config_warning,
        )

    raw_files = sorted(pending_dir.glob("*.json"), key=lambda p: p.name.lower())
    if not raw_files:
        return PendingAuditReport(
            pending_dir=str(pending_dir),
            config_path=resolved_cfg,
            batches=(),
            config_warning=config_warning,
        )

    # First pass: parse records and simulate each batch individually.
    parsed_records: list[dict[str, Any]] = []
    pin_owners: dict[tuple[str, str], list[str]] = {}
    live_cache: dict[str, str | None] = {}
    mem_cache: dict[Path, tuple[str, list[str]]] = {}

    for jf in raw_files:
        try:
            rec = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(rec, dict):
                raise ValueError("Pending record must be a JSON object")
        except Exception as exc:
            parsed_records.append(
                {
                    "invalid": True,
                    "batch_id": jf.stem,
                    "file_name": jf.name,
                    "error": redact_secrets(str(exc)),
                }
            )
            continue

        batch_id = str(rec.get("id") or jf.stem).strip()
        created_at = float(rec.get("created_at") or 0.0)
        origin = str(rec.get("origin") or "unknown").strip()
        summary = _redact(str(rec.get("summary") or "").strip(), redact_fn=redact_secrets)
        payload = rec.get("payload") if isinstance(rec.get("payload"), dict) else rec
        target, tpath = _target_path(home, str(payload.get("target") or "memory"))
        ops = _extract_operations(payload)

        if tpath not in mem_cache:
            mem_cache[tpath] = _load_memory_entries(tpath)
        before_raw, entries = mem_cache[tpath]

        sim_entries, sim_issues, pins = _simulate_batch(entries, ops)
        after_raw = _join_entries(sim_entries)

        for pin in set(pins):
            pin_owners.setdefault((target, pin), []).append(batch_id)

        tombstone_issues: list[PendingIssue] = []
        drift_issues: list[PendingIssue] = []
        fixes_drift: list[str] = []
        if config is not None:
            tombstone_issues = _check_tombstones(config, tpath, ops, redact_fn=redact_secrets)
            # Only simulate flat_memory assertions if the batch's pins applied cleanly.
            if not any(i.code in {"UNPINNED", "STALE_PIN", "SPAN_MISMATCH", "UNKNOWN_ACTION"} for i in sim_issues):
                drift_issues, fixes_drift = _evaluate_flat_memory_text(
                    config,
                    tpath,
                    before_raw,
                    after_raw,
                    live_cache,
                    offline=offline,
                )

        op_summaries = tuple(
            PendingOpSummary(
                action=str(op.get("action") or "").strip().lower(),
                old_text=_short(_redact(str(op.get("old_text") or ""), redact_fn=redact_secrets)),
                content=_short(_redact(str(op.get("content") or op.get("new_text") or ""), redact_fn=redact_secrets)),
                has_pin=bool(str(op.get("matched_entry") or "").strip()),
            )
            for op in ops
        )

        parsed_records.append(
            {
                "invalid": False,
                "created_at": created_at,
                "batch_id": batch_id,
                "file_name": jf.name,
                "target": target,
                "target_file": tpath.name,
                "origin": origin,
                "summary": _short(summary, 180),
                "ops": op_summaries,
                "issues": [*sim_issues, *tombstone_issues, *drift_issues],
                "fixes_drift": sorted(set(fixes_drift)),
                "pins": tuple(dict.fromkeys(pins)),
            }
        )

    # Second pass: attach cross-batch pin conflicts and compute final deterministic verdict.
    parsed_records.sort(key=lambda r: (r.get("created_at", 0.0), r["batch_id"]))
    reports: list[PendingBatchReport] = []
    for item in parsed_records:
        if item.get("invalid"):
            bid = item["batch_id"]
            reports.append(
                PendingBatchReport(
                    batch_id=bid,
                    file_name=item["file_name"],
                    target="memory",
                    target_file="MEMORY.md",
                    origin="unknown",
                    summary="",
                    verdict="STALE_OR_INVALID",
                    recommended_action=f"/memory pending discard {bid}",
                    issues=(
                        PendingIssue(
                            code="INVALID_RECORD",
                            severity="error",
                            message=f"Malformed pending JSON: {item['error']}",
                        ),
                    ),
                )
            )
            continue

        bid = item["batch_id"]
        target = item["target"]
        issues: list[PendingIssue] = list(item["issues"])
        for pin in item["pins"]:
            others = sorted(x for x in pin_owners.get((target, pin), []) if x != bid)
            if others:
                issues.append(
                    PendingIssue(
                        code="PIN_CONFLICT",
                        severity="warn",
                        related_ids=tuple(others),
                        message=(
                            f"Shares matched_entry pin in {item['target_file']} with pending batch(es) "
                            f"{', '.join(others)}; approving one invalidates the other(s)"
                        ),
                    )
                )

        codes = {i.code for i in issues}
        if codes & {"UNPINNED", "STALE_PIN", "SPAN_MISMATCH", "UNKNOWN_ACTION", "INVALID_RECORD"}:
            verdict = "STALE_OR_INVALID"
            recommended = f"/memory pending discard {bid}"
        elif codes & {"RETIRED_VALUE", "WOULD_DRIFT"}:
            verdict = "CONFLICTS_WITH_CANON"
            recommended = f"/memory pending discard {bid}"
        elif "PIN_CONFLICT" in codes:
            verdict = "PIN_CONFLICT"
            recommended = f"Merge or pick one: /memory pending approve {bid} (then discard/re-stage conflicting batch)"
        else:
            verdict = "SAFE_TO_APPROVE"
            recommended = f"/memory pending approve {bid}"

        reports.append(
            PendingBatchReport(
                batch_id=bid,
                file_name=item["file_name"],
                target=target,
                target_file=item["target_file"],
                origin=item["origin"],
                summary=item["summary"],
                verdict=verdict,
                recommended_action=recommended,
                operations=item["ops"],
                issues=tuple(issues),
                fixes_drift=tuple(item["fixes_drift"]),
                pinned_entries=item["pins"],
            )
        )

    return PendingAuditReport(
        pending_dir=str(pending_dir),
        config_path=resolved_cfg,
        batches=tuple(reports),
        config_warning=config_warning,
    )


def format_pending_json(report: PendingAuditReport) -> str:
    payload = {
        "ok": True,
        "status": "clean" if report.is_clean else "pending",
        "count": len(report.batches),
        "pending_dir": report.pending_dir,
        "config_path": report.config_path,
        "config_warning": report.config_warning,
        "safe_ids": [b.batch_id for b in report.batches if b.verdict == "SAFE_TO_APPROVE"],
        "attention_ids": [b.batch_id for b in report.batches if b.verdict != "SAFE_TO_APPROVE"],
        "batches": [
            {
                "id": b.batch_id,
                "file": b.file_name,
                "target": b.target,
                "target_file": b.target_file,
                "origin": b.origin,
                "summary": b.summary,
                "verdict": b.verdict,
                "recommended_action": b.recommended_action,
                "fixes_drift": list(b.fixes_drift),
                "operations": [
                    {
                        "action": op.action,
                        "old_text": op.old_text,
                        "content": op.content,
                        "has_pin": op.has_pin,
                    }
                    for op in b.operations
                ],
                "issues": [
                    {
                        "code": i.code,
                        "severity": i.severity,
                        "message": i.message,
                        **({"fact_id": i.fact_id} if i.fact_id else {}),
                        **({"related_ids": list(i.related_ids)} if i.related_ids else {}),
                    }
                    for i in b.issues
                ],
            }
            for b in report.batches
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def format_pending_text(report: PendingAuditReport, *, monitor: bool = False) -> str:
    if report.is_clean:
        return "CANON_OK\n" if monitor else "PENDING_NONE (0 staged memory batches)\n"
    lines = [f"PENDING_MEMORY count={len(report.batches)}"]
    for b in report.batches:
        lines.append(
            f"- [{b.verdict}] id={b.batch_id} target={b.target_file} ops={len(b.operations)} origin={b.origin}"
        )
        for op in b.operations:
            if op.action == "patch":
                lines.append(f"    patch: '{op.old_text}' -> '{op.content}'")
            elif op.action == "remove":
                lines.append(f"    remove: '{op.old_text}'")
            else:
                lines.append(f"    {op.action}: '{op.content}'")
        for fid in b.fixes_drift:
            lines.append(f"    + [FIXES_DRIFT] resolves active drift on {fid}")
        for iss in b.issues:
            lines.append(f"    ! [{iss.code}] {iss.message}")
        lines.append(f"    next: {b.recommended_action}")
    if report.config_warning:
        lines.append(f"note: canoncheck config check skipped ({report.config_warning})")
    return "\n".join(lines) + "\n"
