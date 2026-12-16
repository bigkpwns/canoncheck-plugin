from __future__ import annotations

import hashlib
import json
import shutil
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import __version__
from .models import CanonConfig, ConfigError, DoctorCheck, FactOutcome, FactSpec, Finding, RunReport
from .probes import _resolve_ssh_binary, run_probe
from .security import build_http_opener, redact_secrets
from .stores import build_store
from .stores.base import KnowledgeStore
from .stores.http_search import HTTP_SEARCH_PRESETS, HttpSearchStore
from .stores.markdown import parse_iso_date
from .stores.openviking import OpenVikingStore
from .stores.sqlite_store import SqliteQueryStore

_NETWORK_PROBE_TYPES = {
    "http_json",
    "http_status",
    "http_headers",
    "dns_doh",
    "tcp_port",
    "tls_cert",
    "ssh_command",
}
_NETWORK_STORE_TYPES = {
    "openviking",
    "semantic_http",
    "http_search",
    *HTTP_SEARCH_PRESETS.keys(),
}


def load_acks_file(path: Path | None) -> dict[str, dict[str, str]]:
    if path is None or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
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


def _load_streaks(state_path: Path | None) -> dict[str, int]:
    if state_path is None or not state_path.is_file():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        streaks = data.get("streaks") if isinstance(data, dict) else None
        if isinstance(streaks, dict):
            return {str(k): int(v) for k, v in streaks.items() if isinstance(v, int)}
    except (OSError, ValueError, TypeError):
        pass
    return {}


def _save_streaks(state_path: Path, streaks: dict[str, int]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_path.with_suffix(state_path.suffix + ".tmp")
    tmp.write_text(json.dumps({"streaks": streaks}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(state_path)


def run_audit(
    config: CanonConfig,
    *,
    fact_filter: Sequence[str] | None = None,
    store_filter: Sequence[str] | None = None,
    tag_filter: Sequence[str] | None = None,
    retired_only: bool = False,
    offline: bool = False,
    workers: int = 4,
    today: date | None = None,
    store_instances: Mapping[str, KnowledgeStore] | None = None,
    state_path: Path | None = None,
    extra_acks: Mapping[str, Mapping[str, Any]] | None = None,
) -> RunReport:
    run_today = today or date.today()
    prev_streaks = _load_streaks(state_path)
    next_streaks = dict(prev_streaks)

    selected_store_names = (
        tuple(store_filter) if store_filter else tuple(config.stores.keys())
    )
    for sname in selected_store_names:
        if sname not in config.stores:
            raise ConfigError(f"Unknown store in filter: '{sname}'")

    stores: dict[str, KnowledgeStore] = {}
    offline_skipped_stores: set[str] = set()
    for sname in selected_store_names:
        stype = config.stores[sname].type.strip().lower()
        if offline and stype in _NETWORK_STORE_TYPES:
            offline_skipped_stores.add(sname)
            continue
        if store_instances is not None and sname in store_instances:
            stores[sname] = store_instances[sname]
        else:
            stores[sname] = build_store(
                config.stores[sname], config.settings, today=run_today
            )

    selected_facts = config.facts
    if fact_filter:
        wanted = set(fact_filter)
        known = {f.id for f in config.facts}
        unknown = sorted(wanted - known)
        if unknown:
            raise ConfigError(f"Unknown fact id(s): {', '.join(unknown)}")
        selected_facts = tuple(f for f in selected_facts if f.id in wanted)

    if tag_filter:
        wanted_tags = {t.strip().lower() for t in tag_filter if t.strip()}
        selected_facts = tuple(
            f for f in selected_facts if wanted_tags.intersection(f.tags)
        )

    raw_findings: list[Finding] = []
    suppressed_raw: list[Finding] = []
    for sname in sorted(offline_skipped_stores):
        raw_findings.append(
            Finding(
                code="SOFT_SKIP",
                fact_id=f"store:{sname}",
                store=sname,
                target=sname,
                message="Offline mode: skipped network store",
                severity="info",
            )
        )
    if not retired_only and not fact_filter and not tag_filter:
        for sname in stores:
            raw_findings.extend(stores[sname].audit_store())

    def _eval_fact(
        fact: FactSpec,
    ) -> tuple[list[Finding], list[Finding], FactOutcome, int]:
        probe_type = str(fact.probe.get("type", "none")) if fact.probe else "retired_only"
        fact_findings: list[Finding] = []
        fact_soft_skip = False
        fact_live: str | None = None
        fact_note = ""

        if not retired_only:
            if offline and fact.probe and probe_type in _NETWORK_PROBE_TYPES:
                fact_soft_skip = True
                fact_note = f"Offline mode: skipped network probe '{probe_type}'"
                fact_findings.append(
                    Finding(
                        code="SOFT_SKIP",
                        fact_id=fact.id,
                        store="probe",
                        target=fact.id,
                        message=fact_note,
                        severity="info",
                    )
                )
            else:
                probe_res = run_probe(fact.probe, config.settings)
                if probe_res.soft_skipped:
                    fact_soft_skip = True
                    fact_note = probe_res.error or "Soft-unreachable probe skipped"
                    fact_findings.append(
                        Finding(
                            code="SOFT_SKIP",
                            fact_id=fact.id,
                            store="probe",
                            target=fact.id,
                            message=fact_note,
                            severity="info",
                        )
                    )
                elif not probe_res.ok:
                    fact_note = probe_res.error or "Probe failed"
                    fact_findings.append(
                        Finding(
                            code="PROBE_ERROR",
                            fact_id=fact.id,
                            store="probe",
                            target=fact.id,
                            message=fact_note,
                            severity=fact.severity,
                        )
                    )
                else:
                    fact_live = probe_res.value
                    for assertion in fact.assertions:
                        if assertion.store not in stores:
                            continue
                        res = stores[assertion.store].check_assertion(
                            fact.id, probe_res.value, assertion
                        )
                        fact_findings.extend(
                            replace(item, severity=fact.severity) for item in res
                        )

        for retired in fact.retired:
            for sname in retired.sweep_stores:
                if sname not in stores:
                    continue
                res = stores[sname].sweep_retired(fact.id, retired)
                fact_findings.extend(
                    replace(item, severity=fact.severity) for item in res
                )

        soft_items = [f for f in fact_findings if f.code == "SOFT_SKIP"]
        real_fact_findings = [f for f in fact_findings if f.code != "SOFT_SKIP"]
        emitted: list[Finding] = list(soft_items)
        suppressed: list[Finding] = []

        ack_until_raw = fact.accepted_until
        ack_reason = fact.accepted_reason
        if extra_acks and fact.id in extra_acks:
            ack_entry = extra_acks[fact.id]
            ext_until = str(ack_entry.get("accepted_until") or "").strip()
            if ext_until:
                ack_until_raw = ext_until
                ack_reason = str(ack_entry.get("reason") or ack_reason).strip()

        ack_date = parse_iso_date(ack_until_raw) if ack_until_raw else None
        is_accepted_active = ack_date is not None and run_today <= ack_date
        is_accepted_expired = ack_date is not None and run_today > ack_date

        new_streak = (prev_streaks.get(fact.id, 0) + 1) if real_fact_findings else 0
        is_debounced = (
            bool(real_fact_findings)
            and state_path is not None
            and fact.min_consecutive_failures > 1
            and new_streak < fact.min_consecutive_failures
        )

        if real_fact_findings and is_accepted_active and ack_date is not None:
            reason_note = f" ({ack_reason})" if ack_reason else ""
            for f in real_fact_findings:
                suppressed.append(
                    Finding(
                        code="ACCEPTED_RISK",
                        fact_id=f.fact_id,
                        store=f.store,
                        target=f.target,
                        line=f.line,
                        message=f"Accepted until {ack_date.isoformat()}{reason_note}: {f.message}",
                        live_value=f.live_value,
                        observed_value=f.observed_value,
                        retire_uri=f.retire_uri,
                        severity="info",
                    )
                )
            status = "accepted"
            fact_note = f"accepted until {ack_date.isoformat()}"
            active_count = 0
        elif is_debounced:
            for f in real_fact_findings:
                suppressed.append(
                    Finding(
                        code="DEBOUNCED",
                        fact_id=f.fact_id,
                        store=f.store,
                        target=f.target,
                        line=f.line,
                        message=f"Debounced ({new_streak}/{fact.min_consecutive_failures}): {f.message}",
                        live_value=f.live_value,
                        observed_value=f.observed_value,
                        retire_uri=f.retire_uri,
                        severity="info",
                    )
                )
            status = "debounced"
            fact_note = f"streak {new_streak}/{fact.min_consecutive_failures}"
            active_count = 0
        else:
            if real_fact_findings and is_accepted_expired and ack_date is not None:
                fact_note = f"acceptance expired {ack_date.isoformat()}"
            emitted.extend(real_fact_findings)
            active_count = len(real_fact_findings)
            if any(f.code == "PROBE_ERROR" for f in real_fact_findings):
                status = "error"
            elif real_fact_findings:
                status = "drift"
            elif fact_soft_skip or soft_items:
                status = "soft_skip"
            else:
                status = "ok"

        safe_live = (
            redact_secrets(fact_live)
            if fact_live is not None and config.settings.redact_secrets
            else fact_live
        )
        safe_note = (
            redact_secrets(fact_note) if fact_note and config.settings.redact_secrets else fact_note
        )
        outcome = FactOutcome(
            fact_id=fact.id,
            probe_type=probe_type,
            status=status,
            live_value=safe_live,
            finding_count=active_count,
            note=safe_note,
        )
        return emitted, suppressed, outcome, new_streak

    max_w = max(1, int(workers))
    if max_w > 1 and len(selected_facts) > 1:
        with ThreadPoolExecutor(max_workers=min(max_w, len(selected_facts))) as pool:
            results = list(pool.map(_eval_fact, selected_facts))
    else:
        results = [_eval_fact(fact) for fact in selected_facts]

    outcomes: list[FactOutcome] = []
    for fact, (emitted, suppressed, outcome, streak) in zip(selected_facts, results):
        raw_findings.extend(emitted)
        suppressed_raw.extend(suppressed)
        outcomes.append(outcome)
        next_streaks[fact.id] = streak

    if state_path is not None and not retired_only:
        _save_streaks(state_path, next_streaks)

    findings_map: dict[tuple[str, str, str, str, int, str, str], Finding] = {}
    skips_map: dict[tuple[str, str, str, str, int, str, str], Finding] = {}
    supp_map: dict[tuple[str, str, str, str, int, str, str], Finding] = {}
    for item in raw_findings:
        dedupe_key = (*item.sort_key(), item.message)
        if item.code == "SOFT_SKIP":
            skips_map[dedupe_key] = item
        else:
            findings_map[dedupe_key] = item
    for item in suppressed_raw:
        supp_map[(*item.sort_key(), item.message)] = item

    findings = tuple(sorted(findings_map.values(), key=lambda f: f.sort_key()))
    soft_skips = tuple(sorted(skips_map.values(), key=lambda f: f.sort_key()))
    suppressed_final = tuple(sorted(supp_map.values(), key=lambda f: f.sort_key()))

    return RunReport(
        findings=findings,
        soft_skips=soft_skips,
        facts_checked=len(selected_facts),
        stores_checked=tuple(sorted(stores.keys())),
        outcomes=tuple(outcomes),
        suppressed=suppressed_final,
    )


def write_receipt(
    config: CanonConfig,
    report: RunReport,
    receipt_path: Path,
    *,
    timestamp_utc: str | None = None,
) -> str:
    """Write a SHA-256-hashed timestamped compliance evidence receipt."""
    cfg_file = Path(config.config_path)
    cfg_sha = (
        hashlib.sha256(cfg_file.read_bytes()).hexdigest() if cfg_file.is_file() else ""
    )
    body: dict[str, Any] = {
        "schema_version": 1,
        "timestamp_utc": timestamp_utc
        or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "canoncheck_version": __version__,
        "config_sha256": cfg_sha,
        "status": "clean" if report.is_clean else "drift",
        "count": len(report.findings),
        "facts_checked": report.facts_checked,
        "stores_checked": list(report.stores_checked),
        "outcomes": [o.to_dict() for o in report.outcomes],
        "findings": [f.to_dict() for f in report.findings],
        "soft_skips": [s.to_dict() for s in report.soft_skips],
        "suppressed": [s.to_dict() for s in report.suppressed],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    if config.settings.redact_secrets:
        canonical = redact_secrets(canonical)
        body = json.loads(canonical)
    receipt_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    body["receipt_sha256"] = receipt_sha

    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = receipt_path.with_suffix(receipt_path.suffix + ".tmp")
    tmp.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(receipt_path)
    return receipt_sha


def run_doctor(config: CanonConfig) -> list[DoctorCheck]:
    """Validate config integrity, store roots/files, SSH binary, and OpenViking status."""
    checks: list[DoctorCheck] = [
        DoctorCheck(
            name="config",
            ok=True,
            detail=f"Loaded v{config.version} ({len(config.stores)} stores, {len(config.facts)} facts)",
        )
    ]

    for name, spec in sorted(config.stores.items()):
        stype = spec.type.strip().lower()
        if stype in {"markdown", "obsidian", "skills", "repo_refs"}:
            raw_root = str(spec.raw.get("root") or "").strip()
            if not raw_root:
                checks.append(
                    DoctorCheck(
                        name=f"store:{name}",
                        ok=False,
                        level="error",
                        detail=f"{stype} root is empty or unset",
                    )
                )
            else:
                root = Path(raw_root)
                if root.is_dir():
                    checks.append(DoctorCheck(name=f"store:{name}", ok=True, detail=f"{stype} root ok ({root})"))
                else:
                    checks.append(
                        DoctorCheck(
                            name=f"store:{name}",
                            ok=False,
                            level="error",
                            detail=f"{stype} root missing: {root}",
                        )
                    )
        elif stype in {"flat_memory", "memory"}:
            files = [Path(str(f)) for f in (spec.raw.get("files") or [])]
            missing = [str(f) for f in files if not f.is_file()]
            if not missing:
                checks.append(
                    DoctorCheck(
                        name=f"store:{name}",
                        ok=True,
                        detail=f"{stype} ok ({len(files)} file(s))",
                    )
                )
            else:
                checks.append(
                    DoctorCheck(
                        name=f"store:{name}",
                        ok=False,
                        level="error",
                        detail=f"{stype} missing file(s): {', '.join(missing)}",
                    )
                )
        elif stype in {"openviking", "semantic_http"}:
            store = OpenVikingStore(spec, config.settings)
            if not store.endpoint:
                checks.append(
                    DoctorCheck(
                        name=f"store:{name}",
                        ok=False,
                        level="error",
                        detail="OpenViking endpoint not configured",
                    )
                )
            else:
                try:
                    import urllib.request

                    url = f"{store.endpoint}/api/v1/system/status"
                    req = urllib.request.Request(url, headers=store._headers(), method="GET")
                    opener = build_http_opener(url, bypass_proxy=store.bypass_proxy)
                    with opener.open(req, timeout=min(store.timeout, 5.0)) as resp:
                        code = getattr(resp, "status", resp.getcode())
                    checks.append(
                        DoctorCheck(
                            name=f"store:{name}",
                            ok=True,
                            detail=f"OpenViking reachable ({store.endpoint}, HTTP {code})",
                        )
                    )
                except Exception as exc:
                    is_soft = store.reachability == "soft"
                    msg = redact_secrets(str(exc)) if config.settings.redact_secrets else str(exc)
                    checks.append(
                        DoctorCheck(
                            name=f"store:{name}",
                            ok=is_soft,
                            level="warn" if is_soft else "error",
                            detail=f"OpenViking status check failed ({store.endpoint}): {msg}",
                        )
                    )
        elif stype == "http_search" or stype in HTTP_SEARCH_PRESETS:
            preset = stype if stype in HTTP_SEARCH_PRESETS else None
            store = HttpSearchStore(spec, config.settings, preset_name=preset)
            if not store.endpoint or not store.endpoint.startswith(("http://", "https://")):
                checks.append(
                    DoctorCheck(
                        name=f"store:{name}",
                        ok=False,
                        level="error",
                        detail=f"{store.preset_name} endpoint missing or invalid",
                    )
                )
            elif store.api_key_env and not store.api_key:
                is_soft = store.reachability == "soft"
                checks.append(
                    DoctorCheck(
                        name=f"store:{name}",
                        ok=is_soft,
                        level="warn" if is_soft else "error",
                        detail=f"{store.preset_name} env var {store.api_key_env} is unset",
                    )
                )
            else:
                checks.append(
                    DoctorCheck(
                        name=f"store:{name}",
                        ok=True,
                        detail=f"{store.preset_name} configured ({store.endpoint})",
                    )
                )
        elif stype in {"sqlite_query", "sqlite", "holographic"}:
            try:
                store = SqliteQueryStore(spec, config.settings)
                with closing(store._connect_readonly()):
                    pass
                checks.append(
                    DoctorCheck(
                        name=f"store:{name}",
                        ok=True,
                        detail=f"SQLite read-only ok ({store.db_path})",
                    )
                )
            except Exception as exc:
                is_soft = str(spec.raw.get("reachability", "required")).lower() == "soft"
                msg = redact_secrets(str(exc)) if config.settings.redact_secrets else str(exc)
                checks.append(
                    DoctorCheck(
                        name=f"store:{name}",
                        ok=is_soft,
                        level="warn" if is_soft else "error",
                        detail=f"SQLite check failed: {msg}",
                    )
                )

    ssh_bins: list[tuple[str, Any]] = []
    seen_bins: set[str] = set()
    for fact in config.facts:
        if isinstance(fact.probe, dict) and fact.probe.get("type") == "ssh_command":
            explicit = fact.probe.get("ssh_binary")
            key = str(explicit or "").strip()
            if key not in seen_bins:
                seen_bins.add(key)
                ssh_bins.append((key or "default", explicit))
    for label, explicit in ssh_bins:
        ssh_bin = _resolve_ssh_binary(explicit)
        resolved = ssh_bin if Path(ssh_bin).is_file() else shutil.which(ssh_bin)
        check_name = "probe:ssh" if label == "default" else f"probe:ssh:{label}"
        if resolved:
            checks.append(DoctorCheck(name=check_name, ok=True, detail=f"SSH binary resolved: {resolved}"))
        else:
            checks.append(
                DoctorCheck(
                    name=check_name,
                    ok=False,
                    level="error",
                    detail=f"SSH binary not found: {ssh_bin}",
                )
            )

    return checks
