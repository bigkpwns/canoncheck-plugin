from __future__ import annotations

import shutil
from datetime import date
from pathlib import Path
from typing import Mapping, Sequence

from .models import CanonConfig, ConfigError, DoctorCheck, FactOutcome, Finding, RunReport
from .probes import _resolve_ssh_binary, run_probe
from .security import build_http_opener, redact_secrets
from .stores import build_store
from .stores.base import KnowledgeStore
from .stores.http_search import HTTP_SEARCH_PRESETS, HttpSearchStore
from .stores.openviking import OpenVikingStore
from .stores.sqlite_store import SqliteQueryStore


def run_audit(
    config: CanonConfig,
    *,
    fact_filter: Sequence[str] | None = None,
    store_filter: Sequence[str] | None = None,
    retired_only: bool = False,
    today: date | None = None,
    store_instances: Mapping[str, KnowledgeStore] | None = None,
) -> RunReport:
    selected_store_names = (
        tuple(store_filter) if store_filter else tuple(config.stores.keys())
    )
    for sname in selected_store_names:
        if sname not in config.stores:
            raise ConfigError(f"Unknown store in filter: '{sname}'")

    stores: dict[str, KnowledgeStore] = {}
    for sname in selected_store_names:
        if store_instances is not None and sname in store_instances:
            stores[sname] = store_instances[sname]
        else:
            stores[sname] = build_store(
                config.stores[sname], config.settings, today=today
            )

    selected_facts = config.facts
    if fact_filter:
        wanted = set(fact_filter)
        known = {f.id for f in config.facts}
        unknown = sorted(wanted - known)
        if unknown:
            raise ConfigError(f"Unknown fact id(s): {', '.join(unknown)}")
        selected_facts = tuple(f for f in config.facts if f.id in wanted)

    raw_findings: list[Finding] = []
    outcomes: list[FactOutcome] = []
    if not retired_only and not fact_filter:
        for sname in selected_store_names:
            raw_findings.extend(stores[sname].audit_store())

    for fact in selected_facts:
        probe_type = str(fact.probe.get("type", "none")) if fact.probe else "retired_only"
        fact_findings: list[Finding] = []
        fact_soft_skip = False
        fact_live: str | None = None
        fact_note = ""

        if not retired_only:
            probe_res = run_probe(fact.probe, config.settings)
            if probe_res.soft_skipped:
                fact_soft_skip = True
                fact_note = probe_res.error or "Soft-unreachable probe skipped"
                raw_findings.append(
                    Finding(
                        code="SOFT_SKIP",
                        fact_id=fact.id,
                        store="probe",
                        target=fact.id,
                        message=fact_note,
                    )
                )
            elif not probe_res.ok:
                fact_note = probe_res.error or "Probe failed"
                f_err = Finding(
                    code="PROBE_ERROR",
                    fact_id=fact.id,
                    store="probe",
                    target=fact.id,
                    message=fact_note,
                )
                fact_findings.append(f_err)
                raw_findings.append(f_err)
            else:
                fact_live = probe_res.value
                for assertion in fact.assertions:
                    if assertion.store not in stores:
                        continue
                    res = stores[assertion.store].check_assertion(
                        fact.id, probe_res.value, assertion
                    )
                    fact_findings.extend(res)
                    raw_findings.extend(res)

        for retired in fact.retired:
            for sname in retired.sweep_stores:
                if sname not in stores:
                    continue
                res = stores[sname].sweep_retired(fact.id, retired)
                fact_findings.extend(res)
                raw_findings.extend(res)

        real_fact_findings = [f for f in fact_findings if f.code != "SOFT_SKIP"]
        if any(f.code == "PROBE_ERROR" for f in real_fact_findings):
            status = "error"
        elif real_fact_findings:
            status = "drift"
        elif fact_soft_skip:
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
        outcomes.append(
            FactOutcome(
                fact_id=fact.id,
                probe_type=probe_type,
                status=status,
                live_value=safe_live,
                finding_count=len(real_fact_findings),
                note=safe_note,
            )
        )

    findings_map: dict[tuple[str, str, str, str, int, str, str], Finding] = {}
    skips_map: dict[tuple[str, str, str, str, int, str, str], Finding] = {}
    for item in raw_findings:
        dedupe_key = (*item.sort_key(), item.message)
        if item.code == "SOFT_SKIP":
            skips_map[dedupe_key] = item
        else:
            findings_map[dedupe_key] = item

    findings = tuple(sorted(findings_map.values(), key=lambda f: f.sort_key()))
    soft_skips = tuple(sorted(skips_map.values(), key=lambda f: f.sort_key()))

    return RunReport(
        findings=findings,
        soft_skips=soft_skips,
        facts_checked=len(selected_facts),
        stores_checked=tuple(sorted(selected_store_names)),
        outcomes=tuple(outcomes),
    )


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
        if stype in {"markdown", "obsidian", "skills"}:
            root = Path(str(spec.raw.get("root", "")))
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
                with store._connect_readonly():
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

    uses_ssh = any(
        isinstance(f.probe, dict) and f.probe.get("type") == "ssh_command" for f in config.facts
    )
    if uses_ssh:
        ssh_bin = _resolve_ssh_binary(None)
        resolved = ssh_bin if Path(ssh_bin).is_file() else shutil.which(ssh_bin)
        if resolved:
            checks.append(DoctorCheck(name="probe:ssh", ok=True, detail=f"SSH binary resolved: {resolved}"))
        else:
            checks.append(
                DoctorCheck(
                    name="probe:ssh",
                    ok=False,
                    level="error",
                    detail=f"SSH binary not found: {ssh_bin}",
                )
            )

    return checks
