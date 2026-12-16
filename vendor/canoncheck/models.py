from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class CanonCheckError(Exception):
    """Base error for canoncheck."""


class ConfigError(CanonCheckError):
    """Invalid configuration or unresolved variable."""


class PathGuardError(CanonCheckError):
    """Blocked or out-of-scope filesystem path."""


@dataclass(frozen=True)
class AuditSettings:
    exclude_paths: tuple[str, ...] = (
        "**/40_Archive/**",
        "**/Retired/**",
        "**/.obsidian/**",
        "**/.git/**",
    )
    exclude_sections: tuple[str, ...] = (
        "History",
        "Changelog",
        "Archive",
        "Pre-Migration",
        "Retired",
    )
    deny_path_substrings: tuple[str, ...] = ("onedrive",)
    redact_secrets: bool = True
    default_timeout_seconds: float = 5.0
    max_file_bytes: int = 4 * 1024 * 1024


@dataclass(frozen=True)
class StoreSpec:
    name: str
    type: str
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RetiredSpec:
    value: str
    reason: str = ""
    sweep_stores: tuple[str, ...] = ()
    case_sensitive: bool = False
    query: str | None = None


@dataclass(frozen=True)
class StoreAssertion:
    store: str
    file: str | None = None
    pattern: str | None = None
    expect_present: bool = True
    query: str | None = None
    max_age_days: int | None = None
    date_field: str = "last_verified"
    match_mode: str = "all"


@dataclass(frozen=True)
class FactSpec:
    id: str
    description: str
    probe: dict[str, Any] | None
    assertions: tuple[StoreAssertion, ...] = ()
    retired: tuple[RetiredSpec, ...] = ()
    accepted_until: str | None = None
    accepted_reason: str = ""
    min_consecutive_failures: int = 1
    severity: str = "error"  # info | warn | error
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class CanonConfig:
    version: int
    settings: AuditSettings
    stores: dict[str, StoreSpec]
    facts: tuple[FactSpec, ...]
    config_path: str


@dataclass(frozen=True)
class ProbeResult:
    ok: bool
    value: str | None = None
    error: str | None = None
    soft_skipped: bool = False
    raw: Any = None


@dataclass(frozen=True)
class Finding:
    code: str
    fact_id: str
    store: str
    target: str
    message: str
    live_value: str | None = None
    observed_value: str | None = None
    line: int | None = None
    retire_uri: str | None = None
    verify_cmd: str | None = None
    severity: str = "error"

    def sort_key(self) -> tuple[str, str, str, str, int, str]:
        return (
            self.code,
            self.fact_id,
            self.store,
            self.target,
            self.line or 0,
            self.retire_uri or "",
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "fact_id": self.fact_id,
            "store": self.store,
            "target": self.target,
            "message": self.message,
        }
        if self.live_value is not None:
            out["live_value"] = self.live_value
        if self.observed_value is not None:
            out["observed_value"] = self.observed_value
        if self.line is not None:
            out["line"] = self.line
        if self.retire_uri is not None:
            out["retire_uri"] = self.retire_uri
        if self.verify_cmd is not None:
            out["verify_cmd"] = self.verify_cmd
        return out


@dataclass(frozen=True)
class FactOutcome:
    fact_id: str
    probe_type: str
    status: str  # ok | drift | error | soft_skip
    live_value: str | None = None
    finding_count: int = 0
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "fact_id": self.fact_id,
            "probe_type": self.probe_type,
            "status": self.status,
            "live_value": self.live_value,
            "finding_count": self.finding_count,
            "note": self.note,
        }


@dataclass(frozen=True)
class DoctorCheck:
    name: str
    ok: bool
    detail: str
    level: str = "ok"  # ok | warn | error

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ok": self.ok,
            "level": self.level,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class RunReport:
    findings: tuple[Finding, ...]
    soft_skips: tuple[Finding, ...]
    facts_checked: int
    stores_checked: tuple[str, ...]
    outcomes: tuple[FactOutcome, ...] = ()
    suppressed: tuple[Finding, ...] = ()

    @property
    def is_clean(self) -> bool:
        return len(self.findings) == 0

    def has_failure(self, fail_on: str = "error") -> bool:
        ranks = {"info": 1, "warn": 2, "error": 3}
        threshold = ranks.get(fail_on.lower(), 3)
        return any(ranks.get(f.severity.lower(), 3) >= threshold for f in self.findings)

    @property
    def retire_uris(self) -> tuple[str, ...]:
        return tuple(sorted({f.retire_uri for f in self.findings if f.retire_uri}))
