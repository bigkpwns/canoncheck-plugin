from __future__ import annotations

import re
import sqlite3
import urllib.parse
from contextlib import closing
from datetime import date
from pathlib import Path

from ..models import AuditSettings, ConfigError, Finding, RetiredSpec, StoreAssertion, StoreSpec
from ..security import redact_secrets, validate_path
from .base import KnowledgeStore

_FORBIDDEN_SQL_PAT = re.compile(
    r"(?i)\b(insert|update|delete|drop|alter|attach|detach|pragma|vacuum|create|reindex|replace\s+into)\b"
)


def _validate_readonly_sql(sql: str) -> str:
    cleaned = sql.strip().rstrip(";").strip()
    if not cleaned:
        raise ConfigError("sqlite_query store requires non-empty 'query' SQL")
    if ";" in cleaned:
        raise ConfigError("sqlite_query forbids multi-statement SQL")
    if not re.match(r"(?i)^(select|with)\b", cleaned):
        raise ConfigError("sqlite_query only permits read-only SELECT / WITH queries")
    if _FORBIDDEN_SQL_PAT.search(cleaned):
        raise ConfigError("sqlite_query forbids mutating or DDL SQL keywords")
    return cleaned


class SqliteQueryStore(KnowledgeStore):
    def __init__(
        self,
        spec: StoreSpec,
        settings: AuditSettings,
        *,
        today: date | None = None,
    ) -> None:
        super().__init__(spec, settings, today=today)
        raw_db = spec.raw.get("db_path") or spec.raw.get("path")
        if not raw_db:
            raise ConfigError(f"sqlite_query store '{spec.name}' requires 'db_path'")
        self.db_path = validate_path(str(raw_db), settings.deny_path_substrings)
        self.query_sql = _validate_readonly_sql(str(spec.raw.get("query", "")))
        self.max_rows = max(1, min(int(spec.raw.get("max_rows", 500)), 5000))
        self.timeout = float(spec.raw.get("timeout", min(settings.default_timeout_seconds, 5.0)))
        self.reachability = str(spec.raw.get("reachability", "required")).strip().lower()
        raw_ex = spec.raw.get("exclude_id_substrings")
        self.exclude_id_substrings = (
            tuple(str(x).lower() for x in raw_ex if str(x).strip())
            if isinstance(raw_ex, list)
            else ()
        )

    def _connect_readonly(self) -> sqlite3.Connection:
        if not self.db_path.is_file():
            raise FileNotFoundError(f"SQLite database not found: {self.db_path}")
        uri_path = urllib.parse.quote(self.db_path.as_posix(), safe="/:")
        conn = sqlite3.connect(
            f"file:{uri_path}?mode=ro",
            uri=True,
            timeout=self.timeout,
        )
        conn.execute("PRAGMA query_only = ON")
        return conn

    def _run_query(self, term: str) -> tuple[list[tuple[str, str]], str | None]:
        try:
            with closing(self._connect_readonly()) as conn:
                cur = conn.cursor()
                if ":pattern" in self.query_sql or ":query" in self.query_sql:
                    cur.execute(
                        self.query_sql,
                        {"query": term, "pattern": f"%{term}%"},
                    )
                elif "?" in self.query_sql:
                    count = self.query_sql.count("?")
                    cur.execute(self.query_sql, tuple(f"%{term}%" for _ in range(count)))
                else:
                    cur.execute(self.query_sql)
                raw_rows = cur.fetchmany(self.max_rows)
        except (OSError, sqlite3.Error) as exc:
            msg = redact_secrets(str(exc)) if self.settings.redact_secrets else str(exc)
            return [], f"SQLite read error: {msg}"

        rows: list[tuple[str, str]] = []
        for idx, row in enumerate(raw_rows):
            if len(row) >= 2:
                rows.append((str(row[0]), "" if row[1] is None else str(row[1])))
            elif len(row) == 1:
                rows.append((f"row:{idx}", "" if row[0] is None else str(row[0])))
        return rows, None

    def _error_finding(self, fact_id: str, err: str) -> Finding:
        code = "SOFT_SKIP" if self.reachability == "soft" else "PROBE_ERROR"
        return Finding(
            code=code,
            fact_id=fact_id,
            store=self.spec.name,
            target=self.db_path.name,
            message=err,
        )

    def check_assertion(
        self,
        fact_id: str,
        live_value: str | None,
        assertion: StoreAssertion,
    ) -> list[Finding]:
        if live_value is None:
            return []
        term = assertion.query or live_value
        rows, err = self._run_query(term)
        if err is not None:
            return [self._error_finding(fact_id, err)]

        safe_live = redact_secrets(live_value) if self.settings.redact_secrets else live_value
        if assertion.pattern:
            rx = re.compile(assertion.pattern)
            findings: list[Finding] = []
            seen = False
            for row_id, text in rows:
                m = rx.search(text)
                if not m:
                    continue
                seen = True
                observed = (
                    m.group("value")
                    if "value" in m.groupdict()
                    else m.group(1) if m.groups() else m.group(0)
                ).strip()
                if observed != live_value:
                    safe_obs = (
                        redact_secrets(observed)
                        if self.settings.redact_secrets
                        else observed
                    )
                    findings.append(
                        Finding(
                            code="VALUE_DRIFT",
                            fact_id=fact_id,
                            store=self.spec.name,
                            target=row_id,
                            retire_uri=row_id,
                            message="SQLite record disagrees with live probe",
                            live_value=safe_live,
                            observed_value=safe_obs,
                            verify_cmd=f"canoncheck run --fact {fact_id}",
                        )
                    )
            if not seen:
                findings.append(
                    Finding(
                        code="VALUE_DRIFT",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=self.db_path.name,
                        message="Assertion pattern not found in SQLite query results",
                        live_value=safe_live,
                        observed_value="not_found",
                        verify_cmd=f"canoncheck run --fact {fact_id}",
                    )
                )
            return findings

        found_rows = [
            row_id for row_id, text in rows if live_value.lower() in text.lower()
        ]
        if assertion.expect_present and not found_rows:
            return [
                Finding(
                    code="VALUE_DRIFT",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=self.db_path.name,
                    message="Expected live value missing from SQLite query results",
                    live_value=safe_live,
                    observed_value="absent",
                    verify_cmd=f"canoncheck run --fact {fact_id}",
                )
            ]
        if not assertion.expect_present and found_rows:
            return [
                Finding(
                    code="VALUE_DRIFT",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=row_id,
                    retire_uri=row_id,
                    message="Unexpected value present in SQLite query results",
                    live_value="absent",
                    observed_value=safe_live,
                    verify_cmd=f"canoncheck run --fact {fact_id}",
                )
                for row_id in found_rows
            ]
        return []

    def sweep_retired(self, fact_id: str, retired: RetiredSpec) -> list[Finding]:
        term = retired.query or retired.value
        rows, err = self._run_query(term)
        if err is not None:
            return [self._error_finding(fact_id, err)]

        needle = retired.value if retired.case_sensitive else retired.value.lower()
        safe_val = redact_secrets(retired.value) if self.settings.redact_secrets else retired.value
        reason_suffix = f" ({retired.reason})" if retired.reason else ""
        findings: list[Finding] = []

        for row_id, text in rows:
            if any(ex in row_id.lower() for ex in self.exclude_id_substrings):
                continue
            hay = f"{row_id}\n{text}"
            hay_cmp = hay if retired.case_sensitive else hay.lower()
            if needle in hay_cmp:
                findings.append(
                    Finding(
                        code="RETIRED_LEFTOVER",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=row_id,
                        retire_uri=row_id,
                        message=f"Retired value still present in SQLite store{reason_suffix}",
                        observed_value=safe_val,
                        verify_cmd=f"canoncheck verify-retire {fact_id}",
                    )
                )
        return findings
