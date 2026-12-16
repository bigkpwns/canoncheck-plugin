from __future__ import annotations

import re
from datetime import date
from pathlib import Path

from ..models import AuditSettings, Finding, RetiredSpec, StoreAssertion, StoreSpec
from ..security import redact_secrets, validate_path
from .base import KnowledgeStore
from .markdown import iter_active_lines


class FlatMemoryStore(KnowledgeStore):
    def __init__(
        self,
        spec: StoreSpec,
        settings: AuditSettings,
        *,
        today: date | None = None,
    ) -> None:
        super().__init__(spec, settings, today=today)
        raw_files = spec.raw.get("files") or []
        if not isinstance(raw_files, list) or not raw_files:
            raise ValueError(f"FlatMemory store '{spec.name}' requires non-empty 'files' list")
        self.files = [validate_path(f, settings.deny_path_substrings) for f in raw_files]

    def _select_files(self, assertion: StoreAssertion) -> list[Path]:
        if not assertion.file:
            return self.files
        want = assertion.file.replace("\\", "/").lower()
        return [
            p
            for p in self.files
            if p.name.lower() == want or p.as_posix().lower().endswith(want)
        ]

    def _read_text(self, path: Path) -> str | None:
        try:
            if not path.is_file() or path.stat().st_size > self.settings.max_file_bytes:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def check_assertion(
        self,
        fact_id: str,
        live_value: str | None,
        assertion: StoreAssertion,
    ) -> list[Finding]:
        if live_value is None:
            return []
        files = self._select_files(assertion)
        if not files:
            return [
                Finding(
                    code="BROKEN_REF",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=assertion.file or self.spec.name,
                    message="No configured memory file matched assertion target",
                )
            ]

        findings: list[Finding] = []
        matched = False
        pattern_seen = False
        safe_live = redact_secrets(live_value) if self.settings.redact_secrets else live_value

        for fpath in files:
            text = self._read_text(fpath)
            if text is None:
                findings.append(
                    Finding(
                        code="BROKEN_REF",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=fpath.name,
                        message=f"Memory file missing or unreadable: {fpath.name}",
                    )
                )
                continue
            active_lines = iter_active_lines(text, self.settings.exclude_sections)
            if assertion.pattern:
                rx = re.compile(assertion.pattern)
                mode = assertion.match_mode
                mismatches: list[Finding] = []
                file_matched = False
                for lineno, line in active_lines:
                    m = rx.search(line)
                    if not m:
                        continue
                    pattern_seen = True
                    observed = (
                        m.group("value")
                        if "value" in m.groupdict()
                        else m.group(1) if m.groups() else m.group(0)
                    ).strip()
                    if observed == live_value:
                        matched = True
                        file_matched = True
                    else:
                        safe_obs = (
                            redact_secrets(observed)
                            if self.settings.redact_secrets
                            else observed
                        )
                        mismatches.append(
                            Finding(
                                code="VALUE_DRIFT",
                                fact_id=fact_id,
                                store=self.spec.name,
                                target=fpath.name,
                                line=lineno,
                                message="Memory file value disagrees with live probe",
                                live_value=safe_live,
                                observed_value=safe_obs,
                                verify_cmd=f"canoncheck run --fact {fact_id}",
                            )
                        )
                    if mode == "first":
                        break
                if mode == "any":
                    if not file_matched:
                        findings.extend(mismatches)
                else:
                    findings.extend(mismatches)
            else:
                if any(live_value in line for _, line in active_lines):
                    matched = True

        if assertion.pattern and not pattern_seen:
            findings.append(
                Finding(
                    code="VALUE_DRIFT",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=assertion.file or self.spec.name,
                    message="Assertion pattern not found in memory files",
                    live_value=safe_live,
                    observed_value="not_found",
                    verify_cmd=f"canoncheck run --fact {fact_id}",
                )
            )
        elif not assertion.pattern and assertion.expect_present and not matched:
            findings.append(
                Finding(
                    code="VALUE_DRIFT",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=assertion.file or self.spec.name,
                    message="Expected live value missing from memory files",
                    live_value=safe_live,
                    observed_value="absent",
                    verify_cmd=f"canoncheck run --fact {fact_id}",
                )
            )
        elif not assertion.pattern and not assertion.expect_present and matched:
            findings.append(
                Finding(
                    code="VALUE_DRIFT",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=assertion.file or self.spec.name,
                    message="Unexpected value present in memory files",
                    live_value="absent",
                    observed_value=safe_live,
                    verify_cmd=f"canoncheck run --fact {fact_id}",
                )
            )
        return findings

    def sweep_retired(self, fact_id: str, retired: RetiredSpec) -> list[Finding]:
        findings: list[Finding] = []
        needle = retired.value if retired.case_sensitive else retired.value.lower()
        safe_val = redact_secrets(retired.value) if self.settings.redact_secrets else retired.value
        reason_suffix = f" ({retired.reason})" if retired.reason else ""

        for fpath in self.files:
            text = self._read_text(fpath)
            if text is None:
                continue
            for lineno, line in iter_active_lines(text, self.settings.exclude_sections):
                hay = line if retired.case_sensitive else line.lower()
                if needle in hay:
                    findings.append(
                        Finding(
                            code="RETIRED_LEFTOVER",
                            fact_id=fact_id,
                            store=self.spec.name,
                            target=fpath.name,
                            line=lineno,
                            message=f"Retired value still present in memory file{reason_suffix}",
                            observed_value=safe_val,
                            verify_cmd=f"canoncheck verify-retire {fact_id}",
                        )
                    )
        return findings
