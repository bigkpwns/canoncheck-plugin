from __future__ import annotations

import os
import re
from datetime import date
from pathlib import Path

from ..models import AuditSettings, Finding, RetiredSpec, StoreAssertion, StoreSpec
from ..security import ensure_within_root, redact_secrets, validate_path
from .base import KnowledgeStore
from .markdown import is_excluded_path, iter_active_lines

_MD_LINK_PAT = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)]*)?\)")


class SkillsStore(KnowledgeStore):
    def __init__(
        self,
        spec: StoreSpec,
        settings: AuditSettings,
        *,
        today: date | None = None,
    ) -> None:
        super().__init__(spec, settings, today=today)
        root_str = spec.raw.get("root")
        if not root_str:
            raise ValueError(f"Skills store '{spec.name}' requires 'root'")
        self.root = validate_path(root_str, settings.deny_path_substrings)
        extra_paths = spec.raw.get("exclude_paths")
        base_ex = (*settings.exclude_paths, "**/.archive/**")
        if isinstance(extra_paths, list):
            self.exclude_paths = tuple(dict.fromkeys((*base_ex, *(str(x) for x in extra_paths))))
        else:
            self.exclude_paths = base_ex
        self.check_broken_refs = bool(spec.raw.get("check_broken_refs", False))

    def _iter_skill_files(self) -> list[tuple[str, Path]]:
        if not self.root.is_dir():
            return []
        results: list[tuple[str, Path]] = []
        for cur_root, dirs, files in os.walk(self.root):
            cur_path = Path(cur_root)
            rel_dir = cur_path.relative_to(self.root).as_posix()
            kept: list[str] = []
            for d in sorted(dirs, key=str.lower):
                child_rel = d if rel_dir == "." else f"{rel_dir}/{d}"
                if not is_excluded_path(f"{child_rel}/", self.exclude_paths):
                    kept.append(d)
            dirs[:] = kept

            for fname in sorted(files, key=str.lower):
                if fname.lower() != "skill.md":
                    continue
                fpath = cur_path / fname
                rel = fpath.relative_to(self.root).as_posix()
                if is_excluded_path(rel, self.exclude_paths):
                    continue
                results.append((rel, fpath))
        return results

    def _read_text(self, path: Path) -> str | None:
        try:
            if path.stat().st_size > self.settings.max_file_bytes:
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
        if assertion.file:
            target = ensure_within_root(self.root / assertion.file, self.root)
            validate_path(target, self.settings.deny_path_substrings)
            files = [(target.relative_to(self.root).as_posix(), target)]
        else:
            files = self._iter_skill_files()

        findings: list[Finding] = []
        matched = False
        pattern_seen = False
        safe_live = redact_secrets(live_value) if self.settings.redact_secrets else live_value

        for rel, fpath in files:
            if not fpath.is_file():
                findings.append(
                    Finding(
                        code="BROKEN_REF",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=rel,
                        message="Target SKILL.md does not exist",
                    )
                )
                continue
            text = self._read_text(fpath)
            if text is None:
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
                                target=rel,
                                line=lineno,
                                message="Skill value disagrees with live probe",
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
                    message="Assertion pattern not found in skill files",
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
                    message="Expected live value missing from skill files",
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
                    message="Unexpected value present in skill files",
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

        for rel, fpath in self._iter_skill_files():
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
                            target=rel,
                            line=lineno,
                            message=f"Retired value still present in SKILL.md{reason_suffix}",
                            observed_value=safe_val,
                            verify_cmd=f"canoncheck verify-retire {fact_id}",
                        )
                    )
        return findings

    def audit_store(self) -> list[Finding]:
        if not self.check_broken_refs:
            return []
        findings: list[Finding] = []
        for rel, fpath in self._iter_skill_files():
            text = self._read_text(fpath)
            if text is None:
                continue
            for lineno, line in iter_active_lines(text, self.settings.exclude_sections):
                for m in _MD_LINK_PAT.finditer(line):
                    ref = m.group(1).strip()
                    if not ref or "://" in ref or ref.startswith(("mailto:", "#")):
                        continue
                    candidate = (fpath.parent / ref).resolve(strict=False)
                    if not candidate.exists():
                        findings.append(
                            Finding(
                                code="BROKEN_REF",
                                fact_id=f"skill-ref:{rel}",
                                store=self.spec.name,
                                target=rel,
                                line=lineno,
                                message=f"Broken relative link in SKILL.md: {ref}",
                                observed_value=ref,
                            )
                        )
        return findings
