from __future__ import annotations

import fnmatch
import os
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterable

import yaml

from ..models import AuditSettings, Finding, RetiredSpec, StoreAssertion, StoreSpec
from ..probes import run_probe
from ..security import ensure_within_root, redact_secrets, validate_path
from .base import KnowledgeStore

_HEADING_PAT = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_FENCE_PAT = re.compile(r"^\s*(```|~~~)\s*([A-Za-z0-9_-]*)\s*$")


def is_excluded_path(rel_posix: str, patterns: Iterable[str]) -> bool:
    norm = rel_posix.replace("\\", "/").lstrip("/")
    for raw_pat in patterns:
        pat = raw_pat.replace("\\", "/")
        if fnmatch.fnmatch(norm, pat):
            return True
        if pat.startswith("**/") and fnmatch.fnmatch(norm, pat[3:]):
            return True
        if pat.startswith("**/") and pat.endswith("/**"):
            segment = pat[3:-3].strip("/")
            if segment and (
                norm.startswith(f"{segment}/")
                or f"/{segment}/" in norm
                or norm == segment
            ):
                return True
    return False


def parse_frontmatter(text: str) -> tuple[dict[str, Any], int]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, 1
    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() in {"---", "..."}:
            end_idx = i
            break
    if end_idx is None:
        return {}, 1
    block = "\n".join(lines[1:end_idx])
    try:
        parsed = yaml.safe_load(block)
    except yaml.YAMLError:
        parsed = {}
    return (parsed if isinstance(parsed, dict) else {}), end_idx + 2


def parse_iso_date(raw: Any) -> date | None:
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(s[:10], fmt).date()
        except ValueError:
            continue
    return None


def iter_active_lines(
    text: str,
    exclude_sections: tuple[str, ...],
    *,
    skip_blockquotes: bool = False,
) -> list[tuple[int, str]]:
    _, start_line = parse_frontmatter(text)
    lines = text.splitlines()
    excluded_lower = tuple(s.strip().lower() for s in exclude_sections if s.strip())
    active: list[tuple[int, str]] = []
    skip_level: int | None = None
    in_fence = False
    in_canoncheck_fence = False

    for idx in range(start_line - 1, len(lines)):
        lineno = idx + 1
        line = lines[idx]
        fm = _FENCE_PAT.match(line)
        if fm:
            if not in_fence:
                in_fence = True
                in_canoncheck_fence = fm.group(2).strip().lower() == "canoncheck"
                if skip_level is None and not in_canoncheck_fence:
                    active.append((lineno, line))
            else:
                was_cc = in_canoncheck_fence
                in_fence = False
                in_canoncheck_fence = False
                if skip_level is None and not was_cc:
                    active.append((lineno, line))
            continue

        if in_canoncheck_fence:
            continue

        if not in_fence:
            hm = _HEADING_PAT.match(line)
            if hm:
                level = len(hm.group(1))
                title = hm.group(2).strip().lower()
                if skip_level is not None and level <= skip_level:
                    skip_level = None
                if skip_level is None and any(ex in title for ex in excluded_lower):
                    skip_level = level
                    continue

        if skip_level is not None:
            continue
        if skip_blockquotes and line.lstrip().startswith(">"):
            continue
        active.append((lineno, line))

    return active


def extract_inline_blocks(
    text: str, exclude_sections: tuple[str, ...]
) -> list[tuple[int, dict[str, Any]]]:
    _, start_line = parse_frontmatter(text)
    lines = text.splitlines()
    excluded_lower = tuple(s.strip().lower() for s in exclude_sections if s.strip())
    blocks: list[tuple[int, dict[str, Any]]] = []
    skip_level: int | None = None
    in_fence = False
    in_cc = False
    buf: list[str] = []
    block_start = 1

    for idx in range(start_line - 1, len(lines)):
        lineno = idx + 1
        line = lines[idx]
        fm = _FENCE_PAT.match(line)
        if fm:
            if not in_fence:
                in_fence = True
                if skip_level is None and fm.group(2).strip().lower() == "canoncheck":
                    in_cc = True
                    buf = []
                    block_start = lineno
            else:
                if in_cc:
                    try:
                        parsed = yaml.safe_load("\n".join(buf))
                    except yaml.YAMLError:
                        parsed = None
                    if isinstance(parsed, dict):
                        blocks.append((block_start, parsed))
                in_fence = False
                in_cc = False
                buf = []
            continue

        if in_cc:
            buf.append(line)
            continue

        if not in_fence:
            hm = _HEADING_PAT.match(line)
            if hm:
                level = len(hm.group(1))
                title = hm.group(2).strip().lower()
                if skip_level is not None and level <= skip_level:
                    skip_level = None
                if skip_level is None and any(ex in title for ex in excluded_lower):
                    skip_level = level
    return blocks


class MarkdownStore(KnowledgeStore):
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
            raise ValueError(f"Markdown store '{spec.name}' requires 'root'")
        self.root = validate_path(root_str, settings.deny_path_substrings)
        self.ttl_days_default: int | None = (
            int(spec.raw["ttl_days_default"])
            if spec.raw.get("ttl_days_default") is not None
            else None
        )
        self.date_field = str(spec.raw.get("date_field", "last_verified"))
        self.skip_blockquotes = bool(spec.raw.get("skip_blockquotes", False))
        self.parse_inline_blocks = bool(spec.raw.get("parse_inline_blocks", False))
        extra_ex = spec.raw.get("exclude_sections")
        if isinstance(extra_ex, list):
            self.exclude_sections = tuple(
                dict.fromkeys((*settings.exclude_sections, *(str(x) for x in extra_ex)))
            )
        else:
            self.exclude_sections = settings.exclude_sections
        extra_paths = spec.raw.get("exclude_paths")
        if isinstance(extra_paths, list):
            self.exclude_paths = tuple(
                dict.fromkeys((*settings.exclude_paths, *(str(x) for x in extra_paths)))
            )
        else:
            self.exclude_paths = settings.exclude_paths

    def _iter_md_files(self) -> list[tuple[str, Path]]:
        if not self.root.is_dir():
            return []
        found: list[tuple[str, Path]] = []
        for cur_root, dirs, files in os.walk(self.root):
            cur_path = Path(cur_root)
            rel_dir = cur_path.relative_to(self.root).as_posix()
            kept_dirs: list[str] = []
            for d in sorted(dirs, key=str.lower):
                child_rel = d if rel_dir == "." else f"{rel_dir}/{d}"
                if not is_excluded_path(f"{child_rel}/", self.exclude_paths):
                    kept_dirs.append(d)
            dirs[:] = kept_dirs

            for fname in sorted(files, key=str.lower):
                if not fname.lower().endswith(".md"):
                    continue
                fpath = cur_path / fname
                rel = fpath.relative_to(self.root).as_posix()
                if is_excluded_path(rel, self.exclude_paths):
                    continue
                found.append((rel, fpath))
        return found

    def _read_text(self, path: Path) -> str | None:
        try:
            if path.stat().st_size > self.settings.max_file_bytes:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def _resolve_target_files(self, assertion: StoreAssertion) -> list[tuple[str, Path]]:
        if assertion.file:
            target = ensure_within_root(self.root / assertion.file, self.root)
            validate_path(target, self.settings.deny_path_substrings)
            rel = target.relative_to(self.root).as_posix()
            return [(rel, target)]
        return self._iter_md_files()

    def _check_ttl(
        self,
        fact_id: str,
        rel: str,
        frontmatter: dict[str, Any],
        max_age_days: int,
        date_field: str,
    ) -> list[Finding]:
        raw_val = frontmatter.get(date_field)
        parsed = parse_iso_date(raw_val)
        if parsed is None:
            return [
                Finding(
                    code="STALE_VERIFICATION",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=rel,
                    message=f"Missing or unparseable '{date_field}' frontmatter date",
                    observed_value=str(raw_val) if raw_val is not None else "missing",
                )
            ]
        age = (self.today - parsed).days
        if age > max_age_days:
            return [
                Finding(
                    code="STALE_VERIFICATION",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=rel,
                    message=f"'{date_field}' is {age}d old (TTL {max_age_days}d)",
                    live_value=f"<= {max_age_days}d",
                    observed_value=parsed.isoformat(),
                )
            ]
        return []

    def check_assertion(
        self,
        fact_id: str,
        live_value: str | None,
        assertion: StoreAssertion,
    ) -> list[Finding]:
        findings: list[Finding] = []
        targets = self._resolve_target_files(assertion)
        if not targets:
            return [
                Finding(
                    code="PROBE_ERROR",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=assertion.file or str(self.root),
                    message="No markdown files found in store target",
                )
            ]

        matched_any = False
        pattern_matched_any = False
        for rel, fpath in targets:
            if not fpath.is_file():
                findings.append(
                    Finding(
                        code="BROKEN_REF",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=rel,
                        message="Target markdown document does not exist",
                    )
                )
                continue

            text = self._read_text(fpath)
            if text is None:
                continue
            fm, _ = parse_frontmatter(text)
            if assertion.max_age_days is not None:
                findings.extend(
                    self._check_ttl(
                        fact_id, rel, fm, assertion.max_age_days, assertion.date_field
                    )
                )

            if live_value is None:
                continue

            active_lines = iter_active_lines(
                text, self.exclude_sections, skip_blockquotes=self.skip_blockquotes
            )
            if assertion.pattern:
                rx = re.compile(assertion.pattern)
                mode = assertion.match_mode
                mismatches: list[Finding] = []
                file_matched = False
                for lineno, line in active_lines:
                    m = rx.search(line)
                    if not m:
                        continue
                    pattern_matched_any = True
                    observed = (
                        m.group("value")
                        if "value" in m.groupdict()
                        else m.group(1) if m.groups() else m.group(0)
                    ).strip()
                    if observed == live_value:
                        matched_any = True
                        file_matched = True
                    else:
                        msg_obs = (
                            redact_secrets(observed)
                            if self.settings.redact_secrets
                            else observed
                        )
                        msg_live = (
                            redact_secrets(live_value)
                            if self.settings.redact_secrets
                            else live_value
                        )
                        mismatches.append(
                            Finding(
                                code="VALUE_DRIFT",
                                fact_id=fact_id,
                                store=self.spec.name,
                                target=rel,
                                line=lineno,
                                message="Document value disagrees with live probe",
                                live_value=msg_live,
                                observed_value=msg_obs,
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
                    matched_any = True

        if live_value is not None:
            safe_live = (
                redact_secrets(live_value) if self.settings.redact_secrets else live_value
            )
            if assertion.pattern and not pattern_matched_any:
                findings.append(
                    Finding(
                        code="VALUE_DRIFT",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=assertion.file or self.spec.name,
                        message="Assertion pattern not found in active document sections",
                        live_value=safe_live,
                        observed_value="not_found",
                        verify_cmd=f"canoncheck run --fact {fact_id}",
                    )
                )
            elif not assertion.pattern and assertion.expect_present and not matched_any:
                findings.append(
                    Finding(
                        code="VALUE_DRIFT",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=assertion.file or self.spec.name,
                        message="Expected live value missing from active document sections",
                        live_value=safe_live,
                        observed_value="absent",
                        verify_cmd=f"canoncheck run --fact {fact_id}",
                    )
                )
            elif not assertion.pattern and not assertion.expect_present and matched_any:
                findings.append(
                    Finding(
                        code="VALUE_DRIFT",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=assertion.file or self.spec.name,
                        message="Unexpected value present in active document sections",
                        live_value="absent",
                        observed_value=safe_live,
                        verify_cmd=f"canoncheck run --fact {fact_id}",
                    )
                )

        return findings

    def sweep_retired(self, fact_id: str, retired: RetiredSpec) -> list[Finding]:
        findings: list[Finding] = []
        needle = retired.value if retired.case_sensitive else retired.value.lower()
        safe_val = (
            redact_secrets(retired.value) if self.settings.redact_secrets else retired.value
        )
        reason_suffix = f" ({retired.reason})" if retired.reason else ""

        for rel, fpath in self._iter_md_files():
            text = self._read_text(fpath)
            if text is None:
                continue
            for lineno, line in iter_active_lines(
                text, self.exclude_sections, skip_blockquotes=self.skip_blockquotes
            ):
                hay = line if retired.case_sensitive else line.lower()
                if needle in hay:
                    findings.append(
                        Finding(
                            code="RETIRED_LEFTOVER",
                            fact_id=fact_id,
                            store=self.spec.name,
                            target=rel,
                            line=lineno,
                            message=f"Retired value still present in active doc section{reason_suffix}",
                            observed_value=safe_val,
                            verify_cmd=f"canoncheck verify-retire {fact_id}",
                        )
                    )
        return findings

    def _audit_inline_blocks(self, rel: str, text: str) -> list[Finding]:
        findings: list[Finding] = []
        blocks = extract_inline_blocks(text, self.exclude_sections)
        for _, block in blocks:
            raw_facts = block.get("facts") if isinstance(block.get("facts"), list) else [block]
            for item in raw_facts:
                if not isinstance(item, dict) or "id" not in item:
                    continue
                fact_id = str(item["id"]).strip()
                probe = item.get("probe")
                if isinstance(probe, dict) and probe.get("path"):
                    probe = dict(probe)
                    probe["path"] = str(
                        validate_path(probe["path"], self.settings.deny_path_substrings)
                    )
                probe_res = run_probe(probe if isinstance(probe, dict) else None, self.settings)
                if probe_res.soft_skipped:
                    findings.append(
                        Finding(
                            code="SOFT_SKIP",
                            fact_id=fact_id,
                            store=self.spec.name,
                            target=rel,
                            message=probe_res.error or "Soft-unreachable inline probe skipped",
                        )
                    )
                elif not probe_res.ok:
                    findings.append(
                        Finding(
                            code="PROBE_ERROR",
                            fact_id=fact_id,
                            store=self.spec.name,
                            target=rel,
                            message=probe_res.error or "Inline probe failed",
                        )
                    )
                else:
                    assertion = StoreAssertion(
                        store=self.spec.name,
                        file=rel,
                        pattern=str(item["pattern"]) if item.get("pattern") is not None else None,
                        expect_present=bool(item.get("expect_present", True)),
                        max_age_days=(
                            int(item["max_age_days"])
                            if item.get("max_age_days") is not None
                            else None
                        ),
                        date_field=str(item.get("date_field", self.date_field)),
                        match_mode=str(item.get("match_mode", "first")).strip().lower(),
                    )
                    findings.extend(self.check_assertion(fact_id, probe_res.value, assertion))

                for r in item.get("retired") or []:
                    val = r if isinstance(r, str) else str(r.get("value", ""))
                    if not val:
                        continue
                    reason = "" if isinstance(r, str) else str(r.get("reason", ""))
                    case_sens = False if isinstance(r, str) else bool(r.get("case_sensitive", False))
                    needle = val if case_sens else val.lower()
                    safe_val = redact_secrets(val) if self.settings.redact_secrets else val
                    reason_suffix = f" ({reason})" if reason else ""
                    for lineno, line in iter_active_lines(
                        text, self.exclude_sections, skip_blockquotes=self.skip_blockquotes
                    ):
                        hay = line if case_sens else line.lower()
                        if needle in hay:
                            findings.append(
                                Finding(
                                    code="RETIRED_LEFTOVER",
                                    fact_id=fact_id,
                                    store=self.spec.name,
                                    target=rel,
                                    line=lineno,
                                    message=f"Retired value still present in active doc section{reason_suffix}",
                                    observed_value=safe_val,
                                )
                            )
        return findings

    def audit_store(self) -> list[Finding]:
        run_ttl = self.ttl_days_default is not None and bool(self.spec.raw.get("audit_ttl", False))
        if not run_ttl and not self.parse_inline_blocks:
            return []
        findings: list[Finding] = []
        for rel, fpath in self._iter_md_files():
            text = self._read_text(fpath)
            if text is None:
                continue
            if run_ttl and self.ttl_days_default is not None:
                fm, _ = parse_frontmatter(text)
                if self.date_field in fm:
                    findings.extend(
                        self._check_ttl(
                            f"ttl:{rel}", rel, fm, self.ttl_days_default, self.date_field
                        )
                    )
            if self.parse_inline_blocks:
                findings.extend(self._audit_inline_blocks(rel, text))
        return findings
