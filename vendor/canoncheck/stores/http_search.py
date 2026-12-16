from __future__ import annotations

import json
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import date
from typing import Any

from ..models import AuditSettings, Finding, RetiredSpec, StoreAssertion, StoreSpec
from ..security import build_http_opener, redact_secrets
from .base import KnowledgeStore

_MAX_RESPONSE_BYTES = 2 * 1024 * 1024

HTTP_SEARCH_PRESETS: dict[str, dict[str, Any]] = {
    "mem0": {
        "endpoint": "https://api.mem0.ai/v1/memories/search/",
        "method": "POST",
        "auth_header": "Authorization",
        "auth_prefix": "Token ",
        "api_key_env": "MEM0_API_KEY",
        "body_template": {"query": "{query}", "limit": 10},
        "items_path": "results",
        "id_field": "id",
        "text_field": "memory",
    },
    "supermemory": {
        "endpoint": "https://api.supermemory.ai/v3/search",
        "method": "POST",
        "auth_header": "Authorization",
        "auth_prefix": "Bearer ",
        "api_key_env": "SUPERMEMORY_API_KEY",
        "body_template": {"q": "{query}", "limit": 10},
        "items_path": "results",
        "id_field": "documentId",
        "fallback_id_fields": ["id", "uri"],
        "text_field": "chunks",
        "fallback_text_fields": ["memory", "content", "text"],
    },
    "hindsight": {
        "endpoint": "http://127.0.0.1:8888/v1/default/banks/default/memories/recall",
        "method": "POST",
        "auth_header": "Authorization",
        "auth_prefix": "Bearer ",
        "api_key_env": "HINDSIGHT_API_KEY",
        "body_template": {"query": "{query}", "max_tokens": 2048},
        "items_path": "results",
        "id_field": "id",
        "text_field": "text",
        "fallback_text_fields": ["content", "fact", "memory"],
    },
}


@dataclass(frozen=True)
class SearchHit:
    item_id: str
    text: str


def _render_template(obj: Any, replacements: dict[str, str]) -> Any:
    if isinstance(obj, str):
        out = obj
        for k, v in replacements.items():
            out = out.replace(f"{{{k}}}", v)
        return out
    if isinstance(obj, list):
        return [_render_template(x, replacements) for x in obj]
    if isinstance(obj, dict):
        return {k: _render_template(v, replacements) for k, v in obj.items()}
    return obj


def _traverse(data: Any, dotted_path: str) -> Any:
    if not dotted_path:
        return data
    cur = data
    for seg in dotted_path.split("."):
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list):
            try:
                cur = cur[int(seg)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return cur


def _flatten_text(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val.strip()
    if isinstance(val, list):
        parts: list[str] = []
        for entry in val:
            if isinstance(entry, str) and entry.strip():
                parts.append(entry.strip())
            elif isinstance(entry, dict):
                for key in ("content", "text", "memory", "abstract", "fact"):
                    s = entry.get(key)
                    if isinstance(s, str) and s.strip():
                        parts.append(s.strip())
                        break
        return "\n".join(parts)
    if isinstance(val, dict):
        for key in ("content", "text", "memory", "abstract", "fact"):
            s = val.get(key)
            if isinstance(s, str) and s.strip():
                return s.strip()
    return str(val).strip()


class HttpSearchStore(KnowledgeStore):
    def __init__(
        self,
        spec: StoreSpec,
        settings: AuditSettings,
        *,
        today: date | None = None,
        preset_name: str | None = None,
    ) -> None:
        super().__init__(spec, settings, today=today)
        merged: dict[str, Any] = {}
        if preset_name and preset_name in HTTP_SEARCH_PRESETS:
            merged.update(HTTP_SEARCH_PRESETS[preset_name])
        merged.update(spec.raw)

        self.preset_name = preset_name or "http_search"
        self.endpoint = str(merged.get("endpoint") or "").strip()
        self.method = str(merged.get("method", "POST")).strip().upper()
        self.auth_header = str(merged.get("auth_header", "Authorization")).strip()
        self.auth_prefix = str(merged.get("auth_prefix", "Bearer "))
        self.api_key_env = str(merged.get("api_key_env") or "").strip()
        self.api_key = os.environ.get(self.api_key_env, "").strip() if self.api_key_env else ""
        self.extra_headers = (
            {str(k): str(v) for k, v in merged["headers"].items()}
            if isinstance(merged.get("headers"), dict)
            else {}
        )
        self.body_template = merged.get("body_template")
        if self.body_template is None and self.method == "POST":
            self.body_template = {"query": "{query}"}
        self.query_param = str(merged.get("query_param", "q")).strip()
        self.user_id = str(merged.get("user_id") or "").strip()
        self.items_path = str(merged.get("items_path", "") or "").strip()
        self.id_field = str(merged.get("id_field", "id")).strip()
        self.fallback_id_fields = tuple(
            str(x) for x in (merged.get("fallback_id_fields") or ("id", "uri", "documentId"))
        )
        self.text_field = str(merged.get("text_field", "text")).strip()
        self.fallback_text_fields = tuple(
            str(x)
            for x in (
                merged.get("fallback_text_fields")
                or ("memory", "content", "text", "abstract", "fact")
            )
        )
        self.timeout = float(merged.get("timeout", max(settings.default_timeout_seconds, 8.0)))
        self.reachability = str(merged.get("reachability", "required")).strip().lower()
        self.bypass_proxy = merged.get("bypass_proxy")
        raw_ex = merged.get("exclude_id_substrings") or merged.get("exclude_uri_substrings")
        self.exclude_id_substrings = (
            tuple(str(x).lower() for x in raw_ex if str(x).strip())
            if isinstance(raw_ex, list)
            else ()
        )
        self._cache: dict[str, tuple[list[SearchHit], str | None, bool]] = {}
        self._lock = threading.Lock()

    def _headers(self) -> dict[str, str]:
        h = {
            "Accept": "application/json",
            "User-Agent": "canoncheck/0.1",
            **self.extra_headers,
        }
        if self.method == "POST":
            h.setdefault("Content-Type", "application/json")
        if self.api_key and self.auth_header:
            h[self.auth_header] = f"{self.auth_prefix}{self.api_key}"
        return h

    def _extract_hits(self, parsed: Any) -> list[SearchHit]:
        items: Any = None
        if isinstance(parsed, list):
            items = parsed
        elif isinstance(parsed, dict):
            if self.items_path:
                items = _traverse(parsed, self.items_path)
            if not isinstance(items, list):
                for key in ("results", "memories", "data", "items", "hits"):
                    if isinstance(parsed.get(key), list):
                        items = parsed[key]
                        break
        if not isinstance(items, list):
            return []

        hits: list[SearchHit] = []
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            item_id = ""
            for fld in (self.id_field, *self.fallback_id_fields):
                raw_id = item.get(fld)
                if raw_id is not None and str(raw_id).strip():
                    item_id = str(raw_id).strip()
                    break
            if not item_id:
                item_id = f"{self.spec.name}:item-{idx}"

            text = _flatten_text(item.get(self.text_field))
            if not text:
                for fld in self.fallback_text_fields:
                    text = _flatten_text(item.get(fld))
                    if text:
                        break
            hits.append(SearchHit(item_id=item_id, text=text))
        return hits

    def search(self, query: str) -> tuple[list[SearchHit], str | None, bool]:
        with self._lock:
            if query in self._cache:
                return self._cache[query]
        if not self.endpoint or not self.endpoint.startswith(("http://", "https://")):
            err = f"{self.preset_name} endpoint is missing or invalid"
            with self._lock:
                self._cache[query] = ([], err, False)
            return [], err, False

        replacements = {"query": query, "user_id": self.user_id}
        url = self.endpoint
        data: bytes | None = None
        if self.method == "GET":
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode({self.query_param: query})}"
        else:
            payload = _render_template(self.body_template, replacements)
            if isinstance(payload, dict) and self.user_id and "user_id" not in payload:
                payload["user_id"] = self.user_id
            data = json.dumps(payload).encode("utf-8")

        req = urllib.request.Request(url, data=data, headers=self._headers(), method=self.method)
        opener = build_http_opener(url, bypass_proxy=self.bypass_proxy)
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw_body = resp.read(_MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
            parsed = json.loads(raw_body)
        except urllib.error.HTTPError as exc:
            is_auth = exc.code in {401, 403}
            err = (
                f"{self.preset_name} auth error (HTTP {exc.code})"
                if is_auth
                else f"{self.preset_name} HTTP {exc.code}"
            )
            with self._lock:
                self._cache[query] = ([], err, is_auth)
            return [], err, is_auth
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            msg = redact_secrets(str(exc)) if self.settings.redact_secrets else str(exc)
            err = f"{self.preset_name} request failed: {msg}"
            with self._lock:
                self._cache[query] = ([], err, False)
            return [], err, False

        hits = self._extract_hits(parsed)
        with self._lock:
            self._cache[query] = (hits, None, False)
        return hits, None, False

    def _error_finding(self, fact_id: str, err: str, *, fatal: bool = False) -> Finding:
        code = "PROBE_ERROR" if (fatal or self.reachability != "soft") else "SOFT_SKIP"
        return Finding(
            code=code,
            fact_id=fact_id,
            store=self.spec.name,
            target=self.endpoint or self.spec.name,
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
        query = assertion.query or live_value
        hits, err, is_fatal = self.search(query)
        if err is not None:
            return [self._error_finding(fact_id, err, fatal=is_fatal)]

        safe_live = redact_secrets(live_value) if self.settings.redact_secrets else live_value
        if assertion.pattern:
            rx = re.compile(assertion.pattern)
            findings: list[Finding] = []
            seen = False
            for hit in hits:
                m = rx.search(hit.text)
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
                            target=hit.item_id,
                            retire_uri=hit.item_id,
                            message=f"{self.preset_name} entry disagrees with live probe",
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
                        target=f"query:{query}",
                        message=f"Assertion pattern not found in {self.preset_name} results",
                        live_value=safe_live,
                        observed_value="not_found",
                        verify_cmd=f"canoncheck run --fact {fact_id}",
                    )
                )
            return findings

        found = any(live_value.lower() in hit.text.lower() for hit in hits)
        if assertion.expect_present and not found:
            return [
                Finding(
                    code="VALUE_DRIFT",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=f"query:{query}",
                    message=f"Expected live value missing from {self.preset_name} retrieval",
                    live_value=safe_live,
                    observed_value="absent",
                    verify_cmd=f"canoncheck run --fact {fact_id}",
                )
            ]
        if not assertion.expect_present and found:
            return [
                Finding(
                    code="VALUE_DRIFT",
                    fact_id=fact_id,
                    store=self.spec.name,
                    target=hit.item_id,
                    retire_uri=hit.item_id,
                    message=f"Unexpected value present in {self.preset_name} retrieval",
                    live_value="absent",
                    observed_value=safe_live,
                    verify_cmd=f"canoncheck run --fact {fact_id}",
                )
                for hit in hits
                if live_value.lower() in hit.text.lower()
            ]
        return []

    def sweep_retired(self, fact_id: str, retired: RetiredSpec) -> list[Finding]:
        query = retired.query or retired.value
        hits, err, is_fatal = self.search(query)
        if err is not None:
            return [self._error_finding(fact_id, err, fatal=is_fatal)]

        needle = retired.value if retired.case_sensitive else retired.value.lower()
        safe_val = redact_secrets(retired.value) if self.settings.redact_secrets else retired.value
        reason_suffix = f" ({retired.reason})" if retired.reason else ""
        findings: list[Finding] = []

        for hit in hits:
            if any(ex in hit.item_id.lower() for ex in self.exclude_id_substrings):
                continue
            hay = f"{hit.item_id}\n{hit.text}"
            hay_cmp = hay if retired.case_sensitive else hay.lower()
            if needle in hay_cmp:
                findings.append(
                    Finding(
                        code="RETIRED_LEFTOVER",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=hit.item_id,
                        retire_uri=hit.item_id,
                        message=f"Retired value still retrievable in {self.preset_name}{reason_suffix}",
                        observed_value=safe_val,
                        verify_cmd=f"canoncheck verify-retire {fact_id}",
                    )
                )
        return findings
