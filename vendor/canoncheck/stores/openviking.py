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
from pathlib import Path
from typing import Any

from ..models import AuditSettings, Finding, RetiredSpec, StoreAssertion, StoreSpec
from ..security import build_http_opener, redact_secrets
from .base import KnowledgeStore

_MAX_RESPONSE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class SemanticHit:
    uri: str
    score: float
    text: str


class OpenVikingStore(KnowledgeStore):
    def __init__(
        self,
        spec: StoreSpec,
        settings: AuditSettings,
        *,
        today: date | None = None,
    ) -> None:
        super().__init__(spec, settings, today=today)
        cfg = self._load_connection(spec.raw)
        self.endpoint = cfg["endpoint"].rstrip("/")
        self.api_key = cfg["api_key"]
        self.account = cfg["account"]
        self.user = cfg["user"]
        self.agent = cfg["agent"]
        self.limit = int(spec.raw.get("limit", 10))
        self.score_threshold = float(spec.raw.get("score_threshold", 0.15))
        self.timeout = float(spec.raw.get("timeout", max(settings.default_timeout_seconds, 8.0)))
        self.fetch_content = bool(spec.raw.get("fetch_content", True))
        self.max_content_reads = int(spec.raw.get("max_content_reads", 16))
        self.reachability = str(spec.raw.get("reachability", "required")).lower()
        self.bypass_proxy = spec.raw.get("bypass_proxy")
        raw_ex_uris = spec.raw.get("exclude_uri_substrings")
        if isinstance(raw_ex_uris, list):
            self.exclude_uri_substrings = tuple(str(x).lower() for x in raw_ex_uris if str(x).strip())
        else:
            self.exclude_uri_substrings = ()

        raw_targets = spec.raw.get("target_uris")
        if isinstance(raw_targets, list) and raw_targets:
            self.target_uris = tuple(str(t) for t in raw_targets)
        elif self.user:
            self.target_uris = (
                f"viking://user/{self.user}/memories",
                "viking://agent/memories",
            )
        else:
            self.target_uris = (
                "viking://user/memories",
                "viking://agent/memories",
            )
        self._cache: dict[str, tuple[list[SemanticHit], str | None, bool]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _load_connection(raw: dict[str, Any]) -> dict[str, str]:
        file_cfg: dict[str, Any] = {}
        config_path = raw.get("config_path") or os.environ.get("OPENVIKING_CLI_CONFIG_FILE")
        if config_path:
            p = Path(str(config_path)).expanduser()
            if p.is_file():
                try:
                    loaded = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        file_cfg = loaded
                except (OSError, json.JSONDecodeError):
                    file_cfg = {}

        api_key_env = raw.get("api_key_env")
        env_key = os.environ.get(str(api_key_env), "") if api_key_env else ""
        endpoint = str(
            raw.get("endpoint")
            or file_cfg.get("url")
            or os.environ.get("OPENVIKING_ENDPOINT", "")
        ).strip()
        api_key = str(
            env_key
            or os.environ.get("OPENVIKING_API_KEY", "")
            or file_cfg.get("api_key", "")
        ).strip()
        account = str(
            raw.get("account")
            or file_cfg.get("account")
            or os.environ.get("OPENVIKING_ACCOUNT", "")
        ).strip()
        user = str(
            raw.get("user")
            or file_cfg.get("user")
            or os.environ.get("OPENVIKING_USER", "")
        ).strip()
        agent = str(
            raw.get("agent")
            or file_cfg.get("actor_peer_id")
            or os.environ.get("OPENVIKING_AGENT", "canoncheck")
        ).strip()

        return {
            "endpoint": endpoint,
            "api_key": api_key,
            "account": account,
            "user": user,
            "agent": agent,
        }

    def _headers(self) -> dict[str, str]:
        h = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "canoncheck/0.1",
        }
        if self.agent:
            h["X-OpenViking-Actor-Peer"] = self.agent
        if self.account:
            h["X-OpenViking-Account"] = self.account
        if self.user:
            h["X-OpenViking-User"] = self.user
        if self.api_key:
            h["X-API-Key"] = self.api_key
            h["Authorization"] = f"Bearer {self.api_key}"
        return h

    def _request_json(
        self, path: str, *, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        url = f"{self.endpoint}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        method = "POST" if payload is not None else "GET"
        req = urllib.request.Request(url, data=data, headers=self._headers(), method=method)
        opener = build_http_opener(url, bypass_proxy=self.bypass_proxy)
        with opener.open(req, timeout=self.timeout) as resp:
            raw_body = resp.read(_MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
        parsed = json.loads(raw_body)
        return parsed if isinstance(parsed, dict) else {"result": parsed}

    def _read_uri_content(self, uri: str) -> str:
        qs = urllib.parse.urlencode({"uri": uri})
        try:
            resp = self._request_json(f"/api/v1/content/read?{qs}")
        except Exception:
            return ""
        res = resp.get("result")
        return res.strip() if isinstance(res, str) else ""

    @staticmethod
    def _extract_items(resp: dict[str, Any]) -> list[dict[str, Any]]:
        result = resp.get("result")
        if isinstance(result, list):
            return [x for x in result if isinstance(x, dict)]
        if isinstance(result, dict):
            items: list[dict[str, Any]] = []
            for bucket in ("memories", "resources", "skills", "items"):
                val = result.get(bucket)
                if isinstance(val, list):
                    items.extend(x for x in val if isinstance(x, dict))
            return items
        return []

    def search(self, query: str) -> tuple[list[SemanticHit], str | None, bool]:
        with self._lock:
            if query in self._cache:
                return self._cache[query]
        if not self.endpoint:
            err = "OpenViking endpoint is not configured"
            with self._lock:
                self._cache[query] = ([], err, False)
            return [], err, False

        by_uri: dict[str, SemanticHit] = {}
        content_reads = 0
        non_404_errors: list[str] = []
        any_succeeded = False

        for target in self.target_uris:
            body = {
                "query": query,
                "target_uri": target,
                "limit": self.limit,
                "score_threshold": self.score_threshold,
            }
            try:
                resp = self._request_json("/api/v1/search/find", payload=body)
                any_succeeded = True
            except urllib.error.HTTPError as exc:
                if exc.code in {401, 403}:
                    err = f"OpenViking auth error (HTTP {exc.code}) on /api/v1/search/find"
                    with self._lock:
                        self._cache[query] = ([], err, True)
                    return [], err, True
                if exc.code != 404:
                    non_404_errors.append(f"{target}: HTTP {exc.code}")
                continue
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                msg = redact_secrets(str(exc)) if self.settings.redact_secrets else str(exc)
                non_404_errors.append(f"{target}: {msg}")
                continue

            for item in self._extract_items(resp):
                uri = str(item.get("uri", "")).strip()
                if not uri:
                    continue
                uri_lower = uri.lower()
                if any(ex in uri_lower for ex in self.exclude_uri_substrings):
                    continue
                score = float(item.get("score", 0.0) or 0.0)
                parts = [
                    str(item.get("abstract") or "").strip(),
                    str(item.get("overview") or "").strip(),
                    str(item.get("content") or "").strip(),
                ]
                if (
                    self.fetch_content
                    and content_reads < self.max_content_reads
                    and item.get("level") == 2
                ):
                    full = self._read_uri_content(uri)
                    content_reads += 1
                    if full:
                        parts.append(full)
                combined = "\n".join(p for p in parts if p)
                prev = by_uri.get(uri)
                if prev is None or score > prev.score:
                    by_uri[uri] = SemanticHit(uri=uri, score=score, text=combined)

        if not any_succeeded and non_404_errors:
            err = f"OpenViking search error: {'; '.join(non_404_errors)}"
            with self._lock:
                self._cache[query] = ([], err, False)
            return [], err, False

        hits = sorted(by_uri.values(), key=lambda h: (-h.score, h.uri))
        with self._lock:
            self._cache[query] = (hits, None, False)
        return hits, None, False

    def _error_finding(self, fact_id: str, err: str, *, fatal: bool = False) -> Finding:
        # Auth failures (401/403) always fail closed as PROBE_ERROR even on soft stores.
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
            pattern_seen = False
            for hit in hits:
                m = rx.search(hit.text)
                if not m:
                    continue
                pattern_seen = True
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
                            target=hit.uri,
                            retire_uri=hit.uri,
                            message="OpenViking entry disagrees with live probe",
                            live_value=safe_live,
                            observed_value=safe_obs,
                            verify_cmd=f"canoncheck run --fact {fact_id}",
                        )
                    )
            if not pattern_seen:
                findings.append(
                    Finding(
                        code="VALUE_DRIFT",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=f"query:{query}",
                        message="Assertion pattern not found in OpenViking search results",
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
                    message="Expected live value missing from OpenViking retrieval",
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
                    target=hit.uri,
                    retire_uri=hit.uri,
                    message="Unexpected value present in OpenViking retrieval",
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
            uri_lower = hit.uri.lower()
            if any(ex in uri_lower for ex in self.exclude_uri_substrings):
                continue
            hay = f"{hit.uri}\n{hit.text}"
            hay_cmp = hay if retired.case_sensitive else hay.lower()
            if needle in hay_cmp:
                findings.append(
                    Finding(
                        code="RETIRED_LEFTOVER",
                        fact_id=fact_id,
                        store=self.spec.name,
                        target=hit.uri,
                        retire_uri=hit.uri,
                        message=f"Retired value still retrievable in OpenViking{reason_suffix}",
                        observed_value=safe_val,
                        verify_cmd=f"canoncheck verify-retire {fact_id}",
                    )
                )
        return findings
