from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import yaml

from .models import AuditSettings, ProbeResult
from .security import build_http_opener, redact_secrets

_MAX_HTTP_BYTES = 2 * 1024 * 1024

_SSH_AUTH_OR_HOSTKEY_PAT = re.compile(
    r"(?i)(permission denied|host key verification failed|remote host identification has changed|"
    r"too many authentication failures|authentication failed|no such identity|bad configuration option|"
    r"offending .* key|known_hosts)"
)
_SSH_UNREACHABLE_PAT = re.compile(
    r"(?i)(timed out|connection refused|no route to host|network is unreachable|host is down|"
    r"could not resolve hostname|name or service not known|no such host|temporary failure in name resolution|"
    r"connection reset|connection closed by|kex_exchange_identification)"
)


def _traverse_path(data: Any, dotted_path: str) -> Any:
    current = data
    for segment in dotted_path.split("."):
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        elif isinstance(current, list):
            try:
                idx = int(segment)
                current = current[idx]
            except (ValueError, IndexError) as exc:
                raise KeyError(f"Invalid list index '{segment}' in '{dotted_path}'") from exc
        else:
            raise KeyError(f"Key '{segment}' not found in '{dotted_path}'")
    return current


def _unwrap_list(items: Any) -> list[Any]:
    if isinstance(items, dict):
        list_values = [v for v in items.values() if isinstance(v, list)]
        if len(list_values) == 1:
            items = list_values[0]
        else:
            items = list(items.values())
    if not isinstance(items, list):
        raise ValueError("Target for list query must be a list")
    return items


def _count_where(items: Any, where: dict[str, Any]) -> int:
    rows = _unwrap_list(items)
    count = 0
    for entry in rows:
        if not isinstance(entry, dict):
            continue
        if all(entry.get(k) == v for k, v in where.items()):
            count += 1
    return count


def _check_all_match(items: Any, spec: dict[str, Any]) -> tuple[bool, str]:
    rows = _unwrap_list(items)
    where = spec.get("where") or {}
    expected = spec.get("assert") or {}
    min_matches = int(spec.get("min_matches", 0))
    if not isinstance(where, dict) or not isinstance(expected, dict) or not expected:
        raise ValueError("json_all_match requires 'assert' mapping (and optional 'where' mapping)")
    matched = [
        entry
        for entry in rows
        if isinstance(entry, dict) and all(entry.get(k) == v for k, v in where.items())
    ]
    if len(matched) < min_matches:
        return False, f"json_all_match matched {len(matched)} item(s), expected >= {min_matches}"
    failures: list[str] = []
    for entry in matched:
        ident = str(entry.get("id") or entry.get("name") or "item")
        bad = [
            f"{k}={entry.get(k)!r} (want {v!r})"
            for k, v in expected.items()
            if entry.get(k) != v
        ]
        if bad:
            failures.append(f"{ident}: {', '.join(bad)}")
    if failures:
        return False, f"json_all_match failed on {len(failures)} item(s): {'; '.join(failures[:5])}"
    return True, "ok"


def _regex_extract(text: str, pattern: str) -> str | None:
    m = re.search(pattern, text, re.MULTILINE)
    if not m:
        return None
    return (
        m.group("value")
        if "value" in m.groupdict()
        else m.group(1) if m.groups() else m.group(0)
    ).strip()


def _probe_path_value(val: Any, probe: dict[str, Any]) -> ProbeResult:
    if "regex" in probe:
        extracted = _regex_extract(str(val), str(probe["regex"]))
        if extracted is None:
            return ProbeResult(ok=False, error="Regex did not match extracted value")
        return ProbeResult(ok=True, value=extracted, raw=extracted)
    return ProbeResult(ok=True, value=str(val), raw=val)


def _probe_file_value(probe: dict[str, Any], settings: AuditSettings) -> ProbeResult:
    raw_path = probe.get("path")
    if not raw_path:
        return ProbeResult(ok=False, error="file_value probe requires 'path'")
    fpath = Path(raw_path)
    if not fpath.is_file():
        return ProbeResult(ok=False, error=f"File not found: {fpath}")
    try:
        if fpath.stat().st_size > settings.max_file_bytes:
            return ProbeResult(ok=False, error=f"File exceeds size limit: {fpath}")
        text = fpath.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return ProbeResult(ok=False, error=f"Read error: {exc}")

    try:
        if "json_path" in probe or "json_count_where" in probe or "json_all_match" in probe:
            data = json.loads(text)
            if "json_path" in probe:
                data = _traverse_path(data, str(probe["json_path"]))
            if "json_all_match" in probe:
                spec = probe["json_all_match"]
                if not isinstance(spec, dict):
                    return ProbeResult(ok=False, error="json_all_match must be a mapping")
                ok, msg = _check_all_match(data, spec)
                if not ok:
                    err = redact_secrets(msg) if settings.redact_secrets else msg
                    return ProbeResult(ok=False, error=err)
                return ProbeResult(ok=True, value=msg, raw=msg)
            if "json_count_where" in probe:
                where = probe["json_count_where"]
                if not isinstance(where, dict):
                    return ProbeResult(ok=False, error="json_count_where must be a mapping")
                val: Any = _count_where(data, where)
            else:
                val = data
            return _probe_path_value(val, probe)

        if "yaml_path" in probe:
            data = yaml.safe_load(text)
            val = _traverse_path(data, str(probe["yaml_path"]))
            return _probe_path_value(val, probe)

        if "toml_path" in probe:
            data = tomllib.loads(text)
            val = _traverse_path(data, str(probe["toml_path"]))
            return _probe_path_value(val, probe)

        if "regex" in probe:
            extracted = _regex_extract(text, str(probe["regex"]))
            if extracted is None:
                return ProbeResult(ok=False, error="Regex did not match file content")
            return ProbeResult(ok=True, value=extracted, raw=extracted)

        return ProbeResult(ok=True, value=text.strip(), raw=text)
    except Exception as exc:
        msg = redact_secrets(str(exc)) if settings.redact_secrets else str(exc)
        return ProbeResult(ok=False, error=f"Extraction failed: {msg}")


def _probe_http(probe: dict[str, Any], settings: AuditSettings) -> ProbeResult:
    url = str(probe.get("url", "")).strip()
    if not url or not url.startswith(("http://", "https://")):
        return ProbeResult(ok=False, error="HTTP probe requires http:// or https:// url")
    timeout = float(probe.get("timeout", settings.default_timeout_seconds))
    bypass_proxy = probe.get("bypass_proxy")
    headers = {"Accept": "application/json", "User-Agent": "canoncheck/0.1"}
    extra_headers = probe.get("headers") or {}
    if isinstance(extra_headers, dict):
        for k, v in extra_headers.items():
            headers[str(k)] = str(v)

    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = build_http_opener(url, bypass_proxy=bypass_proxy)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", resp.getcode())
            if probe.get("type") == "http_status":
                return ProbeResult(ok=True, value=str(status), raw=status)
            body = resp.read(_MAX_HTTP_BYTES).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if probe.get("type") == "http_status":
            return ProbeResult(ok=True, value=str(exc.code), raw=exc.code)
        return ProbeResult(ok=False, error=f"HTTP {exc.code} for {url}")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        if str(probe.get("reachability", "required")).lower() == "soft":
            return ProbeResult(ok=True, soft_skipped=True, error=f"Soft-unreachable: {exc}")
        return ProbeResult(ok=False, error=f"HTTP error for {url}: {exc}")

    try:
        data = json.loads(body)
        if "json_path" in probe:
            val = _traverse_path(data, str(probe["json_path"]))
            return ProbeResult(ok=True, value=str(val), raw=val)
        if "contains_id" in probe:
            needle = str(probe["contains_id"])
            items = data.get("data", data) if isinstance(data, dict) else data
            ids = [
                str(item.get("id"))
                for item in (items if isinstance(items, list) else [])
                if isinstance(item, dict) and "id" in item
            ]
            if needle in ids:
                return ProbeResult(ok=True, value=needle, raw=ids)
            return ProbeResult(ok=False, error=f"ID '{needle}' not present in endpoint response")
        return ProbeResult(ok=True, value=json.dumps(data, sort_keys=True), raw=data)
    except Exception as exc:
        msg = redact_secrets(str(exc)) if settings.redact_secrets else str(exc)
        return ProbeResult(ok=False, error=f"JSON parse/extract failed: {msg}")


def _extract_from_stdout(out: str, probe: dict[str, Any]) -> ProbeResult:
    if "json_path" in probe:
        try:
            data = json.loads(out)
            val = _traverse_path(data, str(probe["json_path"]))
            return ProbeResult(ok=True, value=str(val), raw=val)
        except Exception as exc:
            return ProbeResult(ok=False, error=f"Command JSON extract failed: {exc}")
    if "regex" in probe:
        m = re.search(str(probe["regex"]), out, re.MULTILINE)
        if not m:
            return ProbeResult(ok=False, error="Command regex did not match stdout")
        extracted = (
            m.group("value")
            if "value" in m.groupdict()
            else m.group(1) if m.groups() else m.group(0)
        )
        return ProbeResult(ok=True, value=extracted.strip(), raw=extracted)
    return ProbeResult(ok=True, value=out, raw=out)


_DEFAULT_COMMAND_ERROR_MAX_CHARS = 2000


def _probe_command(probe: dict[str, Any], settings: AuditSettings) -> ProbeResult:
    argv = probe.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        return ProbeResult(ok=False, error="command probe requires non-empty string list 'argv'")
    timeout = float(probe.get("timeout", settings.default_timeout_seconds))
    raw_max_err = probe.get("max_error_chars", _DEFAULT_COMMAND_ERROR_MAX_CHARS)
    try:
        max_error_chars = max(1, int(raw_max_err))
    except (TypeError, ValueError):
        max_error_chars = _DEFAULT_COMMAND_ERROR_MAX_CHARS
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return ProbeResult(ok=False, error=f"Command execution failed: {exc}")

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()[:max_error_chars]
        if settings.redact_secrets:
            err = redact_secrets(err)
        return ProbeResult(ok=False, error=f"Command exited {proc.returncode}: {err}")

    return _extract_from_stdout(proc.stdout.strip(), probe)


def _resolve_ssh_binary(explicit: Any) -> str:
    if explicit:
        return str(explicit).strip()
    if os.name == "nt":
        for candidate in (
            r"C:\Program Files\OpenSSH\ssh.exe",
            r"C:\Windows\System32\OpenSSH\ssh.exe",
        ):
            if Path(candidate).is_file():
                return candidate
    return "ssh"


def _probe_file_exists(probe: dict[str, Any]) -> ProbeResult:
    paths = probe.get("paths")
    if paths is None and probe.get("path"):
        paths = [probe["path"]]
    if not isinstance(paths, list) or not paths:
        return ProbeResult(ok=False, error="file_exists probe requires 'paths' or 'path'")
    missing = [str(p) for p in paths if not Path(str(p)).exists()]
    if missing:
        return ProbeResult(ok=False, error=f"Missing required path(s): {', '.join(missing)}")
    return ProbeResult(ok=True, value="ok", raw=paths)


def _probe_ssh_command(probe: dict[str, Any], settings: AuditSettings) -> ProbeResult:
    raw_hosts = probe.get("hosts")
    if raw_hosts is None and probe.get("host"):
        raw_hosts = [probe["host"]]
    if not isinstance(raw_hosts, list) or not raw_hosts or not all(isinstance(h, str) and h.strip() for h in raw_hosts):
        return ProbeResult(ok=False, error="ssh_command probe requires non-empty 'hosts' or 'host'")
    cmd = str(probe.get("cmd", "")).strip()
    if not cmd:
        return ProbeResult(ok=False, error="ssh_command probe requires 'cmd'")

    user = str(probe.get("user", "")).strip()
    ipv4_only = bool(probe.get("ipv4_only", True))
    connect_timeout = max(1, int(probe.get("connect_timeout", 3)))
    timeout = float(probe.get("timeout", max(settings.default_timeout_seconds, connect_timeout + 4)))
    port = probe.get("port")
    reachability = str(probe.get("reachability", "required")).strip().lower()
    ssh_bin = _resolve_ssh_binary(probe.get("ssh_binary"))

    last_err = ""
    any_transport_failure = False
    for host in (h.strip() for h in raw_hosts):
        target = f"{user}@{host}" if user and "@" not in host else host
        argv = [ssh_bin]
        if ipv4_only:
            argv.append("-4")
        if port is not None:
            argv.extend(["-p", str(int(port))])
        argv.extend(
            [
                "-o",
                "BatchMode=yes",
                "-o",
                f"ConnectTimeout={connect_timeout}",
                target,
                cmd,
            ]
        )
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                shell=False,
            )
        except OSError as exc:
            # Local launch/permission errors (e.g. WinError 5, FileNotFoundError) are NEVER soft skips.
            return ProbeResult(
                ok=False,
                error=f"Local SSH launch error ({ssh_bin}): {exc}",
            )
        except subprocess.TimeoutExpired as exc:
            any_transport_failure = True
            last_err = f"{host}: timed out after {exc.timeout}s"
            continue

        if proc.returncode == 0:
            return _extract_from_stdout(proc.stdout.strip(), probe)

        err = (proc.stderr or proc.stdout).strip()[:200]
        if settings.redact_secrets:
            err = redact_secrets(err)
        last_err = f"{host} (rc={proc.returncode}): {err}"
        # Fail closed on auth/host-key/config errors: NEVER classify security failures as soft skips.
        if proc.returncode == 255:
            if _SSH_AUTH_OR_HOSTKEY_PAT.search(err):
                return ProbeResult(ok=False, error=f"SSH auth/host-key error on {last_err}")
            if _SSH_UNREACHABLE_PAT.search(err):
                any_transport_failure = True
                continue
            return ProbeResult(ok=False, error=f"SSH error (rc=255, unclassified) on {last_err}")
        return ProbeResult(ok=False, error=f"SSH command failed on {last_err}")

    if reachability == "soft" and any_transport_failure:
        return ProbeResult(
            ok=True,
            soft_skipped=True,
            error=f"Soft-unreachable SSH host(s): {last_err}",
        )
    return ProbeResult(ok=False, error=f"SSH unreachable: {last_err}")


def _probe_tcp_port(probe: dict[str, Any], settings: AuditSettings) -> ProbeResult:
    host = str(probe.get("host", "")).strip()
    if not host:
        return ProbeResult(ok=False, error="tcp_port probe requires 'host'")
    raw_port = probe.get("port")
    try:
        port = int(raw_port)
        if not (1 <= port <= 65535):
            raise ValueError("port out of range")
    except (TypeError, ValueError):
        return ProbeResult(ok=False, error=f"Invalid tcp_port port: {raw_port!r}")

    expect_open = bool(probe.get("expect_open", True))
    ipv4_only = bool(probe.get("ipv4_only", True))
    timeout = float(probe.get("timeout", min(settings.default_timeout_seconds, 4.0)))
    reachability = str(probe.get("reachability", "required")).strip().lower()
    family = socket.AF_INET if ipv4_only else socket.AF_UNSPEC

    is_open = False
    last_err = ""
    try:
        infos = socket.getaddrinfo(host, port, family=family, type=socket.SOCK_STREAM)
    except OSError as exc:
        if reachability == "soft":
            return ProbeResult(ok=True, soft_skipped=True, error=f"Soft-unreachable host {host}: {exc}")
        return ProbeResult(ok=False, error=f"DNS resolution failed for {host}: {exc}")

    for af, socktype, proto, _, sockaddr in infos:
        sock = socket.socket(af, socktype, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            is_open = True
            break
        except OSError as exc:
            last_err = str(exc)
        finally:
            sock.close()

    state = "open" if is_open else "closed"
    if expect_open and not is_open:
        if reachability == "soft":
            return ProbeResult(
                ok=True,
                soft_skipped=True,
                error=f"Soft-unreachable TCP {host}:{port} ({last_err})",
            )
        return ProbeResult(ok=False, error=f"Expected {host}:{port} open, got closed ({last_err})")
    if not expect_open and is_open:
        return ProbeResult(ok=False, error=f"Expected {host}:{port} closed, but port is open")
    return ProbeResult(ok=True, value=state, raw={"host": host, "port": port, "state": state})


def _parse_cert_not_after(cert: dict[str, Any]) -> datetime | None:
    raw = cert.get("notAfter")
    if not isinstance(raw, str) or not raw.strip():
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(raw.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = parsedate_to_datetime(raw.strip())
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _probe_tls_cert(probe: dict[str, Any], settings: AuditSettings) -> ProbeResult:
    host = str(probe.get("host", "")).strip()
    if not host:
        return ProbeResult(ok=False, error="tls_cert probe requires 'host'")
    raw_port = probe.get("port", 443)
    try:
        port = int(raw_port)
        if not (1 <= port <= 65535):
            raise ValueError("port out of range")
    except (TypeError, ValueError):
        return ProbeResult(ok=False, error=f"Invalid tls_cert port: {raw_port!r}")

    sni = str(probe.get("sni") or host).strip()
    min_days = int(probe.get("min_days_valid", 14))
    timeout = float(probe.get("timeout", settings.default_timeout_seconds))
    ipv4_only = bool(probe.get("ipv4_only", True))
    reachability = str(probe.get("reachability", "required")).strip().lower()
    verify = bool(probe.get("verify", True))

    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    def _open_tcp() -> socket.socket:
        if not ipv4_only:
            return socket.create_connection((host, port), timeout=timeout)
        infos = socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
        last_exc: OSError | None = None
        for af, socktype, proto, _, sockaddr in infos:
            s = socket.socket(af, socktype, proto)
            s.settimeout(timeout)
            try:
                s.connect(sockaddr)
                return s
            except OSError as exc:
                last_exc = exc
                s.close()
        raise last_exc or OSError(f"Could not connect IPv4 to {host}:{port}")

    try:
        with _open_tcp() as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return ProbeResult(ok=False, error=f"TLS verification failed for {host}:{port}: {exc}")
    except (OSError, ssl.SSLError) as exc:
        if reachability == "soft":
            return ProbeResult(
                ok=True,
                soft_skipped=True,
                error=f"Soft-unreachable TLS endpoint {host}:{port}: {exc}",
            )
        return ProbeResult(ok=False, error=f"TLS connection failed for {host}:{port}: {exc}")

    if not cert:
        return ProbeResult(ok=False, error=f"No peer certificate returned for {host}:{port}")

    not_after = _parse_cert_not_after(cert)
    if not_after is None:
        return ProbeResult(ok=False, error=f"Could not parse certificate notAfter for {host}:{port}")

    now = datetime.now(timezone.utc)
    days_left = int((not_after - now).total_seconds() // 86400)
    if days_left < min_days:
        return ProbeResult(
            ok=False,
            error=(
                f"TLS cert for {host}:{port} expires in {days_left}d "
                f"(notAfter={not_after.date().isoformat()}, min_days_valid={min_days})"
            ),
        )
    return ProbeResult(
        ok=True,
        value=f"valid ({days_left}d)",
        raw={"host": host, "port": port, "days_left": days_left, "not_after": not_after.isoformat()},
    )


_DOH_ENDPOINTS: dict[str, str] = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "google": "https://dns.google/resolve",
}


def _probe_dns_doh(probe: dict[str, Any], settings: AuditSettings) -> ProbeResult:
    name = str(probe.get("name", "")).strip().rstrip(".")
    if not name:
        return ProbeResult(ok=False, error="dns_doh probe requires 'name'")
    rtype = str(probe.get("record_type", "TXT")).strip().upper()
    provider = str(probe.get("provider", "cloudflare")).strip().lower()
    endpoint = str(probe.get("endpoint") or _DOH_ENDPOINTS.get(provider, "")).strip()
    if not endpoint.startswith("https://"):
        return ProbeResult(ok=False, error=f"dns_doh requires https:// endpoint (provider={provider})")

    timeout = float(probe.get("timeout", settings.default_timeout_seconds))
    reachability = str(probe.get("reachability", "required")).strip().lower()
    qs = urllib.parse.urlencode({"name": name, "type": rtype})
    url = f"{endpoint}?{qs}"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/dns-json", "User-Agent": "canoncheck/0.1"},
        method="GET",
    )
    opener = build_http_opener(url, bypass_proxy=probe.get("bypass_proxy"))
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(_MAX_HTTP_BYTES).decode("utf-8", errors="replace")
        data = json.loads(body)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        if reachability == "soft":
            return ProbeResult(ok=True, soft_skipped=True, error=f"Soft-unreachable DoH for {name}: {exc}")
        return ProbeResult(ok=False, error=f"DoH query failed for {name} ({rtype}): {exc}")

    answers = data.get("Answer") if isinstance(data, dict) else None
    values = [
        str(a.get("data", "")).strip().strip('"')
        for a in (answers if isinstance(answers, list) else [])
        if isinstance(a, dict) and a.get("data") is not None
    ]
    if not values:
        return ProbeResult(ok=False, error=f"No {rtype} DNS records returned for {name}")

    expect = probe.get("expect_contains")
    if expect is not None:
        needle = str(expect)
        if not any(needle.lower() in v.lower() for v in values):
            return ProbeResult(
                ok=False,
                error=f"{rtype} record for {name} missing expected substring '{needle}'",
            )
    joined = "; ".join(sorted(values))
    return ProbeResult(ok=True, value=joined, raw=values)


def _probe_http_headers(probe: dict[str, Any], settings: AuditSettings) -> ProbeResult:
    url = str(probe.get("url", "")).strip()
    if not url.startswith(("http://", "https://")):
        return ProbeResult(ok=False, error="http_headers probe requires http:// or https:// url")
    timeout = float(probe.get("timeout", settings.default_timeout_seconds))
    reachability = str(probe.get("reachability", "required")).strip().lower()
    opener = build_http_opener(url, bypass_proxy=probe.get("bypass_proxy"))

    def _fetch(method: str) -> dict[str, str]:
        req = urllib.request.Request(url, headers={"User-Agent": "canoncheck/0.1"}, method=method)
        with opener.open(req, timeout=timeout) as resp:
            return {k.lower(): v for k, v in resp.headers.items()}

    try:
        headers = _fetch(str(probe.get("method", "HEAD")).upper())
    except urllib.error.HTTPError as exc:
        if exc.code == 405:
            try:
                headers = _fetch("GET")
            except urllib.error.HTTPError as exc2:
                headers = {k.lower(): v for k, v in (exc2.headers.items() if exc2.headers else [])}
            except (urllib.error.URLError, TimeoutError, OSError) as exc2:
                if reachability == "soft":
                    return ProbeResult(ok=True, soft_skipped=True, error=f"Soft-unreachable {url}: {exc2}")
                return ProbeResult(ok=False, error=f"HTTP headers check failed for {url}: {exc2}")
        else:
            headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        if reachability == "soft":
            return ProbeResult(ok=True, soft_skipped=True, error=f"Soft-unreachable {url}: {exc}")
        return ProbeResult(ok=False, error=f"HTTP headers request failed for {url}: {exc}")

    missing: list[str] = []
    for req_hdr in probe.get("require_headers") or []:
        key = str(req_hdr).strip().lower()
        if key and key not in headers:
            missing.append(key)

    mismatched: list[str] = []
    expect_map = probe.get("expect_headers") or {}
    if isinstance(expect_map, dict):
        for k, want in expect_map.items():
            key = str(k).strip().lower()
            actual = headers.get(key)
            if actual is None:
                missing.append(key)
            elif str(want).lower() not in actual.lower():
                mismatched.append(f"{key} missing '{want}'")

    problems = [*(f"missing {m}" for m in sorted(set(missing))), *mismatched]
    if problems:
        return ProbeResult(ok=False, error=f"Header policy failed for {url}: {'; '.join(problems)}")
    return ProbeResult(ok=True, value="ok", raw=headers)


def _probe_file_hash(probe: dict[str, Any], settings: AuditSettings) -> ProbeResult:
    raw_path = probe.get("path")
    if not raw_path:
        return ProbeResult(ok=False, error="file_hash probe requires 'path'")
    fpath = Path(str(raw_path))
    if not fpath.is_file():
        return ProbeResult(ok=False, error=f"File not found: {fpath}")
    try:
        if fpath.stat().st_size > settings.max_file_bytes:
            return ProbeResult(ok=False, error=f"File exceeds size limit: {fpath}")
        h = hashlib.sha256()
        with fpath.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        digest = h.hexdigest()
    except OSError as exc:
        return ProbeResult(ok=False, error=f"Hash read error: {exc}")

    expected = probe.get("expected_sha256")
    if expected is not None and digest.lower() != str(expected).strip().lower():
        return ProbeResult(
            ok=False,
            error=f"SHA-256 mismatch for {fpath.name}: got {digest[:16]}..., want {str(expected).strip()[:16]}...",
        )
    return ProbeResult(ok=True, value=digest, raw=digest)


def _probe_markdown_value(probe: dict[str, Any], settings: AuditSettings) -> ProbeResult:
    raw_path = probe.get("path")
    pattern = probe.get("pattern")
    if not raw_path or not pattern:
        return ProbeResult(ok=False, error="markdown_value probe requires 'path' and 'pattern'")
    fpath = Path(str(raw_path))
    if not fpath.is_file():
        return ProbeResult(ok=False, error=f"Markdown source not found: {fpath}")
    try:
        if fpath.stat().st_size > settings.max_file_bytes:
            return ProbeResult(ok=False, error=f"Markdown source exceeds size limit: {fpath}")
        text = fpath.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return ProbeResult(ok=False, error=f"Read error: {exc}")

    # Local import to avoid circular module dependency at top-level.
    from .stores.markdown import iter_active_lines

    ex_sections = settings.exclude_sections
    extra = probe.get("exclude_sections")
    if isinstance(extra, list):
        ex_sections = tuple(dict.fromkeys((*ex_sections, *(str(x) for x in extra))))
    rx = re.compile(str(pattern))
    matches: list[str] = []
    for _, line in iter_active_lines(text, ex_sections):
        m = rx.search(line)
        if not m:
            continue
        val = (
            m.group("value")
            if "value" in m.groupdict()
            else m.group(1) if m.groups() else m.group(0)
        ).strip()
        matches.append(val)
    if not matches:
        return ProbeResult(ok=False, error=f"Pattern not found in active sections of {fpath.name}")
    mode = str(probe.get("match_mode", "first")).strip().lower()
    chosen = matches[-1] if mode == "last" else matches[0]
    return ProbeResult(ok=True, value=chosen, raw=matches)


def run_probe(probe: dict[str, Any] | None, settings: AuditSettings) -> ProbeResult:
    if probe is None:
        return ProbeResult(ok=True, value=None)
    ptype = str(probe.get("type", "")).strip()
    if ptype == "static":
        val = probe.get("value")
        return ProbeResult(ok=True, value=None if val is None else str(val), raw=val)
    if ptype == "file_value":
        return _probe_file_value(probe, settings)
    if ptype == "file_exists":
        return _probe_file_exists(probe)
    if ptype == "file_hash":
        return _probe_file_hash(probe, settings)
    if ptype == "markdown_value":
        return _probe_markdown_value(probe, settings)
    if ptype in {"http_json", "http_status"}:
        return _probe_http(probe, settings)
    if ptype == "http_headers":
        return _probe_http_headers(probe, settings)
    if ptype == "dns_doh":
        return _probe_dns_doh(probe, settings)
    if ptype == "command":
        return _probe_command(probe, settings)
    if ptype == "ssh_command":
        return _probe_ssh_command(probe, settings)
    if ptype == "tcp_port":
        return _probe_tcp_port(probe, settings)
    if ptype == "tls_cert":
        return _probe_tls_cert(probe, settings)
    return ProbeResult(ok=False, error=f"Unsupported probe type: {ptype}")
