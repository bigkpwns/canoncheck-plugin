from __future__ import annotations

import ipaddress
import re
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Sequence

from .models import PathGuardError

_KV_SECRET_PAT = re.compile(
    r"(?i)(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|secret|password|passwd|private[_-]?key)\b\s*[:=]\s*['\"]?)([^'\"\s,;}{]+)"
)
_BEARER_PAT = re.compile(r"(?i)(\bbearer\s+)([A-Za-z0-9._\-+/=]+)")
_TOKEN_PREFIX_PAT = re.compile(
    r"\b(?:sk-[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{20,})\b"
)


def redact_secrets(text: str) -> str:
    if not text:
        return text
    out = _KV_SECRET_PAT.sub(r"\1[REDACTED]", text)
    out = _BEARER_PAT.sub(r"\1[REDACTED]", out)
    out = _TOKEN_PREFIX_PAT.sub("[REDACTED]", out)
    return out


def validate_path(
    raw_path: str | Path,
    deny_substrings: Sequence[str],
    *,
    base_dir: Path | None = None,
) -> Path:
    text = str(raw_path)
    if "\x00" in text:
        raise PathGuardError("Path contains NUL byte")
    p = Path(text).expanduser()
    if not p.is_absolute() and base_dir is not None:
        p = base_dir / p
    resolved = p.resolve(strict=False)
    norm = resolved.as_posix().lower()
    raw_norm = p.as_posix().lower()
    for denied in deny_substrings:
        needle = denied.strip().lower()
        if needle and (needle in norm or needle in raw_norm):
            raise PathGuardError(f"Path blocked by guard '{denied}': {p}")
    return resolved


def ensure_within_root(target: Path, root: Path) -> Path:
    resolved_root = root.resolve(strict=False)
    resolved_target = target.resolve(strict=False)
    try:
        resolved_target.relative_to(resolved_root)
    except ValueError as exc:
        raise PathGuardError(
            f"Path traversal blocked: '{resolved_target}' escapes '{resolved_root}'"
        ) from exc
    return resolved_target


def is_local_or_lan_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False
    if host in {"localhost", "ip6-localhost"} or host.endswith((".lan", ".local", ".internal")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        return False


def build_http_opener(
    url: str, *, bypass_proxy: bool | None = None
) -> urllib.request.OpenerDirector:
    should_bypass = is_local_or_lan_url(url) if bypass_proxy is None else bypass_proxy
    if should_bypass:
        return urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return urllib.request.build_opener()
