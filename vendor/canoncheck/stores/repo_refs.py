"""Deterministic repo-native reference audit (`repo_refs` store).

Audits agent instruction files (CLAUDE.md, AGENTS.md, README.md, repo-local
SKILL.md) against live repository truth: existing repo paths, declared
package/pyproject scripts and Makefile targets, and documented environment
variables when a .env.example template is present.

Read-only. Never executes documented commands; only parses local manifests and
checks path existence.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import tomllib
from pathlib import Path
from typing import Any, Iterable

from ..models import (
    AuditSettings,
    Finding,
    PathGuardError,
    RetiredSpec,
    StoreAssertion,
    StoreSpec,
)
from ..security import ensure_within_root, redact_secrets, validate_path
from .base import KnowledgeStore
from .markdown import is_excluded_path, parse_frontmatter

DEFAULT_DOC_PATTERNS = ("CLAUDE.md", "AGENTS.md", "README.md", "**/SKILL.md")
_EXTRA_EXCLUDE_PATHS = (
    "**/.git/**",
    "**/node_modules/**",
    "**/.venv/**",
    "**/venv/**",
    "**/__pycache__/**",
    "**/dist/**",
    "**/build/**",
    "**/.tox/**",
    "**/.pytest_cache/**",
    "**/.mypy_cache/**",
    "**/.ruff_cache/**",
    "**/.next/**",
    "**/site-packages/**",
)
_SHELL_FENCE_LANGS = {
    "bash",
    "sh",
    "shell",
    "zsh",
    "fish",
    "console",
    "shellsession",
    "powershell",
    "pwsh",
    "cmd",
    "bat",
}
_SKIP_FENCE_TAGS = {
    "canoncheck",
    "example",
    "placeholder",
    "synthetic",
    "illustrative",
    "template",
    "sample",
    "non-existent",
    "nonexistent",
    "no-check",
    "canoncheck-ignore",
    "ignore",
}
_FENCE_OPEN_PAT = re.compile(r"^\s*(`{3,}|~{3,})\s*(.*?)\s*$")
_HEADING_PAT = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_INLINE_CODE_PAT = re.compile(r"`([^`\n]+)`")
_MD_LINK_PAT = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_NPM_RUN_PAT = re.compile(
    r"\b(?:npm\s+(?:run|run-script)|pnpm\s+run|yarn\s+run|bun\s+run)\s+([A-Za-z0-9:_./-]+)"
)
_BARE_PKG_RUN_PAT = re.compile(r"\b(pnpm|yarn|bun)\s+([A-Za-z][A-Za-z0-9:_-]*)")
_PKG_MANAGER_BUILTINS = {
    "add",
    "audit",
    "bin",
    "cache",
    "config",
    "create",
    "dedupe",
    "dlx",
    "exec",
    "fetch",
    "global",
    "if-present",
    "import",
    "info",
    "init",
    "install",
    "link",
    "list",
    "ls",
    "node",
    "outdated",
    "pack",
    "prune",
    "publish",
    "rebuild",
    "remove",
    "run",
    "search",
    "self-update",
    "set",
    "setup",
    "store",
    "unlink",
    "up",
    "update",
    "upgrade",
    "version",
    "why",
    "workspace",
    "workspaces",
}


def iter_package_script_refs(cmd: str) -> list[tuple[str, str]]:
    """Return (manager, script_name) references from a documented command."""
    refs: list[tuple[str, str]] = []
    for m in _NPM_RUN_PAT.finditer(cmd):
        refs.append(("npm", m.group(1)))
    for m in _BARE_PKG_RUN_PAT.finditer(cmd):
        manager, name = m.group(1), m.group(2)
        if name in _PKG_MANAGER_BUILTINS:
            continue
        if manager == "bun" and name == "test":
            continue
        refs.append((manager, name))
    return refs
_ENV_REF_PAT = re.compile(
    r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[^}]*)?\}|\$([A-Za-z_][A-Za-z0-9_]*)"
)
_ENV_ASSIGN_PAT = re.compile(r"(?:^|[\s;])(?:export\s+)?([A-Z][A-Z0-9_]{2,})=")
_BARE_ENV_PAT = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
_ENV_CONTEXT_PAT = re.compile(
    r"(?i)(?:\benv(?:ironment)?\b|\bvariable\b|\bdotenv\b|\.env\b|\bexport\b|\bsecret\b)"
)
_MANIFEST_NAME_PAT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_FILE_EXT_PAT = re.compile(r"\.[A-Za-z0-9]{1,10}$")
_RUN_WITH_VALUE_FLAGS = {
    "--with",
    "--python",
    "--group",
    "--extra",
    "--directory",
    "--project",
    "--env-file",
    "--from",
    "--package",
    "--script",
    "--only-group",
    "--no-group",
    "--index",
    "--default-index",
    "--index-url",
    "--extra-index-url",
    "--find-links",
}
_MAKE_WITH_VALUE_FLAGS = {
    "-C",
    "-f",
    "-I",
    "-o",
    "-W",
    "-l",
    "-j",
    "--directory",
    "--file",
    "--makefile",
    "--include-dir",
    "--old-file",
    "--what-if",
    "--assume-old",
    "--jobs",
}
_RUN_BUILTINS = {"python", "python3", "pip", "pip3", "uv", "sh", "bash", "env"}
_SYNTHETIC_MARKERS = (
    "...",
    "<",
    ">",
    "{{",
    "}}",
    "path/to/",
    "your-",
    "your_",
    "example.com",
    "example.org",
    "example.net",
    "placeholder",
)
_COMMON_REPO_DIRS = {
    "src",
    "scripts",
    "tests",
    "docs",
    "lib",
    "app",
    "config",
    "packages",
    "cmd",
    "internal",
    "pkg",
    "examples",
    "skills",
    "bin",
    "tools",
    "deploy",
    "infra",
    "api",
    "web",
    "client",
    "server",
    ".github",
}
_IGNORE_ENV_VARS = {
    "HOME",
    "PATH",
    "USER",
    "LOGNAME",
    "SHELL",
    "PWD",
    "OLDPWD",
    "TMPDIR",
    "TEMP",
    "TMP",
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "IFS",
    "UID",
    "EUID",
    "PPID",
    "HOSTNAME",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "PYTHONPATH",
    "PYTHONDONTWRITEBYTECODE",
    "CI",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMFILES",
    "WINDIR",
    "COMSPEC",
    "SYSTEMROOT",
    "USERPROFILE",
}
_IGNORE_ENV_PREFIXES = ("GITHUB_", "RUNNER_", "npm_", "NPM_")


def parse_package_json(text: str) -> tuple[set[str], str | None]:
    """Return declared package.json script names and an optional parse error."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        return set(), f"Invalid package.json: {exc}"
    if not isinstance(data, dict):
        return set(), "package.json root must be a JSON object"
    scripts = data.get("scripts")
    if scripts is None:
        return set(), None
    if not isinstance(scripts, dict):
        return set(), "package.json 'scripts' must be an object"
    return {str(k) for k in scripts if str(k).strip()}, None


def _requirement_names(items: Any) -> set[str]:
    names: set[str] = set()
    if not isinstance(items, list):
        return names
    for raw in items:
        if not isinstance(raw, str):
            continue
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", raw)
        if m:
            names.add(m.group(1))
    return names


def _normalize_dep_name(name: str) -> str:
    return name.strip().lower().replace("_", "-").replace(".", "-")


def parse_pyproject(text: str) -> tuple[set[str], set[str], str | None]:
    """Return declared console script names, dependency names, and parse error."""
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError) as exc:
        return set(), set(), f"Invalid pyproject.toml: {exc}"
    if not isinstance(data, dict):
        return set(), set(), "pyproject.toml root must be a table"

    scripts: set[str] = set()
    deps: set[str] = set()
    project = data.get("project")
    if isinstance(project, dict):
        ps = project.get("scripts")
        if isinstance(ps, dict):
            scripts.update(str(k) for k in ps)
        deps.update(_requirement_names(project.get("dependencies")))
        opt = project.get("optional-dependencies")
        if isinstance(opt, dict):
            for group in opt.values():
                deps.update(_requirement_names(group))
    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        ps = poetry.get("scripts")
        if isinstance(ps, dict):
            scripts.update(str(k) for k in ps)
        pdeps = poetry.get("dependencies")
        if isinstance(pdeps, dict):
            deps.update(str(k) for k in pdeps if str(k).lower() != "python")
    build = data.get("build-system")
    if isinstance(build, dict):
        deps.update(_requirement_names(build.get("requires")))
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for group in groups.values():
            deps.update(_requirement_names(group))
    return (
        {s for s in scripts if s.strip()},
        {_normalize_dep_name(d) for d in deps if d.strip()},
        None,
    )


def parse_makefile(text: str) -> set[str]:
    """Return declared Makefile target names (excluding special targets)."""
    targets: set[str] = set()
    for raw in text.splitlines():
        if not raw or raw.startswith("\t"):
            continue
        line = raw.split("#", 1)[0]
        if ":" not in line:
            continue
        left = line.split(":", 1)[0]
        if "=" in left:
            continue
        for tok in left.split():
            if (
                tok
                and not tok.startswith(".")
                and "%" not in tok
                and "$" not in tok
                and _MANIFEST_NAME_PAT.match(tok)
            ):
                targets.add(tok)
    return targets


def parse_env_keys(text: str) -> list[str]:
    """Return env var names declared in a .env.example file (order preserved)."""
    keys: list[str] = []
    seen: set[str] = set()
    pat = re.compile(
        r"^\s*(?:#\s*)?(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*="
    )
    for line in text.splitlines():
        m = pat.match(line)
        if not m:
            continue
        name = m.group(1)
        if name not in seen:
            seen.add(name)
            keys.append(name)
    return keys


def _is_synthetic_token(tok: str) -> bool:
    low = tok.lower()
    return any(marker in low for marker in _SYNTHETIC_MARKERS)


def _is_system_env(name: str) -> bool:
    if name in _IGNORE_ENV_VARS:
        return True
    return any(name.startswith(prefix) for prefix in _IGNORE_ENV_PREFIXES)


def iter_doc_lines(
    text: str, exclude_sections: tuple[str, ...]
) -> list[tuple[int, str, bool, str]]:
    """Yield active markdown lines with fence awareness.

    Returns (lineno, line, in_fence, fence_lang). Excludes frontmatter,
    excluded sections (History/Changelog/...), HTML comments, and fenced
    blocks whose info string tags them as examples/placeholders.
    """
    _, start_line = parse_frontmatter(text)
    lines = text.splitlines()
    excluded_lower = tuple(s.strip().lower() for s in exclude_sections if s.strip())
    skip_level: int | None = None
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_lang = ""
    skip_fence = False
    in_comment = False
    out: list[tuple[int, str, bool, str]] = []

    for idx in range(start_line - 1, len(lines)):
        lineno = idx + 1
        line = lines[idx]
        if in_fence:
            fm = _FENCE_OPEN_PAT.match(line)
            if (
                fm
                and fm.group(1)[0] == fence_char
                and len(fm.group(1)) >= fence_len
                and not fm.group(2).strip()
            ):
                in_fence = False
                skip_fence = False
                fence_lang = ""
                continue
            if not skip_fence:
                out.append((lineno, line, True, fence_lang))
            continue

        if in_comment:
            if "-->" in line:
                in_comment = False
                rest = line.split("-->", 1)[1]
                if rest.strip():
                    out.append((lineno, rest, False, ""))
            continue

        stripped = line.lstrip()
        if stripped.startswith("<!--"):
            if "-->" in stripped:
                rest = stripped.split("-->", 1)[1]
                if not rest.strip():
                    continue
                line = rest
            else:
                in_comment = True
                continue

        fm = _FENCE_OPEN_PAT.match(line)
        if fm:
            info = fm.group(2).strip()
            tokens = [t for t in re.split(r"[\s,]+", info.lower()) if t]
            in_fence = True
            fence_char = fm.group(1)[0]
            fence_len = len(fm.group(1))
            fence_lang = tokens[0] if tokens else ""
            skip_fence = any(tok in _SKIP_FENCE_TAGS for tok in tokens)
            continue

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
        out.append((lineno, line, False, ""))
    return out


def _strip_shell_line(line: str) -> str:
    cmd = line.strip()
    if cmd.startswith("$ "):
        cmd = cmd[2:].lstrip()
    elif cmd.startswith("> "):
        cmd = cmd[2:].lstrip()
    else:
        m = re.match(r"^PS [^>]*>\s*", cmd)
        if m:
            cmd = cmd[m.end() :]
    if cmd.startswith("#"):
        return ""
    if " #" in cmd:
        cmd = cmd.split(" #", 1)[0].rstrip()
    return cmd


def iter_command_texts(
    text: str, exclude_sections: tuple[str, ...]
) -> list[tuple[int, str]]:
    """Return (lineno, command_text) from inline code spans and shell fences."""
    commands: list[tuple[int, str]] = []
    for lineno, line, in_fence, lang in iter_doc_lines(text, exclude_sections):
        if in_fence:
            if lang not in _SHELL_FENCE_LANGS:
                continue
            cmd = _strip_shell_line(line)
            if cmd:
                commands.append((lineno, cmd))
        else:
            for span in _INLINE_CODE_PAT.findall(line):
                cmd = span.strip()
                if cmd:
                    commands.append((lineno, cmd))
    return commands


def _clean_path_token(raw: str) -> str | None:
    tok = raw.strip().strip("\"'")
    tok = tok.rstrip(",;")
    if tok.endswith(")") and "(" not in tok:
        tok = tok[:-1]
    if tok.endswith("]") and "[" not in tok:
        tok = tok[:-1]
    if tok.endswith(".") and not tok.endswith(".."):
        tok = tok[:-1]
    if not tok:
        return None
    if "=" in tok:
        left, right = tok.split("=", 1)
        if re.match(r"^(?:--?[A-Za-z0-9][A-Za-z0-9_-]*|[A-Za-z_][A-Za-z0-9_]*)$", left) and right:
            tok = right.strip("\"'")
        else:
            return None
    tok = re.sub(r":\d+(?::\d+)?$", "", tok)
    if not tok:
        return None
    had_dot = tok.startswith("./")
    if had_dot:
        tok = tok[2:]
    if tok.startswith(("/", "~", "..")) or "/../" in tok or tok.endswith("/.."):
        return None
    if "/" not in tok and not had_dot:
        return None
    if not had_dot and "/" not in tok:
        return None
    if len(tok) < 3 or len(tok) > 300:
        return None
    if any(
        ch in tok
        for ch in (
            "\\",
            "://",
            "<",
            ">",
            "{",
            "}",
            "*",
            "?",
            "[",
            "]",
            '"',
            "'",
            "$",
            "`",
            "|",
            "&",
            ";",
            "#",
            "@",
            "%",
            "=",
            ",",
            ":",
            "(",
        )
    ):
        return None
    if _is_synthetic_token(tok):
        return None
    parts = tok.split("/")
    if not parts or not parts[0]:
        return None
    if not _MANIFEST_NAME_PAT.match(parts[0]) and parts[0] != ".":
        return None
    return tok


def _iter_code_path_tokens(text: str) -> list[str]:
    stripped = text.strip()
    if stripped.startswith("git "):
        return []
    tokens: list[str] = []
    for raw in text.split():
        tok = _clean_path_token(raw)
        if tok:
            tokens.append(tok)
    return tokens


def _iter_run_commands(cmd: str) -> list[str]:
    tokens = cmd.split()
    names: list[str] = []
    i = 0
    while i < len(tokens):
        if (
            tokens[i] in {"uv", "poetry", "pdm"}
            and i + 1 < len(tokens)
            and tokens[i + 1] == "run"
        ):
            j = i + 2
            while j < len(tokens):
                t = tokens[j]
                if t in {"&&", "||", ";", "|"} or t.startswith(("&&", "||", ";", "|")):
                    break
                if t.startswith("-"):
                    if t in _RUN_WITH_VALUE_FLAGS:
                        j += 2
                        continue
                    j += 1
                    continue
                if t in _RUN_BUILTINS:
                    j += 1
                    continue
                names.append(t)
                break
            i = j + 1
            continue
        i += 1
    return names


def _iter_make_targets(cmd: str) -> list[str]:
    targets: list[str] = []
    for m in re.finditer(r"\bmake\b", cmd):
        segment = cmd[m.end() :]
        tokens = segment.split()
        i = 0
        while i < len(tokens):
            t = tokens[i]
            if t in {"&&", "||", ";", "|"} or t.startswith(("&&", "||", ";", "|")):
                break
            if "=" in t and not t.startswith("-"):
                i += 1
                continue
            if t.startswith("-"):
                if t in _MAKE_WITH_VALUE_FLAGS:
                    i += 2
                    continue
                i += 1
                continue
            if _MANIFEST_NAME_PAT.match(t):
                targets.append(t)
            i += 1
    return targets


def _iter_link_targets(line: str) -> list[str]:
    targets: list[str] = []
    for m in _MD_LINK_PAT.finditer(line):
        target = m.group(1).strip()
        if target.startswith("<") and target.endswith(">"):
            continue
        target = target.split("#", 1)[0].split("?", 1)[0]
        if target.startswith("./"):
            target = target[2:]
        if (
            not target
            or "://" in target
            or target.startswith(("mailto:", "tel:", "#", "/", "~", "..", "data:"))
            or "/../" in target
            or _is_synthetic_token(target)
        ):
            continue
        targets.append(target)
    return targets


def _matches_doc_pattern(rel: str, name: str, patterns: Iterable[str]) -> bool:
    for raw_pat in patterns:
        pat = raw_pat.replace("\\", "/").strip().strip("/")
        if not pat:
            continue
        if pat.startswith("**/"):
            tail = pat[3:]
            if "/" not in tail and fnmatch.fnmatchcase(name, tail):
                return True
        if fnmatch.fnmatchcase(rel, pat):
            return True
    return False


class RepoRefsStore(KnowledgeStore):
    """Read-only audit of instruction files against repository truth."""

    def __init__(
        self,
        spec: StoreSpec,
        settings: AuditSettings,
        *,
        today: Any = None,
    ) -> None:
        super().__init__(spec, settings, today=today)
        root_raw = spec.raw.get("root")
        if not root_raw:
            raise ValueError(f"repo_refs store '{spec.name}' requires 'root'")
        self.root = validate_path(str(root_raw), settings.deny_path_substrings)
        raw_docs = spec.raw.get("docs")
        if raw_docs is None:
            self.docs = DEFAULT_DOC_PATTERNS
        elif isinstance(raw_docs, str):
            self.docs = (raw_docs,)
        elif isinstance(raw_docs, list):
            self.docs = tuple(str(x) for x in raw_docs if str(x).strip())
        else:
            raise ValueError(f"repo_refs store '{spec.name}' docs must be a list or string")
        raw_ignore = spec.raw.get("ignore_patterns") or []
        if isinstance(raw_ignore, str):
            self.ignore_patterns = (raw_ignore,)
        elif isinstance(raw_ignore, list):
            self.ignore_patterns = tuple(str(x) for x in raw_ignore if str(x).strip())
        else:
            raise ValueError(
                f"repo_refs store '{spec.name}' ignore_patterns must be a list or string"
            )

        extra_paths = spec.raw.get("exclude_paths")
        base_ex = (*settings.exclude_paths, *_EXTRA_EXCLUDE_PATHS)
        if isinstance(extra_paths, list):
            self.exclude_paths = tuple(
                dict.fromkeys((*base_ex, *(str(x) for x in extra_paths)))
            )
        else:
            self.exclude_paths = base_ex

        env_raw = spec.raw.get("env_file", ".env.example")
        self.env_file: Path | None = None
        if env_raw:
            env_candidate = Path(str(env_raw)).expanduser()
            if not env_candidate.is_absolute():
                env_candidate = self.root / env_candidate
            validated = validate_path(env_candidate, settings.deny_path_substrings)
            self.env_file = ensure_within_root(validated, self.root)

        self._existence_cache: dict[str, bool] = {}
        self._root_names: set[str] | None = None

    # -- helpers ---------------------------------------------------------

    def _ignored(self, token: str) -> bool:
        norm = token.lstrip("./")
        for raw_pat in self.ignore_patterns:
            pat = raw_pat.replace("\\", "/")
            if fnmatch.fnmatchcase(token, pat) or fnmatch.fnmatchcase(norm, pat):
                return True
        return False

    def _known_root_names(self) -> set[str]:
        if self._root_names is None:
            names = set(_COMMON_REPO_DIRS)
            try:
                names.update(p.name for p in self.root.iterdir())
            except OSError:
                pass
            self._root_names = names
        return self._root_names

    def _read_text(self, path: Path) -> str | None:
        try:
            if not path.is_file() or path.stat().st_size > self.settings.max_file_bytes:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def docs_files(self) -> list[tuple[str, Path]]:
        """Return sorted (repo-relative path, absolute path) instruction docs."""
        return self._iter_docs()

    def _iter_docs(self) -> list[tuple[str, Path]]:
        if not self.root.is_dir():
            return []
        found: list[tuple[str, Path]] = []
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
                fpath = cur_path / fname
                rel = fpath.relative_to(self.root).as_posix()
                if is_excluded_path(rel, self.exclude_paths):
                    continue
                if _matches_doc_pattern(rel, fname, self.docs):
                    found.append((rel, fpath))
        found.sort(key=lambda item: item[0].lower())
        return found

    def _exists_cached(self, key: str, candidate: Path) -> bool:
        if key not in self._existence_cache:
            self._existence_cache[key] = candidate.exists()
        return self._existence_cache[key]

    def _resolve_repo_path(self, tok: str) -> tuple[bool, bool]:
        """Return (should_check, exists) for a repo-root-relative token."""
        norm = tok.strip("/")
        parts = [p for p in norm.split("/") if p]
        if not parts:
            return False, False
        has_ext = bool(_FILE_EXT_PAT.search(parts[-1]))
        if not has_ext:
            if parts[0][:1].isupper():
                return False, False
            if parts[0] not in self._known_root_names() and not (
                self.root / parts[0]
            ).exists():
                return False, False
        try:
            candidate = ensure_within_root(
                (self.root / norm).resolve(strict=False), self.root
            )
        except PathGuardError:
            return False, False
        return True, self._exists_cached(norm, candidate)

    def _resolve_link(self, doc_path: Path, target: str) -> tuple[bool, bool]:
        try:
            candidate = ensure_within_root(
                (doc_path.parent / target).resolve(strict=False), self.root
            )
        except PathGuardError:
            return False, False
        return True, self._exists_cached(candidate.as_posix(), candidate)

    def _load_env_keys(self) -> set[str] | None:
        if self.env_file is None or not self.env_file.is_file():
            return None
        text = self._read_text(self.env_file)
        if text is None:
            return None
        return set(parse_env_keys(text))

    def _load_manifests(self) -> tuple[dict[str, dict[str, Any]], list[Finding]]:
        errors: list[Finding] = []
        truth: dict[str, dict[str, Any]] = {
            "package.json": {"present": False, "ok": False, "scripts": set()},
            "pyproject.toml": {
                "present": False,
                "ok": False,
                "scripts": set(),
                "deps": set(),
            },
            "Makefile": {"present": False, "ok": False, "targets": set()},
        }

        pkg_path = self.root / "package.json"
        if pkg_path.is_file():
            truth["package.json"]["present"] = True
            text = self._read_text(pkg_path)
            if text is None:
                errors.append(
                    Finding(
                        code="PROBE_ERROR",
                        fact_id="repo_refs:package.json",
                        store=self.spec.name,
                        target="package.json",
                        message="Could not read package.json",
                    )
                )
            else:
                scripts, err = parse_package_json(text)
                if err:
                    errors.append(
                        Finding(
                            code="PROBE_ERROR",
                            fact_id="repo_refs:package.json",
                            store=self.spec.name,
                            target="package.json",
                            message=redact_secrets(err)
                            if self.settings.redact_secrets
                            else err,
                        )
                    )
                else:
                    truth["package.json"]["ok"] = True
                    truth["package.json"]["scripts"] = scripts

        py_path = self.root / "pyproject.toml"
        if py_path.is_file():
            truth["pyproject.toml"]["present"] = True
            text = self._read_text(py_path)
            if text is None:
                errors.append(
                    Finding(
                        code="PROBE_ERROR",
                        fact_id="repo_refs:pyproject.toml",
                        store=self.spec.name,
                        target="pyproject.toml",
                        message="Could not read pyproject.toml",
                    )
                )
            else:
                scripts, deps, err = parse_pyproject(text)
                if err:
                    errors.append(
                        Finding(
                            code="PROBE_ERROR",
                            fact_id="repo_refs:pyproject.toml",
                            store=self.spec.name,
                            target="pyproject.toml",
                            message=redact_secrets(err)
                            if self.settings.redact_secrets
                            else err,
                        )
                    )
                else:
                    truth["pyproject.toml"]["ok"] = True
                    truth["pyproject.toml"]["scripts"] = scripts
                    truth["pyproject.toml"]["deps"] = deps

        make_name = None
        for candidate in ("Makefile", "makefile", "GNUmakefile"):
            if (self.root / candidate).is_file():
                make_name = candidate
                break
        if make_name:
            make_path = self.root / make_name
            truth["Makefile"]["present"] = True
            text = self._read_text(make_path)
            if text is None:
                errors.append(
                    Finding(
                        code="PROBE_ERROR",
                        fact_id=f"repo_refs:{make_name}",
                        store=self.spec.name,
                        target=make_name,
                        message=f"Could not read {make_name}",
                    )
                )
            else:
                truth["Makefile"]["ok"] = True
                truth["Makefile"]["targets"] = parse_makefile(text)
        return truth, errors

    # -- assertions / sweeps --------------------------------------------

    def check_assertion(
        self,
        fact_id: str,
        live_value: str | None,
        assertion: StoreAssertion,
    ) -> list[Finding]:
        return []

    def sweep_retired(self, fact_id: str, retired: RetiredSpec) -> list[Finding]:
        findings: list[Finding] = []
        needle = retired.value if retired.case_sensitive else retired.value.lower()
        safe_val = (
            redact_secrets(retired.value)
            if self.settings.redact_secrets
            else retired.value
        )
        reason_suffix = f" ({retired.reason})" if retired.reason else ""
        from .markdown import iter_active_lines

        for rel, fpath in self._iter_docs():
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
                            message=f"Retired value still present in instruction docs{reason_suffix}",
                            observed_value=safe_val,
                            verify_cmd=f"canoncheck verify-retire {fact_id}",
                        )
                    )
        return findings

    # -- audit -----------------------------------------------------------

    def audit_store(self) -> list[Finding]:
        truth, manifest_errors = self._load_manifests()
        env_keys = self._load_env_keys()
        findings: list[Finding] = list(manifest_errors)
        seen: set[tuple[str, str, int, str, str]] = set()

        def add(
            code: str,
            rel: str,
            lineno: int,
            token: str,
            message: str,
        ) -> None:
            key = (code, rel, lineno, token, message)
            if key in seen:
                return
            seen.add(key)
            findings.append(
                Finding(
                    code=code,
                    fact_id=f"repo_refs:{rel}",
                    store=self.spec.name,
                    target=rel,
                    line=lineno,
                    message=message,
                    observed_value=(
                        redact_secrets(token)
                        if self.settings.redact_secrets
                        else token
                    ),
                )
            )

        pkg = truth["package.json"]
        pyproj = truth["pyproject.toml"]
        make = truth["Makefile"]

        for rel, fpath in self._iter_docs():
            text = self._read_text(fpath)
            if text is None:
                continue

            for lineno, line, in_fence, _lang in iter_doc_lines(
                text, self.settings.exclude_sections
            ):
                if not in_fence:
                    for target in _iter_link_targets(line):
                        if self._ignored(target):
                            continue
                        should_check, exists = self._resolve_link(fpath, target)
                        if should_check and not exists:
                            add(
                                "BROKEN_FILE_REF",
                                rel,
                                lineno,
                                target,
                                f"Broken relative link target: {target}",
                            )

            for lineno, cmd in iter_command_texts(
                text, self.settings.exclude_sections
            ):
                for tok in _iter_code_path_tokens(cmd):
                    if self._ignored(tok):
                        continue
                    should_check, exists = self._resolve_repo_path(tok)
                    if should_check and not exists:
                        add(
                            "BROKEN_FILE_REF",
                            rel,
                            lineno,
                            tok,
                            f"Referenced repo path not found: {tok}",
                        )

                for manager, name in iter_package_script_refs(cmd):
                    if name.startswith("-") or self._ignored(name):
                        continue
                    if not pkg["present"]:
                        add(
                            "UNKNOWN_SCRIPT",
                            rel,
                            lineno,
                            name,
                            f"Documented script '{name}' referenced by {manager} but package.json is not present",
                        )
                    elif pkg["ok"] and name not in pkg["scripts"]:
                        add(
                            "UNKNOWN_SCRIPT",
                            rel,
                            lineno,
                            name,
                            f"Documented script '{name}' referenced by {manager} not found in package.json scripts",
                        )

                if pyproj["present"] and pyproj["ok"]:
                    for name in _iter_run_commands(cmd):
                        if (
                            name.startswith("-")
                            or "/" in name
                            or name.startswith(".")
                            or name in _RUN_BUILTINS
                        ):
                            continue
                        if self._ignored(name):
                            continue
                        norm = _normalize_dep_name(name)
                        if name in pyproj["scripts"] or norm in pyproj["deps"]:
                            continue
                        add(
                            "UNKNOWN_SCRIPT",
                            rel,
                            lineno,
                            name,
                            f"Documented uv/poetry command '{name}' is not a declared pyproject script or dependency",
                        )

                if make["present"] and make["ok"]:
                    for target in _iter_make_targets(cmd):
                        if self._ignored(target):
                            continue
                        if target not in make["targets"]:
                            add(
                                "UNKNOWN_SCRIPT",
                                rel,
                                lineno,
                                target,
                                f"Documented make target '{target}' not found in Makefile",
                            )

                self._scan_env_command(
                    cmd, env_keys, rel, lineno, add, include_bare=False
                )

            # Bare backticked env vars are checked only with nearby env context.
            if env_keys is not None:
                for lineno, line, in_fence, _lang in iter_doc_lines(
                    text, self.settings.exclude_sections
                ):
                    if in_fence:
                        continue
                    for m in _INLINE_CODE_PAT.finditer(line):
                        span = m.group(1).strip()
                        if not _BARE_ENV_PAT.match(span):
                            continue
                        if self._ignored(span) or _is_system_env(span):
                            continue
                        context = line[
                            max(0, m.start() - 60) : min(len(line), m.end() + 60)
                        ]
                        if not _ENV_CONTEXT_PAT.search(context):
                            continue
                        if span not in env_keys:
                            add(
                                "UNKNOWN_ENV_VAR",
                                rel,
                                lineno,
                                span,
                                f"Documented env var not present in {self.env_file.name if self.env_file else '.env.example'}: {span}",
                            )

        return findings

    def _scan_env_command(
        self,
        cmd: str,
        env_keys: set[str] | None,
        rel: str,
        lineno: int,
        add: Any,
        *,
        include_bare: bool,
    ) -> None:
        del include_bare
        if env_keys is None:
            return
        env_name = self.env_file.name if self.env_file else ".env.example"
        for m in _ENV_REF_PAT.finditer(cmd):
            name = m.group(1) or m.group(2)
            if not name or _is_system_env(name) or self._ignored(name):
                continue
            if name not in env_keys:
                add(
                    "UNKNOWN_ENV_VAR",
                    rel,
                    lineno,
                    name,
                    f"Documented env var not present in {env_name}: {name}",
                )
        for m in _ENV_ASSIGN_PAT.finditer(cmd):
            name = m.group(1)
            if _is_system_env(name) or self._ignored(name):
                continue
            if name not in env_keys:
                add(
                    "UNKNOWN_ENV_VAR",
                    rel,
                    lineno,
                    name,
                    f"Documented env var not present in {env_name}: {name}",
                )
