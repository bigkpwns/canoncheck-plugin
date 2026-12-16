from __future__ import annotations

import glob as _glob
import os
import re
from pathlib import Path
from typing import Any

import yaml

from .models import (
    AuditSettings,
    CanonConfig,
    ConfigError,
    FactSpec,
    RetiredSpec,
    StoreAssertion,
    StoreSpec,
)
from .security import validate_path

_ENV_PAT = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")
_VALID_SEVERITIES = {"info", "warn", "error"}
_KNOWN_PROBE_TYPES = {
    "static",
    "file_value",
    "file_exists",
    "file_hash",
    "markdown_value",
    "http_json",
    "http_status",
    "http_headers",
    "dns_doh",
    "command",
    "ssh_command",
    "tcp_port",
    "tls_cert",
}
_KNOWN_STORE_TYPES = {
    "markdown",
    "obsidian",
    "skills",
    "flat_memory",
    "memory",
    "openviking",
    "semantic_http",
    "http_search",
    "mem0",
    "supermemory",
    "hindsight",
    "sqlite_query",
    "sqlite",
    "holographic",
    "repo_refs",
}
_MAX_INCLUDE_DEPTH = 5


def expand_env(value: Any, env: dict[str, str] | None = None) -> Any:
    source = os.environ if env is None else env
    if isinstance(value, str):
        def _replace(match: re.Match[str]) -> str:
            var = match.group(1)
            default = match.group(2)
            if var in source and source[var] != "":
                return source[var]
            if default is not None:
                return default
            raise ConfigError(f"Unresolved environment variable: ${{{var}}}")

        return _ENV_PAT.sub(_replace, value)
    if isinstance(value, list):
        return [expand_env(item, source) for item in value]
    if isinstance(value, dict):
        return {k: expand_env(v, source) for k, v in value.items()}
    return value


def _as_str_tuple(raw: Any, default: tuple[str, ...]) -> tuple[str, ...]:
    if raw is None:
        return default
    if isinstance(raw, str):
        return (raw,)
    if isinstance(raw, list):
        return tuple(str(x) for x in raw)
    raise ConfigError(f"Expected list of strings, got {type(raw).__name__}")


def _parse_store_entries(
    stores_raw: dict[str, Any],
    settings: AuditSettings,
    base_dir: Path,
) -> dict[str, StoreSpec]:
    stores: dict[str, StoreSpec] = {}
    for name, spec_raw in stores_raw.items():
        if not isinstance(spec_raw, dict) or "type" not in spec_raw:
            raise ConfigError(f"Store '{name}' must be a mapping with a 'type' field")
        store_type = str(spec_raw["type"])
        validated_raw = dict(spec_raw)
        if "root" in validated_raw and validated_raw["root"]:
            validated_raw["root"] = str(
                validate_path(
                    validated_raw["root"], settings.deny_path_substrings, base_dir=base_dir
                )
            )
        if "files" in validated_raw and isinstance(validated_raw["files"], list):
            validated_raw["files"] = [
                str(validate_path(f, settings.deny_path_substrings, base_dir=base_dir))
                for f in validated_raw["files"]
            ]
        if "config_path" in validated_raw and validated_raw["config_path"]:
            validated_raw["config_path"] = str(
                validate_path(
                    validated_raw["config_path"], settings.deny_path_substrings, base_dir=base_dir
                )
            )
        if "db_path" in validated_raw and validated_raw["db_path"]:
            validated_raw["db_path"] = str(
                validate_path(
                    validated_raw["db_path"], settings.deny_path_substrings, base_dir=base_dir
                )
            )
        stores[str(name)] = StoreSpec(name=str(name), type=store_type, raw=validated_raw)
    return stores


def _collect_includes(
    cfg_path: Path,
    includes_raw: Any,
    settings: AuditSettings,
    env: dict[str, str] | None,
    seen: set[Path],
    depth: int,
) -> tuple[dict[str, StoreSpec], list[tuple[dict[str, Any], Path]]]:
    if not includes_raw:
        return {}, []
    if depth >= _MAX_INCLUDE_DEPTH:
        raise ConfigError(f"Maximum include depth ({_MAX_INCLUDE_DEPTH}) exceeded at {cfg_path}")
    if not isinstance(includes_raw, list):
        raise ConfigError("includes must be a list of file paths or globs")

    merged_stores: dict[str, StoreSpec] = {}
    raw_facts_with_base: list[tuple[dict[str, Any], Path]] = []
    base_dir = cfg_path.parent

    for entry in includes_raw:
        pattern = str(entry).strip()
        if not pattern:
            continue
        p = Path(pattern).expanduser()
        abs_pat = str(p if p.is_absolute() else base_dir / p)
        matches = sorted(Path(m).resolve() for m in _glob.glob(abs_pat, recursive=True))
        if not matches:
            # Allow empty glob patterns only if they contain wildcards; missing explicit path fails.
            if not any(ch in pattern for ch in ("*", "?", "[")):
                raise ConfigError(f"Included config file not found: {abs_pat}")
            continue

        for inc_path in matches:
            if not inc_path.is_file():
                continue
            validate_path(inc_path, settings.deny_path_substrings)
            if inc_path in seen:
                raise ConfigError(f"Circular config include detected: {inc_path}")
            seen.add(inc_path)
            try:
                inc_data = yaml.safe_load(inc_path.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError) as exc:
                raise ConfigError(f"Failed to parse included config '{inc_path}': {exc}") from exc
            if not isinstance(inc_data, dict):
                raise ConfigError(f"Included config must be a YAML mapping: {inc_path}")
            inc_exp = expand_env(inc_data, env)

            sub_stores, sub_facts = _collect_includes(
                inc_path, inc_exp.get("includes"), settings, env, seen, depth + 1
            )
            for sname, sspec in sub_stores.items():
                if sname in merged_stores:
                    raise ConfigError(f"Duplicate store '{sname}' across included configs")
                merged_stores[sname] = sspec
            raw_facts_with_base.extend(sub_facts)

            inc_stores_raw = inc_exp.get("stores") or {}
            if not isinstance(inc_stores_raw, dict):
                raise ConfigError(f"stores in '{inc_path}' must be a mapping")
            parsed_inc_stores = _parse_store_entries(inc_stores_raw, settings, inc_path.parent)
            for sname, sspec in parsed_inc_stores.items():
                if sname in merged_stores:
                    raise ConfigError(f"Duplicate store '{sname}' in included config '{inc_path}'")
                merged_stores[sname] = sspec

            inc_facts_raw = inc_exp.get("facts") or []
            if not isinstance(inc_facts_raw, list):
                raise ConfigError(f"facts in '{inc_path}' must be a list")
            for fitem in inc_facts_raw:
                if not isinstance(fitem, dict):
                    raise ConfigError(f"Each fact in '{inc_path}' must be a mapping")
                raw_facts_with_base.append((fitem, inc_path.parent))

    return merged_stores, raw_facts_with_base


def load_config(path: str | Path, *, env: dict[str, str] | None = None) -> CanonConfig:
    cfg_path = Path(path).expanduser().resolve()
    if not cfg_path.is_file():
        raise ConfigError(f"Config file not found: {cfg_path}")
    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"Failed to parse YAML config '{cfg_path}': {exc}") from exc

    if not isinstance(raw_data, dict):
        raise ConfigError("Config root must be a YAML mapping")

    version = raw_data.get("version", 1)
    if version != 1:
        raise ConfigError(f"Unsupported config version: {version}")

    expanded = expand_env(raw_data, env)
    settings_raw = expanded.get("settings") or {}
    if not isinstance(settings_raw, dict):
        raise ConfigError("settings must be a mapping")

    defaults = AuditSettings()
    settings = AuditSettings(
        exclude_paths=_as_str_tuple(settings_raw.get("exclude_paths"), defaults.exclude_paths),
        exclude_sections=_as_str_tuple(
            settings_raw.get("exclude_sections"), defaults.exclude_sections
        ),
        deny_path_substrings=_as_str_tuple(
            settings_raw.get("deny_path_substrings"), defaults.deny_path_substrings
        ),
        redact_secrets=bool(settings_raw.get("redact_secrets", defaults.redact_secrets)),
        default_timeout_seconds=float(
            settings_raw.get("default_timeout_seconds", defaults.default_timeout_seconds)
        ),
        max_file_bytes=int(settings_raw.get("max_file_bytes", defaults.max_file_bytes)),
    )

    base_dir = cfg_path.parent
    seen_files: set[Path] = {cfg_path}
    inc_stores, inc_facts = _collect_includes(
        cfg_path, expanded.get("includes"), settings, env, seen_files, 0
    )

    stores_raw = expanded.get("stores") or {}
    if not isinstance(stores_raw, dict):
        raise ConfigError("stores must be a mapping")
    stores = dict(inc_stores)
    for sname, sspec in _parse_store_entries(stores_raw, settings, base_dir).items():
        if sname in stores:
            raise ConfigError(f"Duplicate store '{sname}' conflicts with included config")
        stores[sname] = sspec

    facts_raw = expanded.get("facts") or []
    if not isinstance(facts_raw, list):
        raise ConfigError("facts must be a list")

    all_raw_facts: list[tuple[Any, Path]] = [
        *inc_facts,
        *((item, base_dir) for item in facts_raw),
    ]

    facts: list[FactSpec] = []
    seen_ids: set[str] = set()
    for item, item_base in all_raw_facts:
        if not isinstance(item, dict) or "id" not in item:
            raise ConfigError("Each fact must be a mapping with an 'id'")
        fact_id = str(item["id"]).strip()
        if not fact_id or fact_id in seen_ids:
            raise ConfigError(f"Duplicate or empty fact id: '{fact_id}'")
        seen_ids.add(fact_id)

        probe = item.get("probe")
        if probe is not None:
            if not isinstance(probe, dict) or "type" not in probe:
                raise ConfigError(f"Fact '{fact_id}' probe must be a mapping with 'type'")
            probe = dict(probe)
            if "path" in probe and probe["path"]:
                probe["path"] = str(
                    validate_path(probe["path"], settings.deny_path_substrings, base_dir=item_base)
                )
            if isinstance(probe.get("paths"), list):
                probe["paths"] = [
                    str(validate_path(p, settings.deny_path_substrings, base_dir=item_base))
                    for p in probe["paths"]
                ]

        assertions_raw = item.get("stores") or item.get("assertions") or []
        if not isinstance(assertions_raw, list):
            raise ConfigError(f"Fact '{fact_id}' stores/assertions must be a list")
        assertions: list[StoreAssertion] = []
        for a in assertions_raw:
            if not isinstance(a, dict) or "store" not in a:
                raise ConfigError(f"Fact '{fact_id}' assertion must define 'store'")
            store_name = str(a["store"])
            if store_name not in stores:
                raise ConfigError(f"Fact '{fact_id}' references unknown store '{store_name}'")
            match_mode = str(a.get("match_mode", "all")).strip().lower()
            if match_mode not in {"all", "first", "any"}:
                raise ConfigError(
                    f"Fact '{fact_id}' invalid match_mode '{match_mode}' (use all, first, or any)"
                )
            assertions.append(
                StoreAssertion(
                    store=store_name,
                    file=str(a["file"]) if a.get("file") is not None else None,
                    pattern=str(a["pattern"]) if a.get("pattern") is not None else None,
                    expect_present=bool(a.get("expect_present", True)),
                    query=str(a["query"]) if a.get("query") is not None else None,
                    max_age_days=int(a["max_age_days"]) if a.get("max_age_days") is not None else None,
                    date_field=str(a.get("date_field", "last_verified")),
                    match_mode=match_mode,
                )
            )

        retired_raw = item.get("retired") or []
        if not isinstance(retired_raw, list):
            raise ConfigError(f"Fact '{fact_id}' retired must be a list")
        retired: list[RetiredSpec] = []
        for r in retired_raw:
            if isinstance(r, str):
                retired.append(RetiredSpec(value=r, sweep_stores=tuple(stores.keys())))
                continue
            if not isinstance(r, dict) or "value" not in r:
                raise ConfigError(f"Fact '{fact_id}' retired entry must have 'value'")
            sweep = _as_str_tuple(r.get("sweep_stores"), tuple(stores.keys()))
            for sname in sweep:
                if sname not in stores:
                    raise ConfigError(
                        f"Fact '{fact_id}' retired entry references unknown store '{sname}'"
                    )
            retired.append(
                RetiredSpec(
                    value=str(r["value"]),
                    reason=str(r.get("reason", "")),
                    sweep_stores=sweep,
                    case_sensitive=bool(r.get("case_sensitive", False)),
                    query=str(r["query"]) if r.get("query") is not None else None,
                )
            )

        accepted_until = (
            str(item["accepted_until"]).strip()
            if item.get("accepted_until") is not None
            else None
        )
        accepted_reason = str(item.get("accepted_reason", "") or "").strip()
        min_fail = int(item.get("min_consecutive_failures", 1))
        if min_fail < 1:
            raise ConfigError(f"Fact '{fact_id}' min_consecutive_failures must be >= 1")
        severity = str(item.get("severity", "error")).strip().lower()
        if severity not in _VALID_SEVERITIES:
            raise ConfigError(
                f"Fact '{fact_id}' invalid severity '{severity}' (use info, warn, or error)"
            )
        tags = tuple(
            t.strip().lower()
            for t in _as_str_tuple(item.get("tags"), ())
            if t.strip()
        )

        facts.append(
            FactSpec(
                id=fact_id,
                description=str(item.get("description", "")),
                probe=probe,
                assertions=tuple(assertions),
                retired=tuple(retired),
                accepted_until=accepted_until,
                accepted_reason=accepted_reason,
                min_consecutive_failures=min_fail,
                severity=severity,
                tags=tags,
            )
        )

    return CanonConfig(
        version=version,
        settings=settings,
        stores=stores,
        facts=tuple(facts),
        config_path=str(cfg_path),
    )


def validate_config(config: CanonConfig) -> list[str]:
    """Zero-I/O static validation of store types, probe types, regexes, and dates."""
    from .stores.markdown import parse_iso_date

    errors: list[str] = []
    for sname, spec in sorted(config.stores.items()):
        if spec.type.strip().lower() not in _KNOWN_STORE_TYPES:
            errors.append(f"store '{sname}': unsupported type '{spec.type}'")
        if spec.type.strip().lower() == "repo_refs":
            docs_raw = spec.raw.get("docs")
            if docs_raw is not None and not isinstance(docs_raw, (list, str)):
                errors.append(f"store '{sname}': docs must be a list of strings")
            ignore_raw = spec.raw.get("ignore_patterns")
            if ignore_raw is not None and not isinstance(ignore_raw, (list, str)):
                errors.append(
                    f"store '{sname}': ignore_patterns must be a list of glob patterns"
                )

    for fact in config.facts:
        if fact.probe is not None:
            ptype = str(fact.probe.get("type", "")).strip()
            if ptype not in _KNOWN_PROBE_TYPES:
                errors.append(f"fact '{fact.id}': unsupported probe type '{ptype}'")
            for regex_key in ("regex", "pattern"):
                if fact.probe.get(regex_key) is not None:
                    try:
                        re.compile(str(fact.probe[regex_key]))
                    except re.error as exc:
                        errors.append(f"fact '{fact.id}' probe.{regex_key}: invalid regex ({exc})")
        if fact.accepted_until is not None and parse_iso_date(fact.accepted_until) is None:
            errors.append(f"fact '{fact.id}': invalid accepted_until date '{fact.accepted_until}'")
        for idx, assertion in enumerate(fact.assertions):
            if assertion.pattern is not None:
                try:
                    re.compile(assertion.pattern)
                except re.error as exc:
                    errors.append(
                        f"fact '{fact.id}' assertion[{idx}] ({assertion.store}): invalid regex ({exc})"
                    )
    return errors
