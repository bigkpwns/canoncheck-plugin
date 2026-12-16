from __future__ import annotations

from datetime import date

from ..models import AuditSettings, ConfigError, StoreSpec
from .base import KnowledgeStore
from .flat_memory import FlatMemoryStore
from .http_search import HTTP_SEARCH_PRESETS, HttpSearchStore
from .markdown import MarkdownStore
from .openviking import OpenVikingStore
from .repo_refs import RepoRefsStore
from .skills import SkillsStore
from .sqlite_store import SqliteQueryStore


def build_store(
    spec: StoreSpec,
    settings: AuditSettings,
    *,
    today: date | None = None,
) -> KnowledgeStore:
    stype = spec.type.strip().lower()
    if stype in {"markdown", "obsidian"}:
        return MarkdownStore(spec, settings, today=today)
    if stype == "skills":
        return SkillsStore(spec, settings, today=today)
    if stype == "repo_refs":
        return RepoRefsStore(spec, settings, today=today)
    if stype in {"flat_memory", "memory"}:
        return FlatMemoryStore(spec, settings, today=today)
    if stype in {"openviking", "semantic_http"}:
        return OpenVikingStore(spec, settings, today=today)
    if stype == "http_search":
        return HttpSearchStore(spec, settings, today=today)
    if stype in HTTP_SEARCH_PRESETS:
        return HttpSearchStore(spec, settings, today=today, preset_name=stype)
    if stype in {"sqlite_query", "sqlite", "holographic"}:
        return SqliteQueryStore(spec, settings, today=today)
    raise ConfigError(f"Unsupported store type '{spec.type}' for store '{spec.name}'")
