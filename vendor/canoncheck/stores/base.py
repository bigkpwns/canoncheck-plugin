from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import date

from ..models import AuditSettings, Finding, RetiredSpec, StoreAssertion, StoreSpec


class KnowledgeStore(ABC):
    def __init__(
        self,
        spec: StoreSpec,
        settings: AuditSettings,
        *,
        today: date | None = None,
    ) -> None:
        self.spec = spec
        self.settings = settings
        self.today = today or date.today()

    @abstractmethod
    def check_assertion(
        self,
        fact_id: str,
        live_value: str | None,
        assertion: StoreAssertion,
    ) -> list[Finding]:
        """Check whether this store agrees with a live fact value or freshness policy."""

    @abstractmethod
    def sweep_retired(self, fact_id: str, retired: RetiredSpec) -> list[Finding]:
        """Sweep this store for lingering occurrences of a retired/superseded value."""

    def audit_store(self) -> list[Finding]:
        """Optional store-wide hygiene checks (e.g., TTL or broken refs)."""
        return []
