"""Перечисления предметной области управления уязвимостями."""

from __future__ import annotations

import enum


class Severity(enum.StrEnum):
    """Уровень критичности уязвимости по шкале CVSS v3.1."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_cvss(cls, score: float) -> Severity:
        """Сопоставить базовую оценку CVSS уровню критичности (CVSS v3.1)."""
        if score <= 0.0:
            return cls.NONE
        if score < 4.0:
            return cls.LOW
        if score < 7.0:
            return cls.MEDIUM
        if score < 9.0:
            return cls.HIGH
        return cls.CRITICAL

    @property
    def rank(self) -> int:
        return {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Criticality(enum.StrEnum):
    """Бизнес-критичность актива (ПО) для организации."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Environment(enum.StrEnum):
    """Окружение, в котором эксплуатируется актив."""

    PRODUCTION = "production"
    TEST = "test"


class FindingStatus(enum.StrEnum):
    """Статус обработки найденной уязвимости на активе."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    ACCEPTED = "accepted"  # принятый риск


class PriorityLabel(enum.StrEnum):
    """Итоговая приоритетность устранения (с учётом контекста)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
