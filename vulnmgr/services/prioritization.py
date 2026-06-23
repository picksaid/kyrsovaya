"""Приоритизация уязвимостей на основе оценки CVSS и контекста.

Базовая оценка CVSS отражает техническую опасность уязвимости, но не учитывает
ценность конкретного актива для организации. Итоговый приоритет домножает CVSS
на контекстные веса: бизнес-критичность актива и окружение эксплуатации
(продуктивное окружение опаснее тестового).
"""

from __future__ import annotations

from vulnmgr.config import Settings
from vulnmgr.enums import Criticality, Environment, PriorityLabel

# Пороги для итоговой метки приоритета. Максимум score ≈ 10·1.5·1.3 = 19.5.
_THRESHOLD_CRITICAL = 14.0
_THRESHOLD_HIGH = 8.0
_THRESHOLD_MEDIUM = 4.0


def _criticality_weight(criticality: Criticality, settings: Settings) -> float:
    return {
        Criticality.HIGH: settings.weight_criticality_high,
        Criticality.MEDIUM: settings.weight_criticality_medium,
        Criticality.LOW: settings.weight_criticality_low,
    }[criticality]


def _environment_weight(environment: Environment, settings: Settings) -> float:
    return {
        Environment.PRODUCTION: settings.weight_env_production,
        Environment.TEST: settings.weight_env_test,
    }[environment]


def priority_score(
    cvss_score: float,
    criticality: Criticality,
    environment: Environment,
    settings: Settings,
) -> float:
    """Вычислить контекстный приоритет уязвимости на активе."""
    score = cvss_score * _criticality_weight(criticality, settings) \
        * _environment_weight(environment, settings)
    return round(score, 2)


def priority_label(score: float) -> PriorityLabel:
    """Сопоставить численный приоритет человекочитаемой метке."""
    if score >= _THRESHOLD_CRITICAL:
        return PriorityLabel.CRITICAL
    if score >= _THRESHOLD_HIGH:
        return PriorityLabel.HIGH
    if score >= _THRESHOLD_MEDIUM:
        return PriorityLabel.MEDIUM
    return PriorityLabel.LOW
