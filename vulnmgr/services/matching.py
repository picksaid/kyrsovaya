"""Сопоставление активов инвентаризации с уязвимостями.

Актив считается подверженным уязвимости, если совпадают производитель и продукт
(без учёта регистра). Если у уязвимости указана затронутая версия и она равна
версии актива, совпадение помечается как более точное.

ОГРАНИЧЕНИЕ. Сопоставление выполняется на уровне «производитель + продукт»;
диапазоны затронутых версий (versionStartIncluding / versionEndExcluding в CPE)
НЕ учитываются — сравнивается лишь точное равенство версии. Это упрощение даёт
сопоставление уровня продукта (возможны как ложные срабатывания по неуязвимой
версии, так и пропуски при несовпадении строки версии) и вынесено за рамки
учебного проекта; учёт диапазонов версий — направление дальнейшего развития.
Логика вынесена в чистую функцию — её удобно тестировать отдельно от БД.
"""

from __future__ import annotations

from collections.abc import Iterable

from vulnmgr.models import Asset, Vulnerability


def _norm(value: str) -> str:
    return (value or "").strip().lower()


def match_asset(
    asset: Asset, vulnerabilities: Iterable[Vulnerability]
) -> list[tuple[Vulnerability, str]]:
    """Найти уязвимости, применимые к активу.

    Returns:
        Список пар (уязвимость, способ сопоставления). Способ — "vendor+product"
        или "vendor+product+version" при точном совпадении версии.
    """
    matches: list[tuple[Vulnerability, str]] = []
    a_vendor, a_product, a_version = (
        _norm(asset.vendor), _norm(asset.product), _norm(asset.version)
    )
    if not a_vendor or not a_product:
        return matches

    for vuln in vulnerabilities:
        if _norm(vuln.vendor) == a_vendor and _norm(vuln.product) == a_product:
            matched_by = "vendor+product"
            if vuln.version_affected and _norm(vuln.version_affected) == a_version:
                matched_by = "vendor+product+version"
            matches.append((vuln, matched_by))
    return matches
