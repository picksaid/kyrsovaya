"""Слой доступа к данным (async SQLAlchemy).

Инкапсулирует запросы к БД, отделяя их от бизнес-логики и обработчиков API.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from vulnmgr.enums import FindingStatus, Severity
from vulnmgr.models import Asset, Finding, Vulnerability
from vulnmgr.schemas import AssetCreate


async def add_asset(session: AsyncSession, data: AssetCreate) -> Asset:
    """Создать актив инвентаризации."""
    asset = Asset(**data.model_dump())
    session.add(asset)
    await session.flush()
    return asset


async def list_assets(session: AsyncSession) -> list[Asset]:
    result = await session.execute(select(Asset).order_by(Asset.id))
    return list(result.scalars().all())


async def get_asset(session: AsyncSession, asset_id: int) -> Asset | None:
    return await session.get(Asset, asset_id)


async def save_vulnerability(session: AsyncSession, rec: dict[str, Any]) -> bool:
    """Создать или обновить уязвимость. Возвращает True, если создана новая."""
    existing = await session.get(Vulnerability, rec["cve_id"])
    if existing is None:
        session.add(Vulnerability(**rec))
        return True
    for key, value in rec.items():
        if key != "cve_id":
            setattr(existing, key, value)
    return False


async def list_vulnerabilities(session: AsyncSession) -> list[Vulnerability]:
    result = await session.execute(
        select(Vulnerability).order_by(Vulnerability.cvss_score.desc())
    )
    return list(result.scalars().all())


async def count_vulnerabilities(session: AsyncSession) -> int:
    result = await session.execute(select(func.count()).select_from(Vulnerability))
    return int(result.scalar_one())


async def find_finding(
    session: AsyncSession, asset_id: int, cve_id: str
) -> Finding | None:
    result = await session.execute(
        select(Finding).where(Finding.asset_id == asset_id, Finding.cve_id == cve_id)
    )
    return result.scalar_one_or_none()


async def findings_by_key(
    session: AsyncSession,
) -> dict[tuple[int, str], Finding]:
    """Все находки, индексированные по паре (asset_id, cve_id).

    Позволяет сканеру за один запрос узнать о существующих находках вместо
    отдельного запроса на каждую пару (устранение проблемы N+1).
    """
    result = await session.execute(select(Finding))
    return {(f.asset_id, f.cve_id): f for f in result.scalars().all()}


async def list_findings(session: AsyncSession) -> list[Finding]:
    """Находки с присоединёнными активом и уязвимостью, по убыванию приоритета."""
    result = await session.execute(
        select(Finding)
        .options(selectinload(Finding.asset), selectinload(Finding.vulnerability))
        .order_by(Finding.priority_score.desc())
    )
    return list(result.scalars().all())


async def get_finding(session: AsyncSession, finding_id: int) -> Finding | None:
    return await session.get(Finding, finding_id)


async def get_finding_detail(
    session: AsyncSession, finding_id: int
) -> Finding | None:
    """Находка с присоединёнными активом и уязвимостью (одним запросом)."""
    result = await session.execute(
        select(Finding)
        .options(selectinload(Finding.asset), selectinload(Finding.vulnerability))
        .where(Finding.id == finding_id)
    )
    return result.scalar_one_or_none()


async def severity_counts(session: AsyncSession) -> dict[str, int]:
    """Число уязвимостей по уровням критичности."""
    result = await session.execute(
        select(Vulnerability.severity, func.count()).group_by(Vulnerability.severity)
    )
    counts = {s.value: 0 for s in Severity}
    for severity, n in result.all():
        counts[severity.value] = int(n)
    return counts


async def status_counts(session: AsyncSession) -> dict[str, int]:
    """Число находок по статусам."""
    result = await session.execute(
        select(Finding.status, func.count()).group_by(Finding.status)
    )
    counts = {s.value: 0 for s in FindingStatus}
    for status, n in result.all():
        counts[status.value] = int(n)
    return counts
