"""Сервисы загрузки уязвимостей и сканирования инвентаризации.

ingest_records — сохраняет нормализованные записи уязвимостей в БД.
run_scan — сопоставляет каждый актив с уязвимостями, создаёт находки и
рассчитывает их контекстный приоритет.
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from vulnmgr import repository
from vulnmgr.config import Settings, get_settings
from vulnmgr.models import Finding
from vulnmgr.schemas import IngestSummary, ScanSummary
from vulnmgr.services.matching import match_asset
from vulnmgr.services.prioritization import priority_label, priority_score


async def ingest_records(
    session: AsyncSession, records: list[dict], source: str = "NVD"
) -> IngestSummary:
    """Сохранить записи уязвимостей в БД (upsert)."""
    created = 0
    for rec in records:
        rec["source"] = source  # источник определяется на этапе загрузки
        if await repository.save_vulnerability(session, rec):
            created += 1
    await session.flush()
    total = await repository.count_vulnerabilities(session)
    return IngestSummary(source=source, ingested=created, total=total)


async def run_scan(
    session: AsyncSession, settings: Settings | None = None
) -> ScanSummary:
    """Сопоставить активы с уязвимостями и создать находки с приоритетом."""
    settings = settings or get_settings()
    assets = await repository.list_assets(session)
    vulns = await repository.list_vulnerabilities(session)
    existing_map = await repository.findings_by_key(session)

    created = 0
    for asset in assets:
        for vuln, matched_by in match_asset(asset, vulns):
            existing = existing_map.get((asset.id, vuln.cve_id))
            score = priority_score(
                vuln.cvss_score, asset.criticality, asset.environment, settings
            )
            label = priority_label(score)
            if existing is None:
                session.add(Finding(
                    asset_id=asset.id, cve_id=vuln.cve_id,
                    priority_score=score, priority_label=label, matched_by=matched_by,
                ))
                created += 1
            else:
                # Обновляем приоритет (мог измениться контекст/оценка CVSS).
                existing.priority_score = score
                existing.priority_label = label
                existing.matched_by = matched_by
    await session.flush()

    all_findings = await repository.list_findings(session)
    return ScanSummary(
        assets_scanned=len(assets),
        vulnerabilities_total=len(vulns),
        findings_created=created,
        findings_total=len(all_findings),
    )
