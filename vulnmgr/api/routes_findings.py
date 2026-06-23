"""Маршруты сканирования и отслеживания статуса находок."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from vulnmgr import repository
from vulnmgr.db import get_session
from vulnmgr.schemas import FindingDetail, ScanSummary, StatusUpdate
from vulnmgr.services.ingest import run_scan

router = APIRouter(prefix="/api", tags=["findings"])


@router.post("/scan", response_model=ScanSummary)
async def scan(session: AsyncSession = Depends(get_session)) -> ScanSummary:
    """Сопоставить активы с уязвимостями и создать находки."""
    summary = await run_scan(session)
    await session.commit()
    return summary


@router.get("/findings", response_model=list[FindingDetail])
async def list_findings(
    session: AsyncSession = Depends(get_session),
) -> list[FindingDetail]:
    """Список находок по убыванию приоритета."""
    return [FindingDetail.model_validate(f)
            for f in await repository.list_findings(session)]


@router.patch("/findings/{finding_id}", response_model=FindingDetail)
async def update_status(
    finding_id: int,
    update: StatusUpdate,
    session: AsyncSession = Depends(get_session),
) -> FindingDetail:
    """Изменить статус устранения находки."""
    finding = await repository.get_finding_detail(session, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Находка не найдена")
    finding.status = update.status
    await session.commit()
    return FindingDetail.model_validate(finding)
