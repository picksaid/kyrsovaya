"""Маршруты загрузки и просмотра уязвимостей."""

from __future__ import annotations

import logging

import httpx
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from vulnmgr import repository
from vulnmgr.db import get_session
from vulnmgr.nvd import parse_nvd_response, sample_nvd_response
from vulnmgr.nvd.client import NvdClient
from vulnmgr.schemas import IngestSummary, VulnerabilityOut
from vulnmgr.services.ingest import ingest_records

logger = logging.getLogger("vulnmgr.nvd")
router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])


class IngestRequest(BaseModel):
    """Параметры загрузки уязвимостей."""

    use_sample: bool = True
    keyword: str | None = None


@router.post("/ingest", response_model=IngestSummary)
async def ingest(
    request: IngestRequest, session: AsyncSession = Depends(get_session)
) -> IngestSummary:
    """Загрузить уязвимости из встроенного образца или из реального NVD."""
    if request.use_sample:
        data = sample_nvd_response()
        source = "SAMPLE"
    else:
        try:
            data = await NvdClient().fetch(keyword=request.keyword)
        except httpx.HTTPError as exc:
            # Детали ошибки — в лог сервера; клиенту — обобщённое сообщение.
            logger.warning("Ошибка обращения к NVD: %s", exc)
            raise HTTPException(
                status.HTTP_502_BAD_GATEWAY,
                "Не удалось получить данные из источника NVD.",
            ) from exc
        source = "NVD"
    records = parse_nvd_response(data)
    summary = await ingest_records(session, records, source=source)
    await session.commit()
    return summary


@router.get("", response_model=list[VulnerabilityOut])
async def list_vulnerabilities(
    session: AsyncSession = Depends(get_session),
) -> list[VulnerabilityOut]:
    """Список загруженных уязвимостей (по убыванию CVSS)."""
    return [VulnerabilityOut.model_validate(v)
            for v in await repository.list_vulnerabilities(session)]
