"""Веб-интерфейс: дашборд состояния уязвимостей."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession

from vulnmgr import repository
from vulnmgr.db import get_session

router = APIRouter(tags=["web"])
templates = Jinja2Templates(directory=str(Path(__file__).parent.parent / "web" / "templates"))

_SEVERITY_COLORS = {
    "critical": "#6f1d1b", "high": "#dc3545", "medium": "#fd7e14",
    "low": "#0d6efd", "none": "#6c757d",
}
_PRIORITY_COLORS = {
    "critical": "#6f1d1b", "high": "#dc3545", "medium": "#fd7e14", "low": "#0d6efd",
}


@router.get("/", response_class=HTMLResponse)
async def dashboard(
    request: Request, session: AsyncSession = Depends(get_session)
) -> HTMLResponse:
    """Сводная панель: статистика и приоритетные находки."""
    findings = await repository.list_findings(session)
    severity = await repository.severity_counts(session)
    statuses = await repository.status_counts(session)
    assets = await repository.list_assets(session)
    vulns_total = await repository.count_vulnerabilities(session)

    return templates.TemplateResponse(request, "dashboard.html", {
        "findings": findings[:25],
        "findings_total": len(findings),
        "severity": severity,
        "statuses": statuses,
        "assets_total": len(assets),
        "vulns_total": vulns_total,
        "severity_colors": _SEVERITY_COLORS,
        "priority_colors": _PRIORITY_COLORS,
    })
