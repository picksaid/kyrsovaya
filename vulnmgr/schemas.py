"""Pydantic-схемы запросов и ответов API."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from vulnmgr.enums import (
    Criticality,
    Environment,
    FindingStatus,
    PriorityLabel,
    Severity,
)


class AssetCreate(BaseModel):
    """Входные данные для создания актива инвентаризации."""

    name: str
    vendor: str = ""
    product: str = ""
    version: str = ""
    criticality: Criticality = Criticality.MEDIUM
    environment: Environment = Environment.PRODUCTION
    owner: str = ""


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    vendor: str
    product: str
    version: str
    criticality: Criticality
    environment: Environment
    owner: str


class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cve_id: str
    description: str
    cvss_score: float
    cvss_vector: str
    severity: Severity
    cwe: str
    vendor: str
    product: str
    version_affected: str
    published: datetime | None
    source: str


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    cve_id: str
    status: FindingStatus
    priority_score: float
    priority_label: PriorityLabel
    matched_by: str
    detected_at: datetime


class FindingDetail(FindingOut):
    """Находка с вложенными данными актива и уязвимости (для отчётов)."""

    asset: AssetOut
    vulnerability: VulnerabilityOut


class StatusUpdate(BaseModel):
    """Запрос на изменение статуса находки."""

    status: FindingStatus


class ScanSummary(BaseModel):
    """Итог запуска сопоставления активов и уязвимостей."""

    assets_scanned: int
    vulnerabilities_total: int
    findings_created: int
    findings_total: int


class IngestSummary(BaseModel):
    """Итог загрузки уязвимостей в базу."""

    source: str
    ingested: int
    total: int


class SeverityBucket(BaseModel):
    severity: Severity
    count: int = Field(ge=0)
