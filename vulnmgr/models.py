"""ORM-модели SQLAlchemy: уязвимость, актив, находка.

Связь актив↔уязвимость моделируется через таблицу находок (Finding): одна
находка фиксирует факт применимости уязвимости к активу, её приоритет и статус
устранения.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import DateTime, Enum, Float, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from vulnmgr.db import Base
from vulnmgr.enums import (
    Criticality,
    Environment,
    FindingStatus,
    PriorityLabel,
    Severity,
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Vulnerability(Base):
    """Уязвимость из источника CVE/NVD."""

    __tablename__ = "vulnerabilities"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(Text, default="")
    cvss_score: Mapped[float] = mapped_column(Float, default=0.0)
    cvss_vector: Mapped[str] = mapped_column(String(128), default="")
    severity: Mapped[Severity] = mapped_column(Enum(Severity), default=Severity.NONE)
    cwe: Mapped[str] = mapped_column(String(32), default="")
    vendor: Mapped[str] = mapped_column(String(128), default="", index=True)
    product: Mapped[str] = mapped_column(String(128), default="", index=True)
    version_affected: Mapped[str] = mapped_column(String(64), default="")
    published: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), default=None
    )
    source: Mapped[str] = mapped_column(String(32), default="NVD")

    findings: Mapped[list[Finding]] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan"
    )


class Asset(Base):
    """Единица инвентаризации ПО организации."""

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128))
    vendor: Mapped[str] = mapped_column(String(128), default="", index=True)
    product: Mapped[str] = mapped_column(String(128), default="", index=True)
    version: Mapped[str] = mapped_column(String(64), default="")
    criticality: Mapped[Criticality] = mapped_column(
        Enum(Criticality), default=Criticality.MEDIUM
    )
    environment: Mapped[Environment] = mapped_column(
        Enum(Environment), default=Environment.PRODUCTION
    )
    owner: Mapped[str] = mapped_column(String(128), default="")

    findings: Mapped[list[Finding]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )


class Finding(Base):
    """Применимость уязвимости к активу: приоритет и статус устранения."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("asset_id", "cve_id", name="uq_finding_asset_cve"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"))
    cve_id: Mapped[str] = mapped_column(ForeignKey("vulnerabilities.cve_id"))
    status: Mapped[FindingStatus] = mapped_column(
        Enum(FindingStatus), default=FindingStatus.OPEN
    )
    priority_score: Mapped[float] = mapped_column(Float, default=0.0)
    priority_label: Mapped[PriorityLabel] = mapped_column(
        Enum(PriorityLabel), default=PriorityLabel.LOW
    )
    matched_by: Mapped[str] = mapped_column(String(64), default="")
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow
    )

    asset: Mapped[Asset] = relationship(back_populates="findings")
    vulnerability: Mapped[Vulnerability] = relationship(back_populates="findings")
