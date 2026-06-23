"""Наполнение базы демонстрационными данными.

Создаёт типовую инвентаризацию ПО, загружает встроенный образец уязвимостей и
запускает сканирование. Используется для локальной демонстрации и наполнения
дашборда (``python -m vulnmgr seed``).
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from vulnmgr import repository
from vulnmgr.enums import Criticality, Environment
from vulnmgr.nvd import parse_nvd_response, sample_nvd_response
from vulnmgr.schemas import AssetCreate
from vulnmgr.services.ingest import ingest_records, run_scan

# Демонстрационная инвентаризация (часть активов совпадёт с образцом CVE).
DEMO_ASSETS = [
    AssetCreate(name="Платёжный шлюз", vendor="apache", product="log4j",
                version="2.14.1", criticality=Criticality.HIGH,
                environment=Environment.PRODUCTION, owner="Отдел платежей"),
    AssetCreate(name="Веб-портал", vendor="nginx", product="nginx",
                version="1.25.2", criticality=Criticality.HIGH,
                environment=Environment.PRODUCTION, owner="DevOps"),
    AssetCreate(name="Сервис интеграции", vendor="openssl", product="openssl",
                version="1.0.1", criticality=Criticality.MEDIUM,
                environment=Environment.PRODUCTION, owner="Интеграции"),
    AssetCreate(name="Внутренний API", vendor="python", product="requests",
                version="2.30.0", criticality=Criticality.LOW,
                environment=Environment.TEST, owner="Backend"),
    AssetCreate(name="Аналитический модуль", vendor="python", product="urllib3",
                version="2.0.5", criticality=Criticality.MEDIUM,
                environment=Environment.PRODUCTION, owner="Аналитика"),
    AssetCreate(name="Сервер приложений", vendor="apache", product="tomcat",
                version="9.0.30", criticality=Criticality.HIGH,
                environment=Environment.PRODUCTION, owner="DevOps"),
    AssetCreate(name="Фронтенд-сборка", vendor="lodash", product="lodash",
                version="4.17.20", criticality=Criticality.LOW,
                environment=Environment.TEST, owner="Frontend"),
    AssetCreate(name="Кэш-хранилище", vendor="redis", product="redis",
                version="7.0.0", criticality=Criticality.MEDIUM,
                environment=Environment.PRODUCTION, owner="DevOps"),
]


async def seed_demo(session: AsyncSession) -> dict[str, int]:
    """Создать активы, загрузить уязвимости и выполнить сканирование."""
    for asset in DEMO_ASSETS:
        await repository.add_asset(session, asset)
    await session.flush()

    records = parse_nvd_response(sample_nvd_response())
    await ingest_records(session, records, source="SAMPLE")
    summary = await run_scan(session)
    await session.commit()
    return {
        "assets": len(DEMO_ASSETS),
        "vulnerabilities": summary.vulnerabilities_total,
        "findings": summary.findings_total,
    }
