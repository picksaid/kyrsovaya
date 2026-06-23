"""Тесты сервисов загрузки и сканирования на изолированной БД."""

from __future__ import annotations

from vulnmgr import repository
from vulnmgr.enums import Criticality, Environment, PriorityLabel
from vulnmgr.nvd import parse_nvd_response, sample_nvd_response
from vulnmgr.schemas import AssetCreate
from vulnmgr.services.ingest import ingest_records, run_scan


async def test_ingest_records(session):
    records = parse_nvd_response(sample_nvd_response())
    summary = await ingest_records(session, records, source="SAMPLE")
    assert summary.ingested == 12
    assert summary.total == 12
    # повторная загрузка не создаёт дубликатов (upsert)
    summary2 = await ingest_records(session, records, source="SAMPLE")
    assert summary2.ingested == 0
    assert summary2.total == 12


async def test_ingest_sets_source(session):
    # источник определяется на этапе загрузки, а не хардкодом импортёра
    records = parse_nvd_response(sample_nvd_response())
    await ingest_records(session, records, source="SAMPLE")
    vulns = await repository.list_vulnerabilities(session)
    assert all(v.source == "SAMPLE" for v in vulns)


async def test_run_scan_creates_findings(session):
    await repository.add_asset(session, AssetCreate(
        name="GW", vendor="apache", product="log4j", version="2.14.1",
        criticality=Criticality.HIGH, environment=Environment.PRODUCTION))
    await repository.add_asset(session, AssetCreate(
        name="Cache", vendor="redis", product="redis", version="7.0.0"))
    await ingest_records(session, parse_nvd_response(sample_nvd_response()))

    summary = await run_scan(session)
    assert summary.assets_scanned == 2
    # redis не имеет совпадений в образце -> ровно одна находка (log4j)
    assert summary.findings_total == 1

    findings = await repository.list_findings(session)
    assert findings[0].cve_id == "CVE-2021-44228"
    # log4shell (10.0) на критичном проде -> критический приоритет
    assert findings[0].priority_label is PriorityLabel.CRITICAL


async def test_run_scan_idempotent(session):
    await repository.add_asset(session, AssetCreate(
        name="GW", vendor="apache", product="log4j", version="2.14.1"))
    await ingest_records(session, parse_nvd_response(sample_nvd_response()))
    first = await run_scan(session)
    second = await run_scan(session)
    # повторное сканирование не плодит дубликаты находок
    assert first.findings_total == second.findings_total
    assert second.findings_created == 0


async def test_context_changes_priority(session):
    """Один и тот же CVE на проде критичнее, чем на тесте."""
    await repository.add_asset(session, AssetCreate(
        name="prod", vendor="apache", product="tomcat", version="9.0.30",
        criticality=Criticality.HIGH, environment=Environment.PRODUCTION))
    await repository.add_asset(session, AssetCreate(
        name="test", vendor="apache", product="tomcat", version="9.0.30",
        criticality=Criticality.LOW, environment=Environment.TEST))
    await ingest_records(session, parse_nvd_response(sample_nvd_response()))
    await run_scan(session)
    findings = await repository.list_findings(session)
    by_asset = {f.asset.name: f for f in findings}
    assert by_asset["prod"].priority_score > by_asset["test"].priority_score
