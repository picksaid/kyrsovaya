"""Юнит-тесты чистой логики: CVSS, приоритизация, сопоставление, парсинг NVD."""

from __future__ import annotations

from vulnmgr.config import Settings
from vulnmgr.enums import Criticality, Environment, PriorityLabel, Severity
from vulnmgr.models import Asset, Vulnerability
from vulnmgr.nvd import parse_nvd_response, sample_nvd_response
from vulnmgr.services.matching import match_asset
from vulnmgr.services.prioritization import priority_label, priority_score


def test_severity_from_cvss():
    assert Severity.from_cvss(0.0) is Severity.NONE
    assert Severity.from_cvss(3.9) is Severity.LOW
    assert Severity.from_cvss(4.0) is Severity.MEDIUM
    assert Severity.from_cvss(7.0) is Severity.HIGH
    assert Severity.from_cvss(9.8) is Severity.CRITICAL


def test_priority_context_raises_score():
    s = Settings()
    prod_high = priority_score(7.5, Criticality.HIGH, Environment.PRODUCTION, s)
    test_low = priority_score(7.5, Criticality.LOW, Environment.TEST, s)
    assert prod_high > test_low  # контекст повышает приоритет


def test_priority_label_thresholds():
    assert priority_label(19.5) is PriorityLabel.CRITICAL
    assert priority_label(9.0) is PriorityLabel.HIGH
    assert priority_label(5.0) is PriorityLabel.MEDIUM
    assert priority_label(2.0) is PriorityLabel.LOW


def test_match_asset_vendor_product():
    asset = Asset(name="x", vendor="OpenSSL", product="OpenSSL", version="1.0.1")
    vulns = [
        Vulnerability(cve_id="CVE-1", vendor="openssl", product="openssl",
                      version_affected="1.0.1"),
        Vulnerability(cve_id="CVE-2", vendor="nginx", product="nginx"),
    ]
    matches = match_asset(asset, vulns)
    assert len(matches) == 1
    assert matches[0][0].cve_id == "CVE-1"
    assert matches[0][1] == "vendor+product+version"  # версия совпала


def test_match_asset_requires_vendor_and_product():
    asset = Asset(name="x", vendor="", product="openssl")
    vulns = [Vulnerability(cve_id="CVE-1", vendor="", product="openssl")]
    assert match_asset(asset, vulns) == []


def test_parse_nvd_sample():
    records = parse_nvd_response(sample_nvd_response())
    assert len(records) == 12
    log4shell = next(r for r in records if r["cve_id"] == "CVE-2021-44228")
    assert log4shell["cvss_score"] == 10.0
    assert log4shell["severity"] is Severity.CRITICAL
    assert log4shell["vendor"] == "apache"
    assert log4shell["product"] == "log4j"
    assert log4shell["cwe"] == "CWE-502"


def test_parse_nvd_empty():
    assert parse_nvd_response({}) == []
    assert parse_nvd_response({"vulnerabilities": []}) == []


def test_parse_nvd_missing_metrics_and_cpe():
    # запись без метрик/CPE/описаний не должна ломать парсер
    data = {"vulnerabilities": [{"cve": {"id": "CVE-2025-0001"}}]}
    recs = parse_nvd_response(data)
    assert len(recs) == 1
    rec = recs[0]
    assert rec["cve_id"] == "CVE-2025-0001"
    assert rec["cvss_score"] == 0.0
    assert rec["severity"] is Severity.NONE
    assert rec["vendor"] == "" and rec["product"] == ""
    assert rec["published"] is None


def test_parse_nvd_skips_entry_without_id():
    data = {"vulnerabilities": [{"cve": {"descriptions": []}}]}
    assert parse_nvd_response(data) == []


def test_match_product_level_without_version():
    # версия отличается -> совпадение уровня продукта (vendor+product)
    asset = Asset(name="x", vendor="openssl", product="openssl", version="1.0.1")
    vulns = [Vulnerability(cve_id="CVE-X", vendor="openssl", product="openssl",
                           version_affected="1.1.1")]
    matches = match_asset(asset, vulns)
    assert len(matches) == 1
    assert matches[0][1] == "vendor+product"  # точная версия не совпала
