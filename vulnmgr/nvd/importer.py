"""Разбор ответа NVD API 2.0 в нормализованные записи уязвимостей.

Из каждой записи извлекаются идентификатор CVE, описание (англоязычное),
базовая оценка и вектор CVSS (v3.1 или v3.0), идентификатор слабости CWE и
сведения о затронутом ПО (vendor/product/version) из первой подходящей
CPE-конфигурации. Модуль не зависит от БД — возвращает простые словари.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from vulnmgr.enums import Severity


def _extract_description(cve: dict[str, Any]) -> str:
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            return desc.get("value", "")
    descs = cve.get("descriptions", [])
    return descs[0].get("value", "") if descs else ""


def _extract_cvss(cve: dict[str, Any]) -> tuple[float, str]:
    # Берём только CVSS v3.x: его шкала соответствует Severity.from_cvss.
    # CVSS v2 имеет иную шкалу уровней и сознательно не используется.
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            return float(data.get("baseScore", 0.0)), data.get("vectorString", "")
    return 0.0, ""


def _extract_cwe(cve: dict[str, Any]) -> str:
    # Предпочитаем англоязычное описание слабости (как и в _extract_description).
    for lang in ("en", None):
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                if lang is not None and desc.get("lang") != lang:
                    continue
                value = desc.get("value", "")
                if value.startswith("CWE-"):
                    return value
    return ""


def _extract_cpe(cve: dict[str, Any]) -> tuple[str, str, str]:
    """Вернуть (vendor, product, version) из первой CPE-конфигурации."""
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria", "")
                # cpe:2.3:a:vendor:product:version:...
                parts = criteria.split(":")
                if len(parts) >= 6 and parts[0] == "cpe":
                    version = parts[5]
                    return parts[3], parts[4], "" if version == "*" else version
    return "", "", ""


def _parse_published(cve: dict[str, Any]) -> datetime | None:
    raw = cve.get("published")
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_nvd_response(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Преобразовать ответ NVD 2.0 в список нормализованных записей."""
    records: list[dict[str, Any]] = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id")
        if not cve_id:
            continue
        score, vector = _extract_cvss(cve)
        vendor, product, version = _extract_cpe(cve)
        records.append({
            "cve_id": cve_id,
            "description": _extract_description(cve),
            "cvss_score": score,
            "cvss_vector": vector,
            "severity": Severity.from_cvss(score),
            "cwe": _extract_cwe(cve),
            "vendor": vendor.lower(),
            "product": product.lower(),
            "version_affected": version,
            "published": _parse_published(cve),
            "source": "NVD",
        })
    return records
