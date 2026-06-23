"""Интеграция с источником уязвимостей NVD (National Vulnerability Database)."""

from vulnmgr.nvd.importer import parse_nvd_response
from vulnmgr.nvd.sample import sample_nvd_response

__all__ = ["parse_nvd_response", "sample_nvd_response"]
