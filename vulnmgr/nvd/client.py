"""Асинхронный клиент NVD API 2.0 (httpx).

Позволяет загружать уязвимости из реального сервиса NVD по ключевому слову или
по идентификатору CVE. Для офлайн-режима используется встроенный образец (см.
``sample.py``). Клиент изолирует сетевое взаимодействие, что упрощает тесты.
"""

from __future__ import annotations

from typing import Any

import httpx

from vulnmgr.config import Settings, get_settings


class NvdClient:
    """Клиент к NVD REST API 2.0."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    def _headers(self) -> dict[str, str]:
        headers = {"User-Agent": "vulnmgr/1.0"}
        if self._settings.nvd_api_key:
            headers["apiKey"] = self._settings.nvd_api_key
        return headers

    async def fetch(
        self, keyword: str | None = None, results_per_page: int = 50
    ) -> dict[str, Any]:
        """Загрузить уязвимости из NVD. Возвращает ответ в формате NVD 2.0."""
        params: dict[str, Any] = {"resultsPerPage": results_per_page}
        if keyword:
            params["keywordSearch"] = keyword
        async with httpx.AsyncClient(timeout=self._settings.nvd_timeout) as client:
            response = await client.get(
                self._settings.nvd_api_base, params=params, headers=self._headers()
            )
            response.raise_for_status()
            return response.json()
