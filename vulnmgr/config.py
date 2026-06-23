"""Конфигурация приложения через pydantic-settings.

Значения читаются из переменных окружения (с префиксом ``VULNMGR_``) или из
файла ``.env``. По умолчанию используется локальная база SQLite, что позволяет
запускать и тестировать сервис без развёртывания PostgreSQL; в боевом окружении
достаточно задать ``VULNMGR_DATABASE_URL`` на PostgreSQL (asyncpg).
"""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Настройки сервиса."""

    model_config = SettingsConfigDict(
        env_prefix="VULNMGR_", env_file=".env", extra="ignore"
    )

    # Строка подключения SQLAlchemy (async). Прод: postgresql+asyncpg://...
    database_url: str = "sqlite+aiosqlite:///./vulnmgr.db"

    # Параметры клиента NVD.
    nvd_api_base: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str | None = None
    nvd_timeout: float = 20.0

    # Веса контекста для приоритизации (см. services/prioritization.py).
    weight_criticality_high: float = 1.5
    weight_criticality_medium: float = 1.0
    weight_criticality_low: float = 0.6
    weight_env_production: float = 1.3
    weight_env_test: float = 0.8

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    """Вернуть закешированный экземпляр настроек."""
    return Settings()
