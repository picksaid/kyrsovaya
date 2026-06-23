"""Фабрика FastAPI-приложения.

Собирает приложение: подключает маршруты REST API и веб-интерфейса, при старте
создаёт таблицы БД. Экспортирует готовый объект ``app`` для запуска через
uvicorn (``uvicorn vulnmgr.app:app``).
"""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from vulnmgr import __version__
from vulnmgr.api import (
    routes_assets,
    routes_dashboard,
    routes_findings,
    routes_vulns,
)
from vulnmgr.db import dispose_engine, init_models


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Создать таблицы БД при старте и освободить движок при остановке."""
    await init_models()
    yield
    await dispose_engine()


def create_app() -> FastAPI:
    """Создать и сконфигурировать приложение."""
    app = FastAPI(
        title="vulnmgr — управление уязвимостями",
        version=__version__,
        lifespan=lifespan,
    )
    app.include_router(routes_dashboard.router)
    app.include_router(routes_assets.router)
    app.include_router(routes_vulns.router)
    app.include_router(routes_findings.router)
    return app


app = create_app()
