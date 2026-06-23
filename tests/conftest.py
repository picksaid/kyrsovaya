"""Фикстуры pytest: изолированная БД (SQLite) и HTTP-клиент к приложению.

Каждый тест получает свежую файловую базу SQLite во временном каталоге, поверх
которой создаются таблицы. Зависимость FastAPI get_session переопределяется на
тестовую фабрику сессий, поэтому приложение работает на изолированной БД.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from vulnmgr.db import Base, get_session


@pytest_asyncio.fixture
async def engine(tmp_path):
    url = f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"
    eng = create_async_engine(url)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield eng
    await eng.dispose()


@pytest_asyncio.fixture
async def sessionmaker(engine):
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest_asyncio.fixture
async def session(sessionmaker) -> AsyncIterator:
    async with sessionmaker() as s:
        yield s


@pytest_asyncio.fixture
async def client(sessionmaker) -> AsyncIterator[httpx.AsyncClient]:
    from vulnmgr.app import create_app

    app = create_app()

    async def _override():
        async with sessionmaker() as s:
            yield s

    app.dependency_overrides[get_session] = _override
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
