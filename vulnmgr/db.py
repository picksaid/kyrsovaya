"""Асинхронный слой доступа к БД (SQLAlchemy 2.0).

Создаёт async-движок и фабрику сессий по строке подключения из настроек.
Базовый класс ``Base`` — общий для всех ORM-моделей. Функция ``init_models``
создаёт таблицы (для учебного проекта вместо полноценных миграций Alembic,
которые также подключены в зависимостях).
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from vulnmgr.config import Settings, get_settings


class Base(DeclarativeBase):
    """Базовый класс ORM-моделей."""


def make_engine(settings: Settings | None = None):
    """Создать async-движок SQLAlchemy по настройкам."""
    settings = settings or get_settings()
    return create_async_engine(settings.database_url, future=True)


_engine = None
_sessionmaker: async_sessionmaker[AsyncSession] | None = None


def get_engine():
    """Вернуть единый (лениво созданный) async-движок приложения."""
    global _engine
    if _engine is None:
        _engine = make_engine()
    return _engine


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    """Вернуть (лениво созданную) фабрику async-сессий поверх общего движка."""
    global _sessionmaker
    if _sessionmaker is None:
        _sessionmaker = async_sessionmaker(get_engine(), expire_on_commit=False)
    return _sessionmaker


async def init_models(engine=None) -> None:
    """Создать таблицы в БД (если их ещё нет).

    Импорт моделей гарантирует, что все таблицы зарегистрированы в
    ``Base.metadata`` даже если вызывающий код ещё не импортировал их. По
    умолчанию используется общий движок приложения (тот же, что и у сессий).
    """
    import vulnmgr.models  # noqa: F401  (регистрация таблиц в метаданных)

    engine = engine or get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def dispose_engine() -> None:
    """Закрыть движок и сбросить кеш (для штатного завершения приложения)."""
    global _engine, _sessionmaker
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _sessionmaker = None


async def get_session() -> AsyncIterator[AsyncSession]:
    """Зависимость FastAPI: выдать сессию и закрыть её после запроса."""
    async with get_sessionmaker()() as session:
        yield session
