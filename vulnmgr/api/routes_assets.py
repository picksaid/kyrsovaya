"""Маршруты управления активами инвентаризации ПО."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from vulnmgr import repository
from vulnmgr.db import get_session
from vulnmgr.schemas import AssetCreate, AssetOut

router = APIRouter(prefix="/api/assets", tags=["assets"])


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
async def create_asset(
    data: AssetCreate, session: AsyncSession = Depends(get_session)
) -> AssetOut:
    """Добавить актив в инвентаризацию."""
    asset = await repository.add_asset(session, data)
    await session.commit()
    return AssetOut.model_validate(asset)


@router.get("", response_model=list[AssetOut])
async def list_assets(session: AsyncSession = Depends(get_session)) -> list[AssetOut]:
    """Список активов."""
    return [AssetOut.model_validate(a) for a in await repository.list_assets(session)]


@router.get("/{asset_id}", response_model=AssetOut)
async def get_asset(
    asset_id: int, session: AsyncSession = Depends(get_session)
) -> AssetOut:
    """Получить актив по идентификатору."""
    asset = await repository.get_asset(session, asset_id)
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Актив не найден")
    return AssetOut.model_validate(asset)
