"""Точка входа пакета.

  python -m vulnmgr            — запустить веб-сервер (uvicorn);
  python -m vulnmgr seed       — наполнить БД демонстрационными данными;
  python -m vulnmgr serve [host] [port]
"""

from __future__ import annotations

import asyncio
import sys


async def _seed() -> None:
    from vulnmgr.db import get_sessionmaker, init_models
    await init_models()
    async with get_sessionmaker()() as session:
        from vulnmgr.seed import seed_demo
        stats = await seed_demo(session)
    print(f"Демо-данные созданы: активов {stats['assets']}, "
          f"уязвимостей {stats['vulnerabilities']}, находок {stats['findings']}.")


def main() -> None:
    args = sys.argv[1:]
    if args and args[0] == "seed":
        asyncio.run(_seed())
        return
    host = args[1] if len(args) > 1 else "127.0.0.1"
    port = int(args[2]) if len(args) > 2 else 8000
    import uvicorn
    uvicorn.run("vulnmgr.app:app", host=host, port=port)


if __name__ == "__main__":
    main()
