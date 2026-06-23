# vulnmgr — платформа управления уязвимостями

Учебная платформа управления уязвимостями (Vulnerability Management). Курсовой
проект по дисциплине «Методы и технологии программирования», **вариант 4**.

Система собирает данные об уязвимостях из открытых источников (CVE/NVD),
сопоставляет их с инвентаризацией ПО организации, приоритизирует находки на
основе оценки CVSS и контекста (бизнес-критичность актива, окружение) и
предоставляет REST API и веб-дашборд для отслеживания статуса исправления.

## Возможности

- Загрузка уязвимостей из NVD API 2.0 или из встроенного образца (офлайн).
- Инвентаризация ПО (активы: производитель, продукт, версия, критичность,
  окружение).
- Сопоставление активов с уязвимостями и создание находок.
- Приоритизация находок: CVSS × критичность актива × окружение.
- Отслеживание статуса (open → in_progress → fixed / accepted).
- Веб-дашборд (Jinja2) и REST API (OpenAPI/Swagger на `/docs`).

## Стек

Python, FastAPI, SQLAlchemy 2.0 (async), PostgreSQL (asyncpg) / SQLite
(aiosqlite), httpx, Pydantic v2, Jinja2.

## Установка и запуск

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .

# Наполнить демонстрационными данными (SQLite по умолчанию)
python -m vulnmgr seed

# Запустить веб-сервер
python -m vulnmgr serve            # http://127.0.0.1:8000/
# либо: uvicorn vulnmgr.app:app --reload
```

Дашборд: `http://127.0.0.1:8000/`, документация API: `/docs`.

### Боевой запуск с PostgreSQL (Docker)

```bash
docker compose up --build
docker compose exec app python -m vulnmgr seed
```

База задаётся переменной `VULNMGR_DATABASE_URL` (см. `.env.example`).

## REST API

| Метод | Путь | Назначение |
|-------|------|-----------|
| POST | `/api/assets` | Добавить актив |
| GET | `/api/assets` | Список активов |
| POST | `/api/vulnerabilities/ingest` | Загрузить уязвимости (образец/NVD) |
| GET | `/api/vulnerabilities` | Список уязвимостей |
| POST | `/api/scan` | Сопоставить активы и уязвимости |
| GET | `/api/findings` | Находки по убыванию приоритета |
| PATCH | `/api/findings/{id}` | Изменить статус находки |

## Архитектура

```
vulnmgr/
├── config.py      — настройки (pydantic-settings)
├── db.py          — async-движок и сессии SQLAlchemy
├── models.py      — ORM: Vulnerability, Asset, Finding
├── schemas.py     — Pydantic-схемы API
├── enums.py       — Severity, Criticality, Environment, FindingStatus, Priority
├── nvd/           — клиент NVD, парсер ответа, встроенный образец CVE
├── services/      — сопоставление, приоритизация, загрузка/сканирование
├── repository.py  — слой доступа к данным
├── api/           — маршруты REST и дашборда
├── web/templates  — HTML-шаблон дашборда
├── app.py         — фабрика FastAPI-приложения
└── seed.py        — наполнение демо-данными
tests/             — модульные и интеграционные тесты (pytest-asyncio)
docs/              — пояснительная записка и иллюстрации
```

## Разработка и качество

```bash
pip install -r requirements-dev.txt
pytest --cov=vulnmgr --cov-report=term-missing   # тесты + покрытие (~90%)
ruff check vulnmgr                                # линтер
bandit -r vulnmgr -ll                             # SAST
pip-audit -r requirements.txt                     # аудит зависимостей (SCA)
```

CI (GitHub Actions) прогоняет линт, тесты с покрытием, SAST и аудит
зависимостей на Python 3.11 и 3.12.

## Ограничения

- Сопоставление выполняется на уровне «производитель + продукт»; диапазоны
  затронутых версий (CPE versionStart/End) не учитываются — направление
  развития.
- Встроенный образец CVE иллюстративный; для актуальных данных используйте
  загрузку из реального NVD (`use_sample=false`).
- Создание таблиц выполняется при старте (`init_models`); в комплекте есть
  Alembic для полноценных миграций.

## Лицензия

MIT.
