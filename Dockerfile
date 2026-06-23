# Образ платформы управления уязвимостями vulnmgr.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml README.md ./
COPY vulnmgr ./vulnmgr
RUN pip install --no-cache-dir .

RUN useradd --create-home appuser
USER appuser

EXPOSE 8000
# Запуск веб-сервера; хост 0.0.0.0 для доступности из контейнера.
CMD ["uvicorn", "vulnmgr.app:app", "--host", "0.0.0.0", "--port", "8000"]
