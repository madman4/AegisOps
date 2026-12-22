FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple \
    PIP_DEFAULT_TIMEOUT=120 \
    PIP_RETRIES=5

WORKDIR /app
RUN pip install --no-cache-dir \
    "fastapi>=0.115,<1" \
    "uvicorn[standard]>=0.34,<1" \
    "pydantic-settings>=2.7,<3" \
    "sqlalchemy[asyncio]>=2.0,<3" \
    "asyncpg>=0.30,<1" \
    "redis>=6.1,<7" \
    "celery[redis]>=5.4,<6" \
    "httpx>=0.28,<1" \
    "sse-starlette>=2.2,<3"

COPY pyproject.toml ./
COPY src ./src

EXPOSE 8000
CMD ["uvicorn", "secops_soar.main:app", "--host", "0.0.0.0", "--port", "8000"]
