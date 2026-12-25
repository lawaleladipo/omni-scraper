# syntax=docker/dockerfile:1.7
# Omni-Scraper v1.0 — Hardened Multi-Stage Non-Root Container Build

FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

# Install dependencies before copying source for optimal layer cache hits
COPY requirements.txt ./
RUN pip wheel --wheel-dir /wheels -r requirements.txt

COPY setup.py README.md ./
COPY src ./src
RUN pip wheel --wheel-dir /wheels --no-deps .


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    OMNI_HOST=0.0.0.0 \
    OMNI_PORT=8000 \
    OMNI_DATABASE_PATH=/app/data/omni_scraper.db

RUN groupadd --gid 10001 omni && \
    useradd --uid 10001 --gid omni --shell /usr/sbin/nologin --create-home omni

WORKDIR /app

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels /wheels/*.whl && \
    rm -rf /wheels

COPY --chown=omni:omni config ./config
RUN mkdir -p /app/data && chown -R omni:omni /app/data

USER omni

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3).read()"]

# JSON exec form ensures PID 1 receives SIGTERM directly for zero-dropped-request graceful drain
CMD ["uvicorn", "omni_scraper.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--timeout-graceful-shutdown", "10"]
