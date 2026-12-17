# syntax=docker/dockerfile:1

FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

COPY pyproject.toml uv.lock ./
COPY packages ./packages

RUN uv sync --frozen --no-dev --all-packages


FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    WATTLE_DATA_DIR="/data" \
    WATTLE_HOST="0.0.0.0" \
    WATTLE_PORT="8000"

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 wattle \
    && useradd --uid 10001 --gid wattle --shell /bin/sh --create-home wattle \
    && mkdir -p /app /data \
    && chown -R wattle:wattle /app /data

WORKDIR /app
COPY --from=builder --chown=wattle:wattle /app/.venv /app/.venv
COPY --from=builder --chown=wattle:wattle /app/packages /app/packages

USER wattle

EXPOSE 8000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["wattle-ward", "healthcheck", "--url", "http://127.0.0.1:8000/healthz"]

ENTRYPOINT ["wattle-ward"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
