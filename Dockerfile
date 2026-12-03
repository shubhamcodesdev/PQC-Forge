# syntax=docker/dockerfile:1

FROM python:3.15-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install build metadata and package sources first for layer caching.
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN python -m pip install --upgrade pip \
    && python -m pip install . \
    && useradd --create-home --uid 10001 forge \
    && mkdir -p /workspace /data \
    && chown -R forge:forge /workspace /data

USER forge

ENV PQC_FORGE_CONFIG=/data/pqc-forge.toml

WORKDIR /workspace

ENTRYPOINT ["pqc-forge"]
CMD ["--help"]
