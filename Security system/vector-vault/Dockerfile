# ============================================================
# vector-vault/Dockerfile
# Multi-stage build for the encrypted ChromaDB vault service
# ============================================================

FROM python:3.12-slim AS deps

WORKDIR /install
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    g++ \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install/packages -r requirements.txt

# ── Runtime ───────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libssl3 \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -u 1000 -m -s /sbin/nologin chrono

COPY --from=deps /install/packages /usr/local

WORKDIR /app
COPY --chown=chrono:chrono . .

# ChromaDB persistent data and audit log directories
RUN mkdir -p /app/data /var/log/chrono-vault /app/parser-exchange && \
    chown -R chrono:chrono /app/data /var/log/chrono-vault /app/parser-exchange

USER chrono

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8090/health || exit 1

CMD ["uvicorn", "vault:app", "--host", "0.0.0.0", "--port", "8090", "--workers", "1"]
