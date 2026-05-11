# ============================================================
# ai-pipeline/Dockerfile
# Multi-stage Python build for the AI pipeline service
# ============================================================

FROM python:3.12-slim AS deps

WORKDIR /install
RUN apt-get update && apt-get install -y --no-install-recommends gcc libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install/packages -r requirements.txt

# ── Runtime ───────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -u 1000 -m -s /sbin/nologin chrono

COPY --from=deps /install/packages /usr/local

WORKDIR /app
COPY --chown=chrono:chrono . .

# Sandbox directory for executor write operations
RUN mkdir -p /app/sandbox && chown chrono:chrono /app/sandbox

USER chrono

EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8001/health || exit 1

CMD ["uvicorn", "pipeline:app", "--host", "0.0.0.0", "--port", "8001", "--workers", "1"]
