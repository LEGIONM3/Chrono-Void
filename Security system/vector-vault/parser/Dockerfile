# ============================================================
# vector-vault/parser/Dockerfile
# Maximum security isolation for document parsing
#
# Security properties:
#   - Alpine base (minimal attack surface)
#   - network_mode: none (set in docker-compose)
#   - read_only filesystem (set in docker-compose)
#   - no-new-privileges (set in docker-compose)
#   - ALL capabilities dropped (set in docker-compose)
#   - pids_limit: 50 (set in docker-compose)
#   - Only writes to /app/exchange (tmpfs named volume)
# ============================================================

FROM python:3.12-alpine AS deps

WORKDIR /install
RUN apk add --no-cache gcc musl-dev libffi-dev

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install/packages -r requirements.txt

# ── Runtime ───────────────────────────────────────────────────
FROM python:3.12-alpine AS runtime

# No curl in parser — no network access anyway
# Minimal utilities only
RUN apk add --no-cache libffi

# Create non-root user
RUN adduser -u 1000 -D -H -s /sbin/nologin chrono

COPY --from=deps /install/packages /usr/local

WORKDIR /app
COPY --chown=chrono:chrono parser_service.py .

# Exchange directory for IPC via named volume
RUN mkdir -p /app/exchange && chown chrono:chrono /app/exchange

USER chrono

# No EXPOSE — no network access (network_mode: none in compose)
# No HEALTHCHECK — no network access to probe

CMD ["python", "parser_service.py"]
