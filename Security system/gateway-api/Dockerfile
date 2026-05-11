# ============================================================
# gateway-api/Dockerfile
# Multi-stage Python build: dependency installer → slim runtime
#
# PATCH: nginx installed for TLS termination.
#        Self-signed cert generated at build time (replace with
#        a CA-signed cert in production via secrets/certs/).
#        nginx.conf (TLS 1.3 only) copied and validated.
# ============================================================

# ── Stage 1: Dependency installer ────────────────────────────
FROM python:3.12-slim AS deps

WORKDIR /install

# Install build tools for packages that compile C extensions
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install/packages -r requirements.txt

# ── Stage 2: Runtime ─────────────────────────────────────────
FROM python:3.12-slim AS runtime

# Install curl (HEALTHCHECK), nginx (TLS termination), openssl (self-signed cert)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    nginx \
    openssl \
    && rm -rf /var/lib/apt/lists/*

# ── Generate self-signed certificate for development ─────────
# In production: replace with a CA-signed cert mounted via secrets
RUN openssl req -x509 -newkey rsa:4096 \
    -keyout /etc/ssl/private/chrono-vault.key \
    -out /etc/ssl/certs/chrono-vault.crt \
    -days 365 -nodes \
    -subj "/CN=chrono-vault/O=ChronoVault/C=US"

# ── Create non-root user ──────────────────────────────────────
RUN useradd -u 1000 -m -s /sbin/nologin chrono

# ── Copy installed packages from deps stage ───────────────────
COPY --from=deps /install/packages /usr/local

# ── Copy application source ───────────────────────────────────
WORKDIR /app
COPY --chown=chrono:chrono . .

# ── PATCH: Install patched nginx config (TLS 1.3 only) ───────
COPY nginx.conf /etc/nginx/sites-available/chrono-vault
RUN ln -sf /etc/nginx/sites-available/chrono-vault \
           /etc/nginx/sites-enabled/chrono-vault \
    && rm -f /etc/nginx/sites-enabled/default \
    # Validate nginx config at build time — fails build if config is invalid
    && nginx -t

EXPOSE 8000 443

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -sf http://localhost:8000/health || exit 1

# Start nginx (TLS front-end) then uvicorn (app backend on 127.0.0.1:8000)
CMD ["sh", "-c", "nginx && uvicorn main:app --host 127.0.0.1 --port 8000 --workers 4"]
