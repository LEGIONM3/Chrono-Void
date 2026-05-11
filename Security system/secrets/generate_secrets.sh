#!/usr/bin/env bash
# ============================================================
# Chrono-Vault V3.0 — Secrets Generation Script
# Generates cryptographically secure secrets for all services
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
ENV_FILE="$PROJECT_ROOT/.env"

echo "╔══════════════════════════════════════════════╗"
echo "║  Chrono-Vault V3.0 — Secret Generator        ║"
echo "╚══════════════════════════════════════════════╝"
echo ""

# ── Check dependencies ───────────────────────────────────────
if ! command -v openssl &>/dev/null; then
    echo "❌  openssl not found. Install it and retry."
    exit 1
fi

# ── Generate secrets ─────────────────────────────────────────
echo "🔐  Generating REDIS_PASSWORD (256-bit)..."
REDIS_PASSWORD=$(openssl rand -hex 32)

echo "🔐  Generating ENCLAVE_AUTH_TOKEN (256-bit)..."
ENCLAVE_AUTH_TOKEN=$(openssl rand -hex 32)

# ── Write .env ───────────────────────────────────────────────
cat > "$ENV_FILE" <<EOF
# Chrono-Vault V3.0 — Generated Secrets
# Generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# DO NOT commit this file to version control.

REDIS_PASSWORD=${REDIS_PASSWORD}
ENCLAVE_AUTH_TOKEN=${ENCLAVE_AUTH_TOKEN}
LLM_ENDPOINT=http://host.docker.internal:8080
LOG_LEVEL=INFO
EOF

chmod 600 "$ENV_FILE"

echo ""
echo "✅  Secrets written to: $ENV_FILE"
echo "🔒  File permissions set to 600 (owner read/write only)"
echo ""
echo "⚠️   IMPORTANT: Keep .env secure and NEVER commit to Git."
echo "     Add .env to your .gitignore immediately:"
echo "     echo '.env' >> .gitignore"
echo ""
echo "▶   To start Chrono-Vault:"
echo "     docker-compose build && docker-compose up -d"
