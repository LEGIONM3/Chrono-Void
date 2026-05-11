# Chrono-Vault V3.0 — Docker Setup Guide

## Prerequisites

| Requirement | Minimum Version |
|---|---|
| Docker Engine | 24.0+ |
| Docker Compose | 2.20+ |
| OpenSSL (for secrets gen) | 1.1+ |
| Available RAM | 6 GB |
| Available Disk | 10 GB |

## Quick Start

```bash
# 1. Generate all secrets (Redis password + Enclave token)
bash secrets/generate_secrets.sh

# 2. Build all Docker images
docker-compose build

# 3. Start all services (detached)
docker-compose up -d

# 4. Verify all services are healthy
docker-compose ps

# 5. Run integration tests
bash tests/integration_test.sh
```

## Step-by-Step Setup

### Step 1 — Generate Secrets

```bash
bash secrets/generate_secrets.sh
```

This creates `.env` with:
- `REDIS_PASSWORD` — 256-bit hex token for Redis authentication
- `ENCLAVE_AUTH_TOKEN` — 256-bit hex token for enclave API authentication

> ⚠️ Never commit `.env` to version control. Add it to `.gitignore` immediately.

### Step 2 — Configure LLM Endpoint

Edit `.env` and set your local LLM backend URL:

```bash
# For LM Studio on Windows/Mac host:
LLM_ENDPOINT=http://host.docker.internal:8080

# For vLLM on Linux host (replace with your host IP):
LLM_ENDPOINT=http://192.168.1.100:8080
```

### Step 3 — Build Images

```bash
# Build all services (first build takes 5-15 min due to liboqs compilation)
docker-compose build

# Or build a single service
docker-compose build chrono-enclave
```

> Note: The `chrono-enclave` build compiles liboqs from source which takes 3-8 minutes.

### Step 4 — Start Services

```bash
# Start all services
docker-compose up -d

# Watch startup logs
docker-compose logs -f

# Watch specific service
docker-compose logs -f chrono-enclave
```

Expected startup sequence:
1. `chrono-redis` starts first (no dependencies)
2. `chrono-enclave` starts and runs VDF computation (~5 seconds)
3. `chrono-gateway` starts after enclave and Redis are healthy
4. `chrono-vault` starts after enclave is healthy
5. `chrono-pipeline` starts after vault is healthy
6. `chrono-parser` starts last (isolated, no dependencies)

### Step 5 — Verify Health

```bash
docker-compose ps

# All services should show "healthy" status
# Expected output:
# NAME              SERVICE           STATUS           PORTS
# chrono-enclave    chrono-enclave    running (healthy) 0.0.0.0:8400->8400/tcp
# chrono-gateway    chrono-gateway    running (healthy) 0.0.0.0:8000->8000/tcp
# chrono-pipeline   chrono-pipeline   running (healthy) 0.0.0.0:8001->8001/tcp
# chrono-redis      chrono-redis      running (healthy)
# chrono-vault      chrono-vault      running (healthy) 0.0.0.0:8090->8090/tcp
```

### Step 6 — Test the System

```bash
# Integration test
bash tests/integration_test.sh

# Unit tests (in test container)
docker-compose run --rm test-runner pytest tests/ -v

# Manual API test
curl http://localhost:8000/health
curl http://localhost:8400/health
curl http://localhost:8090/health
```

## Service Endpoints

| Service | Port | Purpose |
|---|---|---|
| chrono-gateway | 8000 | WebSocket ingress + REST proxy |
| chrono-enclave | 8400 | ML-KEM public key API |
| chrono-vault | 8090 | Encrypted vector store |
| chrono-pipeline | 8001 | AI pipeline (internal) |
| chrono-redis | 6379 | Session store (internal only) |

## Rebuilding After Code Changes

```bash
# Rebuild a specific service and restart it
docker-compose build chrono-gateway && docker-compose up -d chrono-gateway

# Rebuild everything from scratch
docker-compose down && docker-compose build --no-cache && docker-compose up -d
```

## Troubleshooting

### chrono-enclave fails to start

**Symptom**: Build fails during liboqs compilation  
**Fix**: Ensure Docker has at least 4 GB RAM allocated (Docker Desktop → Resources)

### chrono-gateway is unhealthy

**Symptom**: `docker-compose ps` shows `chrono-gateway` as unhealthy  
**Cause**: Usually Redis authentication failure  
**Fix**:
```bash
# Verify .env has correct passwords
cat .env

# Check gateway logs for Redis error
docker-compose logs chrono-gateway | grep -i redis

# Restart after fixing .env
docker-compose up -d chrono-gateway
```

### VDF computation timeout

**Symptom**: `chrono-enclave` takes >30s to become healthy  
**Cause**: VDF computation is intentionally slow (~5s per rotation)  
**Fix**: The `start_period: 15s` in the healthcheck accounts for this. Wait 20 seconds after startup.

### Parser not processing files

**Symptom**: Documents submitted to vault not appearing in parser output  
**Fix**: The parser uses volume-based IPC. Check the exchange volume:
```bash
docker run --rm -v chrono_parser-exchange:/exchange alpine ls -la /exchange/input/ /exchange/output/
```
