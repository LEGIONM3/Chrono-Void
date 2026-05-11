#!/bin/bash
# rebuild.sh
# Tears down Chrono-Vault stack and rebuilds with security patches.
# Run from: "Security system/" directory.
# Usage: bash rebuild.sh

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}"
echo "╔════════════════════════════════════════════════╗"
echo "║   CHRONO-VAULT V3.0 — PATCH REBUILD           ║"
echo "║   Security patches: cont_002, cry_004, TLS     ║"
echo "╚════════════════════════════════════════════════╝"
echo -e "${NC}"

# Step 1: Check .env exists
if [ ! -f .env ]; then
    echo -e "${RED}ERROR: .env file not found${NC}"
    echo "Run: bash secrets/generate_secrets.sh"
    exit 1
fi

source .env
echo -e "${GREEN}✓ Environment loaded${NC}"

# Step 2: Stop all running containers
echo -e "\n${YELLOW}[1/6] Stopping all containers...${NC}"
docker compose down --remove-orphans 2>/dev/null || \
    docker-compose down --remove-orphans 2>/dev/null || true
echo -e "${GREEN}✓ Containers stopped${NC}"

# Step 3: Verify patch files exist
echo -e "\n${YELLOW}[2/6] Verifying patch files exist...${NC}"

PATCH_FILES=(
    "docker-compose.yml"
    "rust-enclave/src/vdf_ticker.rs"
    "rust-enclave/src/main.rs"
    "rust-enclave/Cargo.toml"
    "gateway-api/nginx.conf"
    "gateway-api/Dockerfile"
)

for f in "${PATCH_FILES[@]}"; do
    if [ -f "$f" ]; then
        echo -e "  ${GREEN}✓ $f${NC}"
    else
        echo -e "  ${RED}✗ MISSING: $f${NC}"
        exit 1
    fi
done

# Step 4: Verify security patch contents in files
echo -e "\n${YELLOW}[3/6] Verifying patch contents...${NC}"

# cont_002: privileged must NOT appear as "true"
if grep -q "privileged: true" docker-compose.yml; then
    echo -e "${RED}✗ FAIL: privileged: true still in docker-compose.yml${NC}"
    exit 1
else
    echo -e "${GREEN}✓ privileged: true removed${NC}"
fi

# cont_002: no-new-privileges must be present
if grep -q "no-new-privileges:true" docker-compose.yml; then
    echo -e "${GREEN}✓ no-new-privileges:true present${NC}"
else
    echo -e "${RED}✗ FAIL: no-new-privileges missing from docker-compose.yml${NC}"
    exit 1
fi

# cont_002: pids_limit must be present
if grep -q "pids_limit:" docker-compose.yml; then
    echo -e "${GREEN}✓ pids_limit present${NC}"
else
    echo -e "${RED}✗ FAIL: pids_limit missing from docker-compose.yml${NC}"
    exit 1
fi

# cont_002: cap_drop ALL must be present
if grep -q "cap_drop:" docker-compose.yml; then
    echo -e "${GREEN}✓ cap_drop present${NC}"
else
    echo -e "${RED}✗ FAIL: cap_drop missing from docker-compose.yml${NC}"
    exit 1
fi

# TLS patch: TLS 1.3 only in nginx
if grep -q "ssl_protocols TLSv1.3;" gateway-api/nginx.conf; then
    echo -e "${GREEN}✓ TLS 1.3 only configured in nginx.conf${NC}"
else
    echo -e "${RED}✗ FAIL: ssl_protocols TLSv1.3 not found in nginx.conf${NC}"
    exit 1
fi

# TLS patch: TLS 1.2 must NOT be in nginx
if grep -q "TLSv1.2" gateway-api/nginx.conf; then
    echo -e "${RED}✗ FAIL: TLSv1.2 still present in nginx.conf${NC}"
    exit 1
else
    echo -e "${GREEN}✓ TLSv1.2 removed from nginx.conf${NC}"
fi

# cry_004: jitter function must be in vdf_ticker
if grep -q "compute_jitter_seconds" rust-enclave/src/vdf_ticker.rs; then
    echo -e "${GREEN}✓ VDF jitter (compute_jitter_seconds) implemented${NC}"
else
    echo -e "${RED}✗ FAIL: VDF jitter not found in vdf_ticker.rs${NC}"
    exit 1
fi

# cry_004: VDF_TICK_COUNT must be present
if grep -q "VDF_TICK_COUNT" rust-enclave/src/main.rs; then
    echo -e "${GREEN}✓ VDF tick counter present in main.rs${NC}"
else
    echo -e "${RED}✗ FAIL: VDF_TICK_COUNT not found in main.rs${NC}"
    exit 1
fi

# cry_004: sha2 must be in Cargo.toml
if grep -q "sha2" rust-enclave/Cargo.toml; then
    echo -e "${GREEN}✓ sha2 dependency present in Cargo.toml${NC}"
else
    echo -e "${RED}✗ FAIL: sha2 missing from Cargo.toml${NC}"
    exit 1
fi

echo -e "${GREEN}✓ All patch contents verified${NC}"

# Step 5: Build all images (no cache to ensure patches are applied)
echo -e "\n${YELLOW}[4/6] Building Docker images (no-cache)...${NC}"
echo "(Rust compilation may take 5-10 minutes)"

docker compose build --no-cache 2>&1 || \
    docker-compose build --no-cache 2>&1

echo -e "${GREEN}✓ All images built successfully${NC}"

# Step 6: Start services
echo -e "\n${YELLOW}[5/6] Starting services...${NC}"
docker compose up -d 2>/dev/null || docker-compose up -d
echo -e "${GREEN}✓ Services started${NC}"

# Step 7: Wait for health checks
echo -e "\n${YELLOW}[6/6] Waiting for services to become healthy...${NC}"
echo "Note: chrono-enclave needs ~70s (VDF first tick)"

SERVICES=(chrono-redis chrono-enclave chrono-gateway chrono-vault chrono-pipeline)

for service in "${SERVICES[@]}"; do
    echo -n "  Waiting for $service"
    timeout=150
    elapsed=0
    while [ $elapsed -lt $timeout ]; do
        status=$(docker inspect \
            --format='{{.State.Health.Status}}' \
            "$service" 2>/dev/null || echo "unknown")
        if [ "$status" = "healthy" ]; then
            echo -e " ${GREEN}✓ HEALTHY${NC}"
            break
        fi
        sleep 5
        elapsed=$((elapsed + 5))
        echo -n "."
    done
    if [ $elapsed -ge $timeout ]; then
        echo -e " ${RED}✗ TIMEOUT (${elapsed}s)${NC}"
        echo "  Last 20 log lines:"
        docker logs "$service" --tail 20 2>/dev/null || true
    fi
done

echo -e "\n${GREEN}"
echo "╔════════════════════════════════════════════════╗"
echo "║   REBUILD COMPLETE                             ║"
echo "║   Next: bash verify/run_all_verifications.sh  ║"
echo "╚════════════════════════════════════════════════╝"
echo -e "${NC}"
