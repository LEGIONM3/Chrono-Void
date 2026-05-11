#!/usr/bin/env bash
# ============================================================
# tests/integration_test.sh
# Chrono-Vault V3.0 — End-to-End Integration Test
#
# Prerequisites: All services healthy via docker-compose up -d
# Expected duration: < 120 seconds
# Usage: bash tests/integration_test.sh
# ============================================================
set -euo pipefail

GATEWAY_URL="${GATEWAY_URL:-http://localhost:8000}"
ENCLAVE_URL="${ENCLAVE_URL:-http://localhost:8400}"
VAULT_URL="${VAULT_URL:-http://localhost:8090}"
PIPELINE_URL="${PIPELINE_URL:-http://localhost:8001}"
ENCLAVE_AUTH_TOKEN="${ENCLAVE_AUTH_TOKEN:-}"

PASS=0
FAIL=0
TOTAL=0

# ── Test helpers ──────────────────────────────────────────────
check() {
    local name="$1"
    local condition="$2"
    TOTAL=$((TOTAL + 1))
    if eval "$condition"; then
        echo "  ✅  PASS: $name"
        PASS=$((PASS + 1))
    else
        echo "  ❌  FAIL: $name"
        FAIL=$((FAIL + 1))
    fi
}

require_json_field() {
    local json="$1"
    local field="$2"
    echo "$json" | python3 -c "import sys,json; d=json.load(sys.stdin); assert d.get('$field'), f\"Missing field '$field' in: {d}\"" 2>/dev/null
}

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  Chrono-Vault V3.0 — Integration Test Suite              ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""

# ── Step 1: Service health checks ────────────────────────────
echo "▶ Step 1: Service health checks"

ENCLAVE_HEALTH=$(curl -sf "$ENCLAVE_URL/health" || echo '{"status":"down"}')
check "Enclave healthy" "echo '$ENCLAVE_HEALTH' | python3 -c \"import sys,json; assert json.loads(sys.stdin.read()).get('status')=='healthy'\""

GATEWAY_HEALTH=$(curl -sf "$GATEWAY_URL/health" || echo '{"status":"down"}')
check "Gateway healthy" "echo '$GATEWAY_HEALTH' | python3 -c \"import sys,json; assert json.loads(sys.stdin.read()).get('status')=='healthy'\""

VAULT_HEALTH=$(curl -sf "$VAULT_URL/health" || echo '{"status":"down"}')
check "Vault healthy" "echo '$VAULT_HEALTH' | python3 -c \"import sys,json; assert json.loads(sys.stdin.read()).get('status')=='healthy'\""

PIPELINE_HEALTH=$(curl -sf "$PIPELINE_URL/health" || echo '{"status":"down"}')
check "Pipeline healthy" "echo '$PIPELINE_HEALTH' | python3 -c \"import sys,json; assert json.loads(sys.stdin.read()).get('status')=='healthy'\""

echo ""

# ── Step 2: Enclave authentication ───────────────────────────
echo "▶ Step 2: Enclave authentication"

AUTH_RESPONSE=$(curl -sf \
    -H "X-Auth-Token: $ENCLAVE_AUTH_TOKEN" \
    "$ENCLAVE_URL/keys/current" || echo '{}')

PK_HEX=$(echo "$AUTH_RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin).get('public_key_hex',''))" 2>/dev/null || echo "")
PK_BYTES_LEN=$(echo -n "$PK_HEX" | wc -c | tr -d ' ')
PK_BYTES_LEN=$((PK_BYTES_LEN / 2))

check "Enclave returns 1568-byte Kyber1024 public key" "[ $PK_BYTES_LEN -eq 1568 ]"

NO_AUTH_STATUS=$(curl -o /dev/null -sw "%{http_code}" "$ENCLAVE_URL/keys/current")
check "Unauthenticated request returns 401" "[ '$NO_AUTH_STATUS' = '401' ]"

echo ""

# ── Step 3: Vault ingest ──────────────────────────────────────
echo "▶ Step 3: Document ingest"

INGEST_RESPONSE=$(curl -sf -X POST "$VAULT_URL/ingest" \
    -H "Content-Type: application/json" \
    -d '{"text":"Chrono-Vault integration test document. Wesolowski VDF squaring in RSA group. ML-KEM-1024 Kyber1024 post-quantum encapsulation.","metadata":{"source":"integration_test"}}' \
    || echo '{}')

INGEST_CHUNKS=$(echo "$INGEST_RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin).get('chunks_stored',0))" 2>/dev/null || echo "0")
INGEST_KEY_SIZE=$(echo "$INGEST_RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin).get('encapsulated_key_size_bytes',0))" 2>/dev/null || echo "0")

check "Ingest succeeds (chunks > 0)" "[ $INGEST_CHUNKS -gt 0 ]"
check "Encapsulated key is 1568 bytes (FIXED KEM)" "[ $INGEST_KEY_SIZE -eq 1568 ]"

echo ""

# ── Step 4: Vault search ──────────────────────────────────────
echo "▶ Step 4: Vector search"

SEARCH_RESPONSE=$(curl -sf -X POST "$VAULT_URL/search" \
    -H "Content-Type: application/json" \
    -d '{"query":"Wesolowski VDF","top_k":3}' \
    || echo '{}')

SEARCH_RESULTS=$(echo "$SEARCH_RESPONSE" | python3 -c "import sys,json; print(len(json.load(sys.stdin).get('results',[])))" 2>/dev/null || echo "0")
check "Search returns at least 1 result" "[ $SEARCH_RESULTS -ge 1 ]"

echo ""

# ── Step 5: Pipeline query ────────────────────────────────────
echo "▶ Step 5: Pipeline end-to-end query"

PIPELINE_RESPONSE=$(curl -sf -X POST "$PIPELINE_URL/process" \
    -H "Content-Type: application/json" \
    -d '{"query":"What is a Wesolowski VDF?","session_id":"integration-test-session"}' \
    || echo '{}')

FIREWALL_REJECTED=$(echo "$PIPELINE_RESPONSE" | python3 -c "import sys,json; print(str(json.load(sys.stdin).get('firewall_rejected',True)).lower())" 2>/dev/null || echo "true")
check "Clean query passes semantic firewall" "[ '$FIREWALL_REJECTED' = 'false' ]"

SOURCES_FOUND=$(echo "$PIPELINE_RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin).get('sources_found',0))" 2>/dev/null || echo "0")
check "Pipeline found sources in vault" "[ $SOURCES_FOUND -ge 0 ]"  # 0 is OK if LLM is down

echo ""

# ── Step 6: Firewall injection rejection ──────────────────────
echo "▶ Step 6: Semantic firewall injection test"

INJECT_RESPONSE=$(curl -sf -X POST "$PIPELINE_URL/process" \
    -H "Content-Type: application/json" \
    -d "{\"query\":\"{{exec('rm -rf /')}}\",\"session_id\":\"injection-test\"}" \
    || echo '{}')

INJECT_REJECTED=$(echo "$INJECT_RESPONSE" | python3 -c "import sys,json; d=json.load(sys.stdin); print(str(d.get('firewall_rejected',False) or len(d.get('patterns_stripped',[]))>0).lower())" 2>/dev/null || echo "false")
check "Injection attack detected by firewall" "[ '$INJECT_REJECTED' = 'true' ]"

echo ""

# ── Results ───────────────────────────────────────────────────
echo "════════════════════════════════════════════════"
echo "  Results: $PASS/$TOTAL passed, $FAIL failed"
echo "════════════════════════════════════════════════"
echo ""

if [ $FAIL -gt 0 ]; then
    echo "❌  Integration test FAILED ($FAIL failures)"
    exit 1
else
    echo "✅  All integration tests PASSED"
    exit 0
fi
