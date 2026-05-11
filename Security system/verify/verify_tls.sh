#!/bin/bash
# verify/verify_tls.sh
# Verifies TLS patch: only TLS 1.3 accepted by gateway.
# Requires openssl on PATH (available on Windows via Git Bash or WSL).
# Run from: "Security system/" directory.

set -e
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

GATEWAY_HOST="${GATEWAY_HOST:-localhost}"
GATEWAY_PORT="${GATEWAY_PORT:-443}"

echo -e "${CYAN}=== TLS VERIFICATION: TLS 1.3 Only ===${NC}"
echo -e "Target: ${GATEWAY_HOST}:${GATEWAY_PORT}\n"

PASS=0
FAIL=0

# ── Test TLS version acceptance ───────────────────────────────
# Each version flag is tested; expected outcome documented per version.
echo "Testing TLS version acceptance:"

declare -A TLS_EXPECTED
TLS_EXPECTED["ssl3"]="REJECTED"
TLS_EXPECTED["tls1"]="REJECTED"
TLS_EXPECTED["tls1_1"]="REJECTED"
TLS_EXPECTED["tls1_2"]="REJECTED"
TLS_EXPECTED["tls1_3"]="ACCEPTED"

for version in ssl3 tls1 tls1_1 tls1_2 tls1_3; do
    expected="${TLS_EXPECTED[$version]}"

    result=$(echo | timeout 5 openssl s_client \
        -"${version}" \
        -connect "${GATEWAY_HOST}:${GATEWAY_PORT}" \
        -servername "${GATEWAY_HOST}" \
        2>&1 | head -20 || true)

    if echo "$result" | grep -q "CONNECTED"; then
        actual="ACCEPTED"
    else
        actual="REJECTED"
    fi

    if [ "$actual" = "$expected" ]; then
        echo -e "  ${GREEN}✓ -${version}: ${actual} (expected ${expected})${NC}"
        PASS=$((PASS+1))
    else
        echo -e "  ${RED}✗ -${version}: ${actual} (expected ${expected}) FAIL${NC}"
        FAIL=$((FAIL+1))
    fi
done

# ── Test HSTS header ──────────────────────────────────────────
echo ""
echo "Testing security headers:"

hsts=$(curl -sk -D - \
    "https://${GATEWAY_HOST}:${GATEWAY_PORT}/health" \
    2>/dev/null | grep -i "strict-transport-security" || echo "")

if [ -n "$hsts" ]; then
    echo -e "  ${GREEN}✓ HSTS header present: $hsts${NC}"
    PASS=$((PASS+1))
else
    echo -e "  ${RED}✗ HSTS header missing${NC}"
    FAIL=$((FAIL+1))
fi

# ── Test server_tokens off ────────────────────────────────────
server_header=$(curl -sk -D - \
    "https://${GATEWAY_HOST}:${GATEWAY_PORT}/health" \
    2>/dev/null | grep -i "^server:" || echo "")

if echo "$server_header" | grep -qi "nginx/"; then
    echo -e "  ${RED}✗ Nginx version revealed in Server header: $server_header${NC}"
    FAIL=$((FAIL+1))
else
    echo -e "  ${GREEN}✓ Server version not revealed (server_tokens off)${NC}"
    PASS=$((PASS+1))
fi

# ── Test X-Content-Type-Options ───────────────────────────────
xcto=$(curl -sk -D - \
    "https://${GATEWAY_HOST}:${GATEWAY_PORT}/health" \
    2>/dev/null | grep -i "x-content-type-options" || echo "")

if [ -n "$xcto" ]; then
    echo -e "  ${GREEN}✓ X-Content-Type-Options present: $xcto${NC}"
    PASS=$((PASS+1))
else
    echo -e "  ${YELLOW}△ X-Content-Type-Options missing (check nginx config)${NC}"
    FAIL=$((FAIL+1))
fi

# ── Test nginx.conf has TLS 1.3 only (static verification) ────
echo ""
echo "Static config verification:"

if grep -q "ssl_protocols TLSv1.3;" ../gateway-api/nginx.conf 2>/dev/null || \
   grep -q "ssl_protocols TLSv1.3;" gateway-api/nginx.conf 2>/dev/null; then
    echo -e "  ${GREEN}✓ nginx.conf: ssl_protocols TLSv1.3 (static check)${NC}"
    PASS=$((PASS+1))
else
    echo -e "  ${YELLOW}△ nginx.conf not found at expected path${NC}"
fi

if grep -q "TLSv1.2" gateway-api/nginx.conf 2>/dev/null || \
   grep -q "TLSv1.2" ../gateway-api/nginx.conf 2>/dev/null; then
    echo -e "  ${RED}✗ nginx.conf still contains TLSv1.2${NC}"
    FAIL=$((FAIL+1))
else
    echo -e "  ${GREEN}✓ nginx.conf: TLSv1.2 absent (static check)${NC}"
    PASS=$((PASS+1))
fi

# ── Summary ───────────────────────────────────────────────────
echo ""
echo "══════════════════════════════════════════════════"
TOTAL=$((PASS+FAIL))
if [ $FAIL -eq 0 ]; then
    echo -e "${GREEN}RESULT: PASS ✓${NC}"
    echo -e "${GREEN}All $TOTAL TLS checks PASSED${NC}"
    echo -e "${GREEN}TLS WARN → PASS${NC}"
    echo -e "${GREEN}Score impact: +3 points${NC}"
    STATUS="PASS"
else
    echo -e "${RED}RESULT: FAIL ✗${NC}"
    echo -e "${RED}$FAIL/$TOTAL checks FAILED${NC}"
    STATUS="FAIL"
fi

cat > /tmp/tls_verify.json << EOF
{
  "check": "tls_configuration",
  "verification_timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "status": "$STATUS",
  "checks_passed": $PASS,
  "checks_failed": $FAIL,
  "checks_total": $TOTAL
}
EOF
echo "Result written to: /tmp/tls_verify.json"

[ $FAIL -eq 0 ]
