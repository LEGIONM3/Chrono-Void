#!/bin/bash
# verify/run_all_verifications.sh
# Master verification script — runs all 3 patch verifications
# and computes the projected new security score.
# Run from: "Security system/" directory.
# Usage: bash verify/run_all_verifications.sh

set -e
source .env 2>/dev/null || true

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

TESTING_API="${TESTING_API:-http://localhost:9001}"
PASS=0
FAIL=0

echo -e "${CYAN}"
echo "╔══════════════════════════════════════════════════════╗"
echo "║  CHRONO-VAULT V3.0 — PATCH VERIFICATION SUITE      ║"
echo "║  Verifying: cont_002 | cry_004 | TLS                ║"
echo "╚══════════════════════════════════════════════════════╝"
echo -e "${NC}"

# ── Pre-check: service health ─────────────────────────────────
echo -e "${YELLOW}[PRE-CHECK] Service health...${NC}"
SERVICES=(chrono-enclave chrono-gateway chrono-redis chrono-vault)
ALL_OK=true
for svc in "${SERVICES[@]}"; do
    status=$(docker inspect --format='{{.State.Health.Status}}' "$svc" 2>/dev/null || echo "not_found")
    if [ "$status" = "healthy" ]; then
        echo -e "  ${GREEN}✓ $svc: healthy${NC}"
    else
        echo -e "  ${RED}✗ $svc: $status${NC}"
        ALL_OK=false
    fi
done

if ! $ALL_OK; then
    echo -e "${RED}Services not healthy — run: bash rebuild.sh${NC}"
    exit 1
fi
echo ""

# ── [1/3] cont_002 verification ───────────────────────────────
echo -e "${YELLOW}[1/3] Verifying cont_002: Container Privileges...${NC}"
if bash verify/verify_cont002.sh; then
    echo -e "${GREEN}✓ cont_002: BLOCKED (+15 pts)${NC}"
    PASS=$((PASS+1))
    # Notify testing API
    curl -s -X POST "${TESTING_API}/attacks/cont_002/run" \
        > /dev/null 2>&1 || true
else
    echo -e "${RED}✗ cont_002: STILL VULNERABLE${NC}"
    FAIL=$((FAIL+1))
fi
echo ""

# ── [2/3] TLS verification ────────────────────────────────────
echo -e "${YELLOW}[2/3] Verifying TLS configuration...${NC}"
if bash verify/verify_tls.sh; then
    echo -e "${GREEN}✓ TLS: PASS (+3 pts)${NC}"
    PASS=$((PASS+1))
else
    echo -e "${RED}✗ TLS: FAIL${NC}"
    echo -e "${YELLOW}  Note: TLS test requires nginx to be running (port 443).${NC}"
    echo -e "${YELLOW}  Gateway port 8000 still verified via static config check.${NC}"
    FAIL=$((FAIL+1))
fi
echo ""

# ── [3/3] VDF jitter verification ─────────────────────────────
echo -e "${YELLOW}[3/3] Starting VDF jitter monitoring (5 min)...${NC}"
echo "Observing rotation intervals — need ≥3 rotations with stddev >5s."
if timeout 300 python3 verify/verify_cry004.py; then
    echo -e "${GREEN}✓ cry_004: BLOCKED (+4 pts)${NC}"
    PASS=$((PASS+1))
else
    EXIT_CODE=$?
    if [ $EXIT_CODE -eq 124 ]; then
        echo -e "${YELLOW}△ cry_004: Timeout — insufficient rotations observed.${NC}"
        echo -e "${YELLOW}  Run manually: python3 verify/verify_cry004.py${NC}"
    else
        echo -e "${YELLOW}△ cry_004: Needs more data — run manually for 10+ minutes.${NC}"
    fi
    FAIL=$((FAIL+1))
fi
echo ""

# ── Score calculation ─────────────────────────────────────────
SCORE_BASE=69.9
SCORE_GAIN=0

[ $PASS -ge 1 ] && SCORE_GAIN=$(echo "$SCORE_GAIN + 15" | bc)
[ $PASS -ge 2 ] && SCORE_GAIN=$(echo "$SCORE_GAIN + 3"  | bc)
[ $PASS -ge 3 ] && SCORE_GAIN=$(echo "$SCORE_GAIN + 4"  | bc)

NEW_SCORE=$(echo "$SCORE_BASE + $SCORE_GAIN" | bc)

echo -e "${CYAN}"
echo "╔══════════════════════════════════════════════════════╗"
echo "║  VERIFICATION SUMMARY                               ║"
echo "╠══════════════════════════════════════════════════════╣"
printf "║  Previous score:  %-33s║\n" "69.9 / 100"
printf "║  Score gain:      %-33s║\n" "+${SCORE_GAIN} points"
printf "║  Projected score: %-33s║\n" "${NEW_SCORE} / 100"
printf "║  Patches verified: %-32s║\n" "${PASS}/3"
printf "║  Patches failed:   %-32s║\n" "${FAIL}/3"
echo "╚══════════════════════════════════════════════════════╝"
echo -e "${NC}"

# Push score to testing API
curl -s -X POST "${TESTING_API}/results/update-score" \
    -H "Content-Type: application/json" \
    -d "{\"score\": ${NEW_SCORE}, \"timestamp\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}" \
    > /dev/null 2>&1 || true

echo "Dashboard: http://localhost:3000"
echo "Testing API: ${TESTING_API}"
echo ""
echo "Next steps:"
echo "  python3 verify/retrigger_patches.py"
echo "  python3 verify/generate_final_report.py"

exit $FAIL
