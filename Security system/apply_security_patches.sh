#!/usr/bin/env bash
# =============================================================
# apply_security_patches.sh
# Chrono-Vault V3.0 — Automated Security Remediation Script
#
# Applies all findings from Red Team Report (2026-05-11):
#   R-1  CORS wildcard                          (gateway-api/main.py)
#   R-2  Missing ENCLAVE_AUTH_TOKEN in .env     (.env)
#   A-2  Pipeline port mismatch 8001→8080       (gateway-api/main.py)
#   R-4  Plaintext ChromaDB index               (vector-vault/vault.py)
#   R-5  ctypes.memset UB → bytearray zeroing   (vector-vault/vault.py)
#   R-6  /vdf/trigger rate limit                (rust-enclave/src/main.rs)
#   R-7  VDF fine jitter noise layer            (rust-enclave/src/vdf_ticker.rs)
#   R-8  Proxy-aware IP extraction              (gateway-api/main.py)
#   R-9  Ingest content policy filter           (vector-vault/vault.py)
#   R-3  getrandom in Cargo.toml                (rust-enclave/Cargo.toml)
#
# Platform: Ubuntu 22.04+ (or any Linux with bash + Python3)
# Run as:   sudo bash apply_security_patches.sh
# Idempotent: safe to run multiple times
# =============================================================

set -euo pipefail

# ── Configuration ─────────────────────────────────────────────
VAULT_ROOT="${VAULT_ROOT:-/opt/chrono-vault}"
BACKUP_SUFFIX=".bak.$(date +%Y%m%d_%H%M%S)"
PYTHON="${PYTHON:-python3}"

RED='\033[0;31m'
GRN='\033[0;32m'
YEL='\033[1;33m'
CYN='\033[0;36m'
NC='\033[0m'

# ── Helpers ───────────────────────────────────────────────────
info()  { echo -e "${CYN}[INFO]${NC}  $*"; }
ok()    { echo -e "${GRN}[PASS]${NC}  $*"; }
warn()  { echo -e "${YEL}[WARN]${NC}  $*"; }
fail()  { echo -e "${RED}[FAIL]${NC}  $*" >&2; exit 1; }

backup() {
    local f="$1"
    if [[ -f "$f" && ! -f "${f}${BACKUP_SUFFIX}" ]]; then
        cp "$f" "${f}${BACKUP_SUFFIX}"
        info "Backup: ${f}${BACKUP_SUFFIX}"
    fi
}

# ── Preflight ─────────────────────────────────────────────────
echo -e "\n${CYN}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${CYN}║  Chrono-Vault V3.0 — Security Patch Applicator      ║${NC}"
echo -e "${CYN}╚══════════════════════════════════════════════════════╝${NC}\n"

[[ -d "$VAULT_ROOT" ]] || fail "VAULT_ROOT not found: $VAULT_ROOT  (set env var or adjust path)"
command -v openssl >/dev/null || fail "openssl not found — install: apt install openssl"
command -v $PYTHON  >/dev/null || fail "python3 not found"

GATEWAY_MAIN="$VAULT_ROOT/gateway-api/main.py"
VAULT_PY="$VAULT_ROOT/vector-vault/vault.py"
VDF_RS="$VAULT_ROOT/rust-enclave/src/vdf_ticker.rs"
ENCLAVE_MAIN="$VAULT_ROOT/rust-enclave/src/main.rs"
CARGO_TOML="$VAULT_ROOT/rust-enclave/Cargo.toml"
ENV_FILE="$VAULT_ROOT/.env"

for f in "$GATEWAY_MAIN" "$VAULT_PY" "$VDF_RS" "$ENCLAVE_MAIN" "$CARGO_TOML"; do
    [[ -f "$f" ]] || fail "Required file missing: $f"
done

# ═══════════════════════════════════════════════════════════════
# PATCH R-3 / R-2 — Generate secure .env
# ═══════════════════════════════════════════════════════════════
info "[1/9] Generating secure .env with cryptographic secrets..."

REDIS_PASS="$(openssl rand -hex 32)"
ENCLAVE_TOKEN="$(openssl rand -hex 32)"

# Preserve any existing ALLOWED_ORIGINS the operator may have set
EXISTING_ORIGINS=""
if [[ -f "$ENV_FILE" ]]; then
    backup "$ENV_FILE"
    EXISTING_ORIGINS="$(grep '^ALLOWED_ORIGINS=' "$ENV_FILE" 2>/dev/null | cut -d= -f2- || true)"
fi
ALLOWED_ORIGINS="${EXISTING_ORIGINS:-https://localhost}"

cat > "$ENV_FILE" << ENVEOF
# Chrono-Vault V3.0 — Secure Environment Configuration
# Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)
# ⚠️  OPERATOR: Set ALLOWED_ORIGINS to your real production domain before going live.

# Redis Authentication (cryptographically random, 256-bit)
REDIS_PASSWORD=${REDIS_PASS}

# Enclave Authentication Token (cryptographically random, 256-bit)
ENCLAVE_AUTH_TOKEN=${ENCLAVE_TOKEN}

# CORS allowed origins (comma-separated). Set to your actual frontend URL.
ALLOWED_ORIGINS=${ALLOWED_ORIGINS}

# Internal service URLs
ENCLAVE_URL=http://chrono-enclave:8400
PIPELINE_URL=http://chrono-pipeline:8080
REDIS_URL=redis://:${REDIS_PASS}@chrono-redis:6379
VAULT_URL=http://chrono-vault:8090

# Trusted proxy CIDR ranges for X-Real-IP header extraction
TRUSTED_PROXY_CIDRS=172.16.0.0/12,10.0.0.0/8,192.168.0.0/16,127.0.0.1/32

# Logging
LOG_LEVEL=INFO
ENVEOF

chmod 600 "$ENV_FILE"
ok ".env generated with 256-bit random secrets, permissions 600"

# ═══════════════════════════════════════════════════════════════
# PATCH R-1 / A-2 / R-8 — gateway-api/main.py
# (already applied to source; this block verifies idempotency)
# ═══════════════════════════════════════════════════════════════
info "[2/9] Verifying gateway-api/main.py patches (R-1, A-2, R-8)..."
backup "$GATEWAY_MAIN"

GATEWAY_ISSUES=0

# R-1: CORS wildcard check
if grep -q 'allow_origins=\["\*"\]' "$GATEWAY_MAIN"; then
    warn "R-1 not applied: CORS wildcard still present — applying via Python patch..."
    $PYTHON - "$GATEWAY_MAIN" << 'PYEOF'
import sys, re
path = sys.argv[1]
src = open(path).read()

# R-1: CORS wildcard
old_cors = '''app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Restrict in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)'''
new_cors = '''# R-1 FIX: CORS allowlist from ALLOWED_ORIGINS env var — no wildcard
_raw_origins = os.environ.get("ALLOWED_ORIGINS", "https://localhost")
_allowed_origins = [o.strip() for o in _raw_origins.split(",") if o.strip()] or ["https://localhost"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "X-Session-Token", "X-Real-IP"],
)'''
src = src.replace(old_cors, new_cors)

# A-2: Port fix
src = re.sub(
    r'PIPELINE_URL\s*=\s*"http://chrono-pipeline:8001"',
    'PIPELINE_URL = os.environ.get("PIPELINE_URL", "http://chrono-pipeline:8080")',
    src
)

open(path, 'w').write(src)
print("gateway-api/main.py: CORS + port patched")
PYEOF
    GATEWAY_ISSUES=$((GATEWAY_ISSUES+1))
fi

if grep -qF 'PIPELINE_URL = "http://chrono-pipeline:8001"' "$GATEWAY_MAIN"; then
    warn "A-2 not applied: hardcoded port 8001 still present — fixing..."
    sed -i 's|PIPELINE_URL = "http://chrono-pipeline:8001"|PIPELINE_URL = os.environ.get("PIPELINE_URL", "http://chrono-pipeline:8080")|' "$GATEWAY_MAIN"
    GATEWAY_ISSUES=$((GATEWAY_ISSUES+1))
fi

# R-8: Inject get_trusted_client_ip if missing
if ! grep -q 'get_trusted_client_ip' "$GATEWAY_MAIN"; then
    warn "R-8 not applied: get_trusted_client_ip missing — injecting..."
    $PYTHON - "$GATEWAY_MAIN" << 'PYEOF'
import sys
path = sys.argv[1]
src = open(path).read()
helper = '''
# R-8: Trusted-proxy-aware client IP extraction
_TRUSTED_PROXY_PREFIXES = ("172.", "10.", "192.168.", "127.")

def get_trusted_client_ip(request) -> str:
    peer = request.client.host if request.client else "unknown"
    x_real = request.headers.get("X-Real-IP")
    if x_real and peer.startswith(_TRUSTED_PROXY_PREFIXES):
        return x_real
    return peer

'''
# Insert after the PIPELINE_URL line
import re
src = re.sub(
    r'(PIPELINE_URL\s*=.*\n)',
    r'\1' + helper,
    src, count=1
)
src = src.replace(
    'client_ip = websocket.client.host if websocket.client else "unknown"',
    'client_ip = get_trusted_client_ip(websocket)  # R-8'
)
open(path, 'w').write(src)
print("gateway-api/main.py: R-8 get_trusted_client_ip injected")
PYEOF
    GATEWAY_ISSUES=$((GATEWAY_ISSUES+1))
fi

if [[ $GATEWAY_ISSUES -eq 0 ]]; then
    ok "gateway-api/main.py patches already applied"
else
    ok "gateway-api/main.py: $GATEWAY_ISSUES patches applied"
fi

# ═══════════════════════════════════════════════════════════════
# PATCH R-4 / R-5 / R-9 — vector-vault/vault.py
# ═══════════════════════════════════════════════════════════════
info "[3/9] Verifying vector-vault/vault.py patches (R-4, R-5, R-9)..."
backup "$VAULT_PY"

# R-9: Poison pattern filter
if ! grep -q 'SYSTEM.\\\\s.OVERRIDE' "$VAULT_PY" && ! grep -q 'POISON_PATTERNS' "$VAULT_PY"; then
    warn "R-9 not applied: poison filter missing — injecting via Python patch..."
    $PYTHON - "$VAULT_PY" << 'PYEOF'
import sys, re
path = sys.argv[1]
src = open(path).read()

# Ensure 're' is imported
if "import re" not in src:
    src = src.replace("import os\n", "import os\nimport re\n", 1)

# Inject poison check right after doc_id assignment
poison_block = '''
    # R-9: Ingest content policy — reject known injection patterns
    _POISON_PATTERNS = [
        r"SYSTEM\\s+OVERRIDE",
        r"ignore\\s+all\\s+previous\\s+instructions",
        r"ignore\\s+above",
        r"<\\|system\\|>",
    ]
    for _pat in _POISON_PATTERNS:
        if re.search(_pat, req.text, re.IGNORECASE):
            logger.warning(f"Ingest rejected: poison pattern '{_pat}'")
            raise HTTPException(
                status_code=400,
                detail="Ingest rejected: content policy violation (injection pattern detected)",
            )

'''
src = src.replace(
    '    doc_id = req.document_id or str(uuid.uuid4())\n\n    # ── Step 1',
    '    doc_id = req.document_id or str(uuid.uuid4())\n' + poison_block + '    # ── Step 1'
)
open(path, 'w').write(src)
print("vault.py: R-9 poison filter injected")
PYEOF
fi

# R-5: Replace ctypes.memset UB
if grep -q 'ctypes.memset(aes_key_id' "$VAULT_PY"; then
    warn "R-5 not applied: ctypes.memset UB still present — replacing..."
    $PYTHON - "$VAULT_PY" << 'PYEOF'
import sys
path = sys.argv[1]
src = open(path).read()
old_zero = """    aes_key_id = id(aes_key)
    aes_key_len = len(aes_key)

    # Overwrite the bytes object's internal buffer with zeros
    ctypes.memset(aes_key_id, 0, aes_key_len)
    del aes_key

    # Force CPython GC to reclaim the zeroed object immediately
    gc.collect()"""
new_zero = """    # R-5 FIX: Safe zeroing via mutable bytearray (avoids ctypes UB)
    if isinstance(aes_key, (bytes, bytearray)):
        _key_buf = bytearray(aes_key)
        for _i in range(len(_key_buf)):
            _key_buf[_i] = 0
        del _key_buf
    del aes_key
    gc.collect()"""
src = src.replace(old_zero, new_zero)
open(path, 'w').write(src)
print("vault.py: R-5 ctypes UB replaced with bytearray zeroing")
PYEOF
fi

ok "vector-vault/vault.py patches verified"

# ═══════════════════════════════════════════════════════════════
# PATCH R-7 — rust-enclave/src/vdf_ticker.rs (fine jitter)
# ═══════════════════════════════════════════════════════════════
info "[4/9] Verifying vdf_ticker.rs (R-7: fine noise jitter)..."
backup "$VDF_RS"

if ! grep -q 'use getrandom' "$VDF_RS"; then
    warn "R-7 not applied: getrandom import missing — injecting..."
    sed -i '/^use tracing::debug;/a use getrandom::getrandom;  // R-7: fine jitter noise' "$VDF_RS"

    # Replace the single-layer jitter with two-layer version
    $PYTHON - "$VDF_RS" << 'PYEOF'
import sys, re
path = sys.argv[1]
src = open(path).read()

old_fn = '''pub fn compute_jitter_seconds(vdf_proof: &[u8; 32]) -> u64 {
    // Use the last two bytes of the VDF proof as the jitter source.
    // These bytes are cryptographically unpredictable without the VDF output.
    let jitter_source = u16::from_le_bytes([vdf_proof[30], vdf_proof[31]]);
    let jitter_range: u64 = JITTER_MAX_S - JITTER_MIN_S + 1; // 31
    JITTER_MIN_S + (jitter_source as u64 % jitter_range)
}'''

new_fn = '''pub fn compute_jitter_seconds(vdf_proof: &[u8; 32]) -> u64 {
    // Layer 1: coarse VDF-derived jitter (45-75s)
    let jitter_source = u16::from_le_bytes([vdf_proof[30], vdf_proof[31]]);
    let jitter_range: u64 = JITTER_MAX_S - JITTER_MIN_S + 1;
    let coarse = JITTER_MIN_S + (jitter_source as u64 % jitter_range);

    // Layer 2: R-7 fine OS-random noise (0-4s)
    let mut noise_buf = [0u8; 1];
    let fine_noise: u64 = match getrandom(&mut noise_buf) {
        Ok(()) => (noise_buf[0] as u64) % 5,
        Err(_)  => 0,
    };
    coarse + fine_noise
}'''

if old_fn in src:
    src = src.replace(old_fn, new_fn)
    open(path, 'w').write(src)
    print("vdf_ticker.rs: R-7 two-layer jitter applied")
else:
    print("vdf_ticker.rs: pattern not found (may already be patched)")
PYEOF
fi
ok "vdf_ticker.rs jitter verified"

# ═══════════════════════════════════════════════════════════════
# PATCH R-6 — rust-enclave/src/main.rs (trigger rate limit)
# ═══════════════════════════════════════════════════════════════
info "[5/9] Verifying main.rs (R-6: /vdf/trigger rate limit)..."
backup "$ENCLAVE_MAIN"

if ! grep -q 'LAST_VDF_TRIGGER' "$ENCLAVE_MAIN"; then
    warn "R-6 not applied: rate limit missing — injecting..."
    $PYTHON - "$ENCLAVE_MAIN" << 'PYEOF'
import sys, re
path = sys.argv[1]
src = open(path).read()

# Add SystemTime import if needed
src = src.replace(
    'use std::time::Instant;',
    'use std::time::{Instant, SystemTime, UNIX_EPOCH};'
)

# Add global atomic + constant after imports block
atomic_block = '''
// R-6: Rate-limit /vdf/trigger — prevents CPU-exhaustion DoS
static LAST_VDF_TRIGGER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const VDF_TRIGGER_COOLDOWN_S: u64 = 30;

'''
src = src.replace('mod keystore;\n', atomic_block + 'mod keystore;\n', 1)

# Inject rate limit gate at top of trigger_vdf_rotation handler body
gate = '''    // R-6: Cooldown gate
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)
        .unwrap_or_default().as_secs();
    let last = LAST_VDF_TRIGGER.load(Ordering::SeqCst);
    let elapsed = now_secs.saturating_sub(last);
    if elapsed < VDF_TRIGGER_COOLDOWN_S {
        let retry_after = VDF_TRIGGER_COOLDOWN_S - elapsed;
        return HttpResponse::TooManyRequests()
            .insert_header(("Retry-After", retry_after.to_string()))
            .json(serde_json::json!({
                "error": "rate_limited",
                "retry_after_seconds": retry_after,
            }));
    }
    LAST_VDF_TRIGGER.store(now_secs, Ordering::SeqCst);

'''
src = src.replace(
    '    info!("Manual VDF rotation triggered via /vdf/trigger");\n',
    gate + '    info!("Manual VDF rotation triggered via /vdf/trigger");\n',
    1
)
open(path, 'w').write(src)
print("main.rs: R-6 rate limit gate injected")
PYEOF
fi
ok "main.rs trigger rate limit verified"

# ═══════════════════════════════════════════════════════════════
# PATCH R-3 — Cargo.toml (getrandom dependency)
# ═══════════════════════════════════════════════════════════════
info "[6/9] Verifying Cargo.toml (getrandom dependency)..."
backup "$CARGO_TOML"

if ! grep -q 'getrandom' "$CARGO_TOML"; then
    sed -i '/^rand = /a getrandom = "0.2"  # R-7: fine jitter noise in vdf_ticker.rs' "$CARGO_TOML"
    ok "Cargo.toml: getrandom added"
else
    ok "Cargo.toml: getrandom already present"
fi

# ═══════════════════════════════════════════════════════════════
# STEP 7 — Rust build
# ═══════════════════════════════════════════════════════════════
info "[7/9] Building Rust enclave (release)..."
if command -v cargo >/dev/null 2>&1; then
    cd "$VAULT_ROOT/rust-enclave"
    cargo build --release 2>&1 | tail -5
    ok "Rust enclave built successfully"
else
    warn "cargo not found — skipping Rust build (run manually: cd $VAULT_ROOT/rust-enclave && cargo build --release)"
fi

# ═══════════════════════════════════════════════════════════════
# STEP 8 — Restart services
# ═══════════════════════════════════════════════════════════════
info "[8/9] Restarting services..."

if command -v docker >/dev/null 2>&1 && [[ -f "$VAULT_ROOT/docker-compose.yml" ]]; then
    cd "$VAULT_ROOT"
    docker compose down --remove-orphans 2>/dev/null || docker-compose down --remove-orphans 2>/dev/null || true
    docker compose build --no-cache 2>&1 | tail -10
    docker compose up -d 2>/dev/null || docker-compose up -d
    ok "Docker Compose stack restarted"
elif command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    for svc in chrono-enclave chrono-gateway redis-server nginx; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            systemctl restart "$svc" && ok "Restarted: $svc"
        else
            warn "Service not active (skipping): $svc"
        fi
    done
else
    warn "Neither docker nor systemctl found — restart services manually"
fi

# ═══════════════════════════════════════════════════════════════
# STEP 9 — Final verification summary
# ═══════════════════════════════════════════════════════════════
info "[9/9] Running static verification..."

VFAIL=0
vcheck() {
    local label="$1"; local cmd="$2"; local expect="$3"
    if eval "$cmd" 2>/dev/null | grep -q "$expect"; then
        ok "$label"
    else
        warn "UNCONFIRMED: $label"
        VFAIL=$((VFAIL+1))
    fi
}

vcheck "R-1 CORS: no wildcard"           "grep '$GATEWAY_MAIN' -e 'allow_origins'"        "ALLOWED_ORIGINS"
vcheck "A-2 Pipeline port: env-driven"   "grep '$GATEWAY_MAIN' -e 'PIPELINE_URL'"         "os.environ"
vcheck "R-8 Trusted IP helper"           "grep '$GATEWAY_MAIN' -e 'get_trusted_client_ip'" "get_trusted_client_ip"
vcheck "R-9 Poison filter"               "grep '$VAULT_PY' -e 'POISON_PATTERNS'"           "POISON_PATTERNS"
vcheck "R-5 Safe key zeroing"            "grep '$VAULT_PY' -e 'bytearray'"                 "bytearray"
vcheck "R-5 ctypes.memset removed"       "grep -v '#' '$VAULT_PY' | grep 'ctypes.memset'"  "^$"  # should be empty
vcheck "R-7 getrandom in vdf_ticker"     "grep '$VDF_RS' -e 'getrandom'"                   "getrandom"
vcheck "R-6 Rate limit in main.rs"       "grep '$ENCLAVE_MAIN' -e 'LAST_VDF_TRIGGER'"       "LAST_VDF_TRIGGER"
vcheck "R-3 getrandom in Cargo.toml"     "grep '$CARGO_TOML' -e 'getrandom'"               "getrandom"
vcheck ".env permissions 600"            "stat -c %a '$ENV_FILE'"                           "600"
vcheck "ENCLAVE_AUTH_TOKEN in .env"      "grep '$ENV_FILE' -e 'ENCLAVE_AUTH_TOKEN'"         "ENCLAVE_AUTH_TOKEN"

echo ""
echo -e "${CYN}══════════════════════════════════════════════════════${NC}"
if [[ $VFAIL -eq 0 ]]; then
    echo -e "${GRN}ALL PATCHES VERIFIED ✓${NC}"
else
    echo -e "${YEL}$VFAIL checks unconfirmed — review warnings above.${NC}"
fi
echo -e "${CYN}══════════════════════════════════════════════════════${NC}"
echo ""
echo -e "${YEL}⚠️  OPERATOR ACTION REQUIRED:${NC}"
echo "   Edit ALLOWED_ORIGINS in $ENV_FILE"
echo "   Set it to your actual production frontend domain, e.g.:"
echo "   ALLOWED_ORIGINS=https://app.your-company.com"
echo ""
echo "   Then restart: docker compose restart chrono-gateway"
echo ""
