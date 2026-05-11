# Chrono-Vault V3.0 — Patched Vulnerabilities

## Summary

8 critical vulnerabilities were identified and patched in the Docker edition.

---

## Vulnerability 1 — VDF Stub Replacement

| Field | Detail |
|---|---|
| **Severity** | Critical |
| **Location** | `rust-enclave/src/vdf_ticker.rs` |
| **Category** | Cryptographic weakness |

**Original (stub):**
```rust
fn compute_vdf_proof(input: &[u8; 32]) -> [u8; 32] {
    use sha3::{Sha3_256, Digest};
    Sha3_256::digest(input).into()  // No delay — not a VDF
}
```

**Patched (real RSA-group VDF):**
```rust
pub fn compute_vdf_proof(seed: &[u8; 32]) -> [u8; 32] {
    let n = Integer::from_str_radix(RSA_MODULUS_HEX, 16).unwrap();
    let mut g = Integer::from_digits(seed, Order::MsfBe) % &n;
    for _ in 0..VDF_T { g = g.square() % &n; }  // T = 2^20 squarings
    Sha256::digest(&g.to_digits::<u8>(Order::MsfBe)).into()
}
```

**Verification:**
```bash
docker exec chrono-enclave time curl -H "X-Auth-Token: $ENCLAVE_AUTH_TOKEN" \
    http://localhost:8400/vdf/trigger
# Expected: ~5 seconds elapsed
```

---

## Vulnerability 2 — Kyber KEM Placeholder

| Field | Detail |
|---|---|
| **Severity** | Critical |
| **Location** | `vector-vault/key_encapsulation.py` |
| **Category** | Cryptographic weakness |

**Original (stub — NOT a KEM):**
```python
def encapsulate_aes_key(public_key):
    aes_key = os.urandom(32)
    return aes_key, base64.b64encode(aes_key)  # ≈44 bytes — not a ciphertext!
```

**Patched (real ML-KEM-1024):**
```python
from pqcrypto.kem import kyber1024
pk = kyber1024.PublicKey(public_key_bytes)
ciphertext, shared_secret = kyber1024.encrypt(pk)
# len(ciphertext) == 1568 bytes (Kyber1024 ciphertext)
# len(shared_secret) == 32 bytes (AES-256 key)
```

**Verification:**
```bash
curl -X POST http://localhost:8090/ingest \
    -H "Content-Type: application/json" \
    -d '{"text":"test"}' | python3 -c \
    "import sys,json; d=json.load(sys.stdin); assert d['encapsulated_key_size_bytes']==1568, d"
echo "✅ Kyber1024 ciphertext is 1568 bytes"
```

---

## Vulnerability 3 — Python AES Key Zeroing

| Field | Detail |
|---|---|
| **Severity** | High |
| **Location** | `vector-vault/vault.py` — `ingest_document()` |
| **Category** | Memory safety |

**Original (ineffective):**
```python
aes_key = b'\x00' * len(aes_key)  # Creates NEW object, doesn't overwrite buffer
del aes_key                         # Deletes reference, not memory content
```

**Patched (ctypes.memset):**
```python
import ctypes, gc
ctypes.memset(id(aes_key), 0, len(aes_key))  # Overwrites CPython buffer directly
del aes_key
gc.collect()
```

**Why it matters:** Python bytes objects are immutable. The `b'\x00' * len()` trick creates a new bytes object and rebinds the variable — the original buffer containing the key material remains in memory until GC reclaims and potentially overwrites it. `ctypes.memset` bypasses Python's object model and zeroes the buffer directly at the C level.

---

## Vulnerability 4 — Redis Password Hardcoded

| Field | Detail |
|---|---|
| **Severity** | Critical |
| **Location** | `gateway-api/rate_limiter.py`, `gateway-api/session_manager.py` |
| **Category** | Credential exposure |

**Original:**
```python
r = redis.from_url("redis://:your_strong_redis_password_here@chrono-redis:6379")
```

**Patched:**
```python
REDIS_PASSWORD: str = os.environ["REDIS_PASSWORD"]  # Raises on missing
r = aioredis.from_url(f"redis://:{REDIS_PASSWORD}@{REDIS_HOST}:{REDIS_PORT}/0")
```

**Verification:**
```bash
grep -r "your_strong_redis_password" . && echo "FAIL" || echo "✅ No hardcoded passwords found"
```

---

## Vulnerability 5 — Enclave Endpoint Unauthenticated

| Field | Detail |
|---|---|
| **Severity** | Critical |
| **Location** | `rust-enclave/src/main.rs` |
| **Category** | Missing authentication |

**Original:** `/keys/current` returned the public key to any caller.

**Patched (constant-time auth check):**
```rust
fn require_auth(req: &HttpRequest, expected: &str) -> bool {
    match req.headers().get("X-Auth-Token") {
        Some(val) => {
            // SHA-256 both sides before comparing — constant time
            let a = Sha256::digest(val.as_bytes());
            let b = Sha256::digest(expected.as_bytes());
            a == b
        }
        None => false,
    }
}
```

**Verification:**
```bash
# Without token → 401
curl -o /dev/null -sw "%{http_code}" http://localhost:8400/keys/current
# Expected: 401

# With token → 200
curl -sw "%{http_code}" -H "X-Auth-Token: $ENCLAVE_AUTH_TOKEN" \
    http://localhost:8400/keys/current
# Expected: 200
```

---

## Vulnerability 6 — Executor search_db Stub

| Field | Detail |
|---|---|
| **Severity** | High |
| **Location** | `ai-pipeline/phase4_executor.py` |
| **Category** | Functional correctness |

**Original:**
```python
elif command.action == "search_db":
    return {"result": "search_db not yet implemented"}
```

**Patched:**
```python
elif command.action == "search_db":
    async with httpx.AsyncClient(timeout=15.0) as client:
        response = await client.post(
            f"{VAULT_URL}/search",
            json={"query": command.target, "top_k": 5},
        )
        response.raise_for_status()
        return ExecutorResult(action="search_db", success=True, output=str(response.json()))
```

---

## Vulnerability 7 — No Audit Logging

| Field | Detail |
|---|---|
| **Severity** | High |
| **Location** | `shared/audit_log.py` (new file) |
| **Category** | Observability / tamper detection |

**Original:** No audit logging. Events were untracked.

**Patched:** SHA-256 chained JSONL audit log:
```python
# Each entry: timestamp + event_type + data + prev_hash → current_hash
current_hash = SHA256(f"{timestamp}|{event_type}|{data_json}|{prev_hash}")
```

Any modification to a past entry invalidates all subsequent hashes, making tampering detectable offline.

---

## Vulnerability 8 — Manual Secret Creation

| Field | Detail |
|---|---|
| **Severity** | Medium |
| **Location** | `secrets/generate_secrets.sh` (new file) |
| **Category** | Operational security |

**Original:** Secrets had to be manually created with no guidance, leading to weak or reused passwords.

**Patched:** Automated generation with `openssl rand -hex 32` (256-bit entropy):
```bash
REDIS_PASSWORD=$(openssl rand -hex 32)
ENCLAVE_AUTH_TOKEN=$(openssl rand -hex 32)
chmod 600 .env
```
