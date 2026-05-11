# Chrono-Vault V3.0 — Testing Guide

## Running Tests

### Unit Tests (no Docker required)

```bash
# Install test dependencies locally
pip install pytest pytest-asyncio httpx pqcrypto pycryptodome

# Set PYTHONPATH to include source directories
export PYTHONPATH="./ai-pipeline:./vector-vault:./shared"

# Run all unit tests
pytest tests/test_pipeline.py tests/test_vault.py -v

# Run with coverage
pip install pytest-cov
pytest tests/test_pipeline.py tests/test_vault.py -v --cov=. --cov-report=term-missing
```

### Service Tests (Docker required)

```bash
# Start all services first
docker-compose up -d

# Wait for all services to be healthy
docker-compose ps

# Run enclave tests
ENCLAVE_AUTH_TOKEN=$(grep ENCLAVE_AUTH_TOKEN .env | cut -d= -f2) \
    pytest tests/test_enclave.py -v

# Run gateway tests
pytest tests/test_gateway.py -v

# Run vault tests
pytest tests/test_vault.py -v
```

### Run All Tests in Test Container

```bash
docker-compose run --rm \
    -e ENCLAVE_URL=http://chrono-enclave:8400 \
    -e GATEWAY_URL=http://chrono-gateway:8000 \
    -e VAULT_URL=http://chrono-vault:8090 \
    -e PIPELINE_URL=http://chrono-pipeline:8001 \
    -e ENCLAVE_AUTH_TOKEN=$(grep ENCLAVE_AUTH_TOKEN .env | cut -d= -f2) \
    test-runner pytest tests/ -v --tb=short
```

### Integration Test

```bash
# Load environment variables
export $(cat .env | xargs)

# Run end-to-end integration test
bash tests/integration_test.sh
```

Expected output:
```
✅ PASS: Enclave healthy
✅ PASS: Gateway healthy
✅ PASS: Vault healthy
✅ PASS: Pipeline healthy
✅ PASS: Enclave returns 1568-byte Kyber1024 public key
✅ PASS: Unauthenticated request returns 401
✅ PASS: Ingest succeeds (chunks > 0)
✅ PASS: Encapsulated key is 1568 bytes (FIXED KEM)
✅ PASS: Search returns at least 1 result
✅ PASS: Clean query passes semantic firewall
✅ PASS: Injection attack detected by firewall
```

## Test Coverage by Module

| Module | Test File | Key Assertions |
|---|---|---|
| `vdf_ticker.rs` | `test_enclave.py` | VDF proof non-zero, ~5s timing |
| `keystore.rs` | `test_enclave.py` | Public key = 1568 bytes |
| `main.rs` | `test_enclave.py` | 401 on missing auth token |
| `rate_limiter.py` | `test_gateway.py` | 10 req/s limit enforced |
| `session_manager.py` | `test_gateway.py` | IP mismatch → 4003 |
| `phase2_semantic_firewall.py` | `test_pipeline.py` | 9 injection patterns tested |
| `phase4_executor.py` | `test_pipeline.py` | Whitelist, path traversal |
| `encryption.py` | `test_vault.py` | Roundtrip, wrong-key reject |
| `key_encapsulation.py` | `test_vault.py` | CT=1568B, shared secret=32B |
| `audit_log.py` | `test_vault.py` | Chain integrity |

## Interpreting Test Failures

### `AssertionError: Kyber1024 ciphertext must be 1568 bytes`

The KEM stub is still active. Verify `pqcrypto` is installed:
```bash
docker exec chrono-vault python3 -c "from pqcrypto.kem import kyber1024; print('OK')"
```

### `AssertionError: VDF proof is all zeros`

The VDF implementation is returning the stub output. Check:
```bash
docker exec chrono-enclave curl -H "X-Auth-Token: $ENCLAVE_AUTH_TOKEN" \
    http://localhost:8400/keys/current | python3 -m json.tool
```

### `AssertionError: Expected 401 for wrong token`

Authentication is not implemented. Ensure `ENCLAVE_AUTH_TOKEN` env var is set in the enclave container:
```bash
docker exec chrono-enclave env | grep ENCLAVE_AUTH_TOKEN
```

### `ConnectionError: Cannot connect to chrono-enclave`

Service is not running or not yet healthy:
```bash
docker-compose ps
docker-compose logs chrono-enclave | tail -20
```

## Performance Benchmarks

| Test | Expected | Actual (approximate) |
|---|---|---|
| VDF computation (T=2^20) | ~5 seconds | 3-8s depending on CPU |
| Kyber1024 encapsulation | < 1ms | < 0.5ms |
| AES-256-GCM encrypt 1KB | < 1ms | < 0.1ms |
| ChromaDB search (1K docs) | < 100ms | 20-80ms |
| Pipeline end-to-end | < 30s | LLM-dependent |
