# tests/test_enclave.py
# ============================================================
# Chrono-Vault V3.0 — Enclave Service Tests
#
# Covers:
#   1. Health endpoint reachability
#   2. Authentication rejection without X-Auth-Token
#   3. Valid auth returns 1568-byte Kyber1024 public key
#   4. VDF proof is not all-zeros
#   5. VDF rotation: consecutive keys differ (after /vdf/trigger)
# ============================================================

import os
import time
import pytest
import httpx

ENCLAVE_URL = os.environ.get("ENCLAVE_URL", "http://chrono-enclave:8400")
ENCLAVE_AUTH_TOKEN = os.environ.get("ENCLAVE_AUTH_TOKEN", "test-token-for-ci")

AUTH_HEADERS = {"X-Auth-Token": ENCLAVE_AUTH_TOKEN}


@pytest.fixture(scope="module")
def client():
    """Synchronous HTTP client for enclave tests."""
    with httpx.Client(base_url=ENCLAVE_URL, timeout=30.0) as c:
        yield c


# ── Health check ──────────────────────────────────────────────
class TestHealth:
    def test_health_returns_200(self, client):
        """GET /health must return 200 without authentication."""
        resp = client.get("/health")
        assert resp.status_code == 200, (
            f"Expected 200, got {resp.status_code}: {resp.text}"
        )

    def test_health_contains_status_healthy(self, client):
        data = client.get("/health").json()
        assert data["status"] == "healthy", f"Expected 'healthy', got: {data}"

    def test_health_includes_version(self, client):
        data = client.get("/health").json()
        assert "version" in data, "Health response must include 'version'"


# ── Authentication ────────────────────────────────────────────
class TestAuthentication:
    def test_no_token_returns_401(self, client):
        """GET /keys/current without X-Auth-Token must return 401."""
        resp = client.get("/keys/current")
        assert resp.status_code == 401, (
            f"Expected 401 (Unauthorized), got {resp.status_code}. "
            f"Enclave endpoint /keys/current must require X-Auth-Token header."
        )

    def test_wrong_token_returns_401(self, client):
        """Wrong token must be rejected with 401."""
        resp = client.get(
            "/keys/current",
            headers={"X-Auth-Token": "definitely-wrong-token-xxxxxxxx"},
        )
        assert resp.status_code == 401, (
            f"Expected 401 for wrong token, got {resp.status_code}"
        )

    def test_correct_token_returns_200(self, client):
        """Valid X-Auth-Token must return 200."""
        resp = client.get("/keys/current", headers=AUTH_HEADERS)
        assert resp.status_code == 200, (
            f"Expected 200 with valid token, got {resp.status_code}: {resp.text}"
        )


# ── Key format ────────────────────────────────────────────────
class TestKeyFormat:
    @pytest.fixture(scope="class")
    def key_data(self, client):
        resp = client.get("/keys/current", headers=AUTH_HEADERS)
        assert resp.status_code == 200
        return resp.json()

    def test_public_key_is_1568_bytes(self, key_data):
        """ML-KEM-1024 public key must be exactly 1568 bytes."""
        pk_hex = key_data["public_key_hex"]
        pk_bytes_len = len(pk_hex) // 2
        assert pk_bytes_len == 1568, (
            f"Kyber1024 public key must be 1568 bytes. "
            f"Got {pk_bytes_len} bytes ({len(pk_hex)} hex chars). "
            f"This may indicate a non-Kyber1024 algorithm or a KEM stub."
        )

    def test_public_key_is_valid_hex(self, key_data):
        pk_hex = key_data["public_key_hex"]
        try:
            bytes.fromhex(pk_hex)
        except ValueError:
            pytest.fail(f"public_key_hex is not valid hexadecimal: {pk_hex[:32]}...")

    def test_vdf_proof_is_not_all_zeros(self, key_data):
        """VDF proof must not be zero — indicates real VDF was computed."""
        vdf_hex = key_data["vdf_proof_hex"]
        assert vdf_hex != "0" * 64, (
            "VDF proof is all zeros — VDF computation was likely skipped. "
            "Check vdf_ticker.compute_vdf_proof() implementation."
        )

    def test_key_id_is_present(self, key_data):
        assert key_data.get("key_id"), "key_id must be non-empty"

    def test_created_at_is_iso8601(self, key_data):
        from datetime import datetime
        ts = key_data.get("created_at", "")
        try:
            datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            pytest.fail(f"created_at is not ISO 8601: {ts!r}")


# ── VDF Rotation ──────────────────────────────────────────────
class TestVDFRotation:
    def test_trigger_rotation_returns_new_key(self, client):
        """POST /vdf/trigger must produce a new key_id."""
        before = client.get("/keys/current", headers=AUTH_HEADERS).json()
        before_key_id = before["key_id"]

        trigger_resp = client.post("/vdf/trigger", headers=AUTH_HEADERS)
        assert trigger_resp.status_code == 200, (
            f"VDF trigger failed: {trigger_resp.status_code} {trigger_resp.text}"
        )

        # Wait for rotation to complete (VDF takes ~5s)
        time.sleep(7)

        after = client.get("/keys/current", headers=AUTH_HEADERS).json()
        after_key_id = after["key_id"]

        assert before_key_id != after_key_id, (
            f"Key ID must change after VDF rotation. "
            f"Got same key_id={before_key_id} before and after."
        )

    def test_rotated_key_is_still_1568_bytes(self, client):
        time.sleep(7)  # Allow rotation to complete
        data = client.get("/keys/current", headers=AUTH_HEADERS).json()
        pk_bytes_len = len(data["public_key_hex"]) // 2
        assert pk_bytes_len == 1568
