# gateway-api/auth.py
# ============================================================
# Chrono-Vault V3.0 — Enclave Authentication Client (NEW)
#
# Provides an authenticated HTTP client for communicating with
# the chrono-enclave service.
#
# Authentication: X-Auth-Token header (shared secret from env)
# ============================================================

import os
import hmac
import logging

import httpx

logger = logging.getLogger("chrono.auth")

# ── Configuration ─────────────────────────────────────────────
ENCLAVE_AUTH_TOKEN: str = os.environ["ENCLAVE_AUTH_TOKEN"]


class EnclaveClient:
    """
    Authenticated HTTP client for the chrono-enclave API.

    All requests automatically include the X-Auth-Token header.
    Token comparison on the server side uses constant-time comparison
    (SHA-256 based, implemented in the Rust enclave).
    """

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self._headers = {
            "X-Auth-Token": ENCLAVE_AUTH_TOKEN,
            "Content-Type": "application/json",
        }
        logger.info(f"EnclaveClient initialized: base_url={self.base_url}")

    async def get_current_public_key(self) -> dict:
        """
        Fetch the current ML-KEM-1024 public key from the enclave.

        Returns a dict with:
            public_key_hex: str  (3136 hex chars = 1568 bytes)
            key_id: str
            algorithm: str
            created_at: str (ISO 8601)
            vdf_proof_hex: str
        """
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(
                f"{self.base_url}/keys/current",
                headers=self._headers,
            )
            response.raise_for_status()
            data = response.json()

            # Validate public key size
            pk_hex = data.get("public_key_hex", "")
            if len(pk_hex) != 3136:
                raise ValueError(
                    f"Enclave returned invalid public key size: "
                    f"expected 3136 hex chars, got {len(pk_hex)}"
                )

            logger.debug(f"Fetched enclave public key: key_id={data.get('key_id')}")
            return data

    async def trigger_rotation(self) -> dict:
        """Force immediate VDF rotation (admin/testing use only)."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{self.base_url}/vdf/trigger",
                headers=self._headers,
            )
            response.raise_for_status()
            return response.json()


def verify_token_constant_time(provided: str, expected: str) -> bool:
    """
    Compare two tokens using HMAC-based constant-time comparison.
    Prevents timing side-channel attacks.
    """
    return hmac.compare_digest(
        provided.encode("utf-8"),
        expected.encode("utf-8"),
    )
