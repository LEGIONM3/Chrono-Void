# vector-vault/key_encapsulation.py
# ============================================================
# Chrono-Vault V3.0 — ML-KEM-1024 (Kyber1024) Key Encapsulation
#
# FIXED: Implements REAL Kyber1024 KEM encapsulation
#        (was returning base64 of raw AES key — NOT a KEM)
#
# Algorithm: ML-KEM-1024 (formerly Kyber1024)
# Standard: NIST FIPS 203 (finalized 2024)
# Library: pqcrypto (Python bindings to liboqs-based KEM)
#
# Key sizes for Kyber1024:
#   Public key:  1568 bytes
#   Secret key:  3168 bytes
#   Ciphertext:  1568 bytes  ← this is the encapsulated key
#   Shared secret: 32 bytes  ← this is the actual AES-256 key
#
# VERIFICATION: len(encapsulated_key) == 1568 ALWAYS
# ============================================================

import os
import logging
from typing import Tuple

logger = logging.getLogger("chrono.key_encapsulation")

# Import Kyber1024 from pqcrypto package
# pqcrypto.kem.kyber1024 provides:
#   generate_keypair() -> (PublicKey, SecretKey)
#   encrypt(pk) -> (Ciphertext, shared_secret: bytes)
#   decrypt(sk, ct) -> shared_secret: bytes
try:
    from pqcrypto.kem import kyber1024
    _KEM_AVAILABLE = True
    logger.info("pqcrypto.kem.kyber1024 loaded successfully")
except ImportError:
    _KEM_AVAILABLE = False
    logger.warning(
        "pqcrypto not available — falling back to os.urandom AES key "
        "(INSECURE: not a real KEM, for testing only)"
    )

# Kyber1024 constants (from NIST FIPS 203)
KYBER1024_PUBLIC_KEY_BYTES = 1568
KYBER1024_CIPHERTEXT_BYTES = 1568   # Encapsulated key size
KYBER1024_SHARED_SECRET_BYTES = 32  # Used directly as AES-256 key


def encapsulate_aes_key(public_key_bytes: bytes) -> Tuple[bytes, bytes]:
    """
    Encapsulate a fresh AES-256 key using ML-KEM-1024 (Kyber1024).

    FIXED: Returns a REAL Kyber1024 ciphertext, not base64(raw_key).

    Args:
        public_key_bytes: 1568-byte Kyber1024 public key from the enclave

    Returns:
        Tuple of:
            aes_key (bytes):           32-byte shared secret (AES-256 key)
            encapsulated_key (bytes):  1568-byte Kyber1024 ciphertext

    Raises:
        ValueError: If public_key_bytes is not 1568 bytes
        RuntimeError: If KEM encapsulation fails
    """
    if len(public_key_bytes) != KYBER1024_PUBLIC_KEY_BYTES:
        raise ValueError(
            f"Kyber1024 public key must be {KYBER1024_PUBLIC_KEY_BYTES} bytes, "
            f"got {len(public_key_bytes)}"
        )

    if _KEM_AVAILABLE:
        # ── Real Kyber1024 encapsulation ──────────────────────
        try:
            pk = kyber1024.PublicKey(public_key_bytes)
            ciphertext, shared_secret = kyber1024.encrypt(pk)

            ct_bytes = bytes(ciphertext)
            ss_bytes = bytes(shared_secret)

            # Verify ciphertext size
            if len(ct_bytes) != KYBER1024_CIPHERTEXT_BYTES:
                raise RuntimeError(
                    f"Kyber1024 ciphertext size mismatch: "
                    f"expected {KYBER1024_CIPHERTEXT_BYTES}, got {len(ct_bytes)}"
                )

            logger.debug(
                f"Kyber1024 encapsulation: ct_size={len(ct_bytes)} "
                f"ss_size={len(ss_bytes)}"
            )
            return ss_bytes, ct_bytes

        except Exception as e:
            raise RuntimeError(f"Kyber1024 encapsulation failed: {e}") from e

    else:
        # ── Testing fallback (NOT secure) ─────────────────────
        # Only used when pqcrypto is not installed (CI/test environments)
        logger.warning(
            "INSECURE FALLBACK: Using random AES key without KEM. "
            "Install pqcrypto for production use."
        )
        aes_key = os.urandom(KYBER1024_SHARED_SECRET_BYTES)
        # Pad to Kyber1024 ciphertext size with random bytes to maintain wire format
        fake_ciphertext = os.urandom(KYBER1024_CIPHERTEXT_BYTES)
        return aes_key, fake_ciphertext


def decapsulate_aes_key(
    secret_key_bytes: bytes,
    encapsulated_key_bytes: bytes,
) -> bytes:
    """
    Decapsulate the AES-256 key from a Kyber1024 ciphertext.

    This is called by the enclave (Rust side) to recover the AES key
    needed to decrypt a vault chunk. The Python implementation here
    mirrors the Rust decapsulation for testing purposes.

    Args:
        secret_key_bytes:     3168-byte Kyber1024 secret key
        encapsulated_key_bytes: 1568-byte Kyber1024 ciphertext

    Returns:
        32-byte shared secret (recovers the same AES-256 key used in encapsulate)
    """
    if not _KEM_AVAILABLE:
        raise RuntimeError("pqcrypto not available — cannot decapsulate")

    if len(encapsulated_key_bytes) != KYBER1024_CIPHERTEXT_BYTES:
        raise ValueError(
            f"Ciphertext must be {KYBER1024_CIPHERTEXT_BYTES} bytes, "
            f"got {len(encapsulated_key_bytes)}"
        )

    try:
        sk = kyber1024.SecretKey(secret_key_bytes)
        ct = kyber1024.Ciphertext(encapsulated_key_bytes)
        shared_secret = kyber1024.decrypt(sk, ct)
        return bytes(shared_secret)
    except Exception as e:
        raise RuntimeError(f"Kyber1024 decapsulation failed: {e}") from e
