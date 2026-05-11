# vector-vault/encryption.py
# ============================================================
# Chrono-Vault V3.0 — AES-256-GCM Encryption
#
# Provides authenticated encryption for vault chunks.
# Each chunk gets a unique 96-bit random nonce.
#
# Wire format: nonce (12 bytes) || ciphertext || tag (16 bytes)
# Total overhead: 28 bytes per chunk
# ============================================================

import os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


# AES-256 key length: 32 bytes
AES_KEY_LENGTH = 32
# GCM nonce: 96-bit (12 bytes) — recommended by NIST SP 800-38D
GCM_NONCE_LENGTH = 12
# GCM authentication tag: 128-bit (16 bytes)
GCM_TAG_LENGTH = 16


def encrypt_chunk(plaintext: bytes, aes_key: bytes) -> bytes:
    """
    Encrypt plaintext using AES-256-GCM with a random 96-bit nonce.

    Args:
        plaintext: Raw bytes to encrypt
        aes_key:   32-byte AES-256 key

    Returns:
        Wire format: nonce (12B) || ciphertext || GCM tag (16B)

    Raises:
        ValueError: If aes_key is not 32 bytes
    """
    if len(aes_key) != AES_KEY_LENGTH:
        raise ValueError(
            f"AES key must be {AES_KEY_LENGTH} bytes, got {len(aes_key)}"
        )

    nonce = get_random_bytes(GCM_NONCE_LENGTH)
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)

    # Pack: nonce || ciphertext || tag
    return nonce + ciphertext + tag


def decrypt_chunk(encrypted_blob: bytes, aes_key: bytes) -> bytes:
    """
    Decrypt an AES-256-GCM encrypted blob.

    Args:
        encrypted_blob: Wire format: nonce (12B) || ciphertext || tag (16B)
        aes_key:        32-byte AES-256 key

    Returns:
        Decrypted plaintext bytes

    Raises:
        ValueError: If the authentication tag verification fails (tampered data)
        ValueError: If aes_key is not 32 bytes
    """
    if len(aes_key) != AES_KEY_LENGTH:
        raise ValueError(
            f"AES key must be {AES_KEY_LENGTH} bytes, got {len(aes_key)}"
        )

    min_blob_size = GCM_NONCE_LENGTH + GCM_TAG_LENGTH
    if len(encrypted_blob) < min_blob_size:
        raise ValueError(
            f"Encrypted blob too short: {len(encrypted_blob)} < {min_blob_size}"
        )

    # Unpack wire format
    nonce = encrypted_blob[:GCM_NONCE_LENGTH]
    tag = encrypted_blob[-GCM_TAG_LENGTH:]
    ciphertext = encrypted_blob[GCM_NONCE_LENGTH:-GCM_TAG_LENGTH]

    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)

    try:
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as e:
        raise ValueError(f"AES-GCM authentication failed: {e}") from e

    return plaintext


def generate_aes_key() -> bytes:
    """Generate a cryptographically random 256-bit AES key."""
    return get_random_bytes(AES_KEY_LENGTH)
