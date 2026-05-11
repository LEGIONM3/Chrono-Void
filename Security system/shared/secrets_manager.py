# shared/secrets_manager.py
# ============================================================
# Chrono-Vault V3.0 — Centralized Secrets Loader
#
# Provides a single interface for loading secrets from:
#   1. Environment variables (primary — Docker secrets via env)
#   2. Docker secrets files at /run/secrets/ (secondary)
#   3. Raises on missing required secrets (no silent defaults)
#
# NEVER reads secrets from config files or hardcoded values.
# ============================================================

import logging
import os
from pathlib import Path
from typing import Optional

logger = logging.getLogger("chrono.secrets_manager")

DOCKER_SECRETS_DIR = Path("/run/secrets")


class SecretNotFoundError(Exception):
    """Raised when a required secret cannot be found."""
    pass


def get_secret(name: str, required: bool = True) -> Optional[str]:
    """
    Load a secret by name from environment variables or Docker secrets files.

    Resolution order:
        1. Environment variable: NAME (e.g. REDIS_PASSWORD)
        2. Docker secret file:   /run/secrets/name (lowercase)
        3. Raises SecretNotFoundError if required=True and not found

    Args:
        name:     Secret name (checked as-is in env, lowercased for file)
        required: If True, raise on missing secret. If False, return None.

    Returns:
        Secret value as string, or None if not required and not found.
    """
    # ── Check environment variable ────────────────────────────
    env_value = os.environ.get(name)
    if env_value is not None:
        if not env_value.strip():
            logger.warning(f"Secret '{name}' found in env but is empty")
        else:
            logger.debug(f"Secret '{name}' loaded from environment variable")
            return env_value.strip()

    # ── Check Docker secrets file ─────────────────────────────
    secret_file = DOCKER_SECRETS_DIR / name.lower()
    if secret_file.exists():
        try:
            value = secret_file.read_text(encoding="utf-8").strip()
            if value:
                logger.debug(f"Secret '{name}' loaded from Docker secrets file: {secret_file}")
                return value
            else:
                logger.warning(f"Docker secrets file '{secret_file}' is empty")
        except PermissionError:
            logger.error(f"Permission denied reading Docker secret: {secret_file}")
        except Exception as e:
            logger.error(f"Error reading Docker secret '{secret_file}': {e}")

    # ── Not found ─────────────────────────────────────────────
    if required:
        raise SecretNotFoundError(
            f"Required secret '{name}' not found in environment variables "
            f"or Docker secrets file at {secret_file}. "
            f"Run: bash secrets/generate_secrets.sh"
        )

    logger.debug(f"Optional secret '{name}' not found — returning None")
    return None


def get_redis_password() -> str:
    """Load the Redis authentication password."""
    value = get_secret("REDIS_PASSWORD", required=True)
    assert value is not None
    return value


def get_enclave_auth_token() -> str:
    """Load the Enclave API authentication token."""
    value = get_secret("ENCLAVE_AUTH_TOKEN", required=True)
    assert value is not None
    if len(value) < 32:
        raise ValueError(
            "ENCLAVE_AUTH_TOKEN must be at least 32 characters. "
            "Regenerate with: bash secrets/generate_secrets.sh"
        )
    return value


def get_llm_endpoint() -> str:
    """Load the LLM backend endpoint URL."""
    return get_secret("LLM_ENDPOINT", required=False) or "http://host.docker.internal:8080"


def validate_all_secrets() -> bool:
    """
    Validate all required secrets are present and meet minimum requirements.
    Call at service startup to fail fast on misconfiguration.

    Returns True if all secrets are valid.
    Raises SecretNotFoundError or ValueError on any failure.
    """
    logger.info("Validating all required secrets...")

    redis_pw = get_redis_password()
    if len(redis_pw) < 16:
        raise ValueError("REDIS_PASSWORD must be at least 16 characters")

    enclave_token = get_enclave_auth_token()  # Validates length internally

    llm_ep = get_llm_endpoint()

    logger.info(
        f"All secrets validated: "
        f"redis_pw_len={len(redis_pw)} "
        f"enclave_token_len={len(enclave_token)} "
        f"llm_endpoint={llm_ep}"
    )
    return True
