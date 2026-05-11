# gateway-api/session_manager.py
# ============================================================
# Chrono-Vault V3.0 — Redis-backed WebSocket Session Pinning
#
# FIXED: Redis password loaded from REDIS_PASSWORD env var
#
# Session pinning prevents hijacking:
#   - On first connection, session_id → client_ip is stored in Redis
#   - On every subsequent message, the IP is re-verified
#   - If IP changes: session is invalidated (code 4003)
#
# TTL: Sessions expire after SESSION_TTL_SECONDS of inactivity
# ============================================================

import os
import logging

import redis.asyncio as aioredis

logger = logging.getLogger("chrono.session_manager")

# ── Configuration ─────────────────────────────────────────────
# FIXED: Read password from environment — never hardcode
REDIS_PASSWORD: str = os.environ["REDIS_PASSWORD"]
REDIS_HOST: str = os.environ.get("REDIS_HOST", "chrono-redis")
REDIS_PORT: int = int(os.environ.get("REDIS_PORT", "6379"))

SESSION_TTL_SECONDS: int = int(os.environ.get("SESSION_TTL_SECONDS", "3600"))
SESSION_DB: int = 1  # Use DB 1 to separate sessions from rate limits


class SessionManager:
    """
    Manages WebSocket session state with IP pinning.

    Redis key schema:
        session:{session_id} → client_ip (string)
        TTL: SESSION_TTL_SECONDS (refreshed on each valid request)
    """

    def __init__(self):
        self._redis: aioredis.Redis | None = None

    async def connect(self):
        self._redis = aioredis.from_url(
            f"redis://:{REDIS_PASSWORD}@{REDIS_HOST}:{REDIS_PORT}/{SESSION_DB}",
            encoding="utf-8",
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=3,
        )
        await self._redis.ping()
        logger.info(f"SessionManager connected to Redis DB {SESSION_DB}")

    async def close(self):
        if self._redis:
            await self._redis.aclose()

    async def register(self, session_id: str, client_ip: str) -> None:
        """Register a new session, pinning it to client_ip."""
        key = f"session:{session_id}"
        await self._redis.set(key, client_ip, ex=SESSION_TTL_SECONDS)
        logger.info(f"Session registered: session={session_id} ip={client_ip}")

    async def validate(self, session_id: str, client_ip: str) -> bool:
        """
        Validate that client_ip matches the pinned IP for this session.

        Also refreshes the TTL on success to keep active sessions alive.
        Returns False if session expired or IP mismatch detected.
        """
        key = f"session:{session_id}"
        pinned_ip = await self._redis.get(key)

        if pinned_ip is None:
            logger.warning(f"Session expired or not found: session={session_id}")
            return False

        if pinned_ip != client_ip:
            logger.warning(
                f"Session IP mismatch: session={session_id} "
                f"pinned={pinned_ip} actual={client_ip}"
            )
            # Immediately invalidate the session
            await self._redis.delete(key)
            return False

        # Refresh TTL for active session
        await self._redis.expire(key, SESSION_TTL_SECONDS)
        return True

    async def deregister(self, session_id: str) -> None:
        """Remove a session from the store on disconnect."""
        key = f"session:{session_id}"
        await self._redis.delete(key)
        logger.info(f"Session deregistered: session={session_id}")
