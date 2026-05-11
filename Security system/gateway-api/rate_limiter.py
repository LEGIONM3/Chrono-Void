# gateway-api/rate_limiter.py
# ============================================================
# Chrono-Vault V3.0 — Redis-backed Sliding Window Rate Limiter
#
# FIXED: Redis password loaded from REDIS_PASSWORD env var
#        (was hardcoded "your_strong_redis_password_here")
#
# Algorithm: Sliding window using sorted set of request timestamps
#   - Key: rate_limit:{client_ip}
#   - Score: Unix timestamp (float)
#   - Window: 1 second
#   - Limit: 10 requests per window
# ============================================================

import os
import time
import logging
from typing import Tuple

import redis.asyncio as aioredis

logger = logging.getLogger("chrono.rate_limiter")

# ── Configuration ─────────────────────────────────────────────
# FIXED: Read password from environment — never hardcode
REDIS_PASSWORD: str = os.environ["REDIS_PASSWORD"]
REDIS_HOST: str = os.environ.get("REDIS_HOST", "chrono-redis")
REDIS_PORT: int = int(os.environ.get("REDIS_PORT", "6379"))

RATE_LIMIT_REQUESTS: int = int(os.environ.get("RATE_LIMIT_REQUESTS", "10"))
RATE_LIMIT_WINDOW_SECONDS: float = float(os.environ.get("RATE_LIMIT_WINDOW", "1.0"))
RATE_KEY_TTL_SECONDS: int = 60  # Expire stale rate limit keys after 60s


class RateLimiter:
    """
    Sliding window rate limiter backed by Redis sorted sets.

    Each request from a client IP is recorded as a timestamped
    entry in a sorted set. The window is enforced by removing
    entries older than RATE_LIMIT_WINDOW_SECONDS before counting.
    """

    def __init__(self):
        self._redis: aioredis.Redis | None = None

    async def connect(self):
        """Initialize the async Redis connection pool."""
        self._redis = aioredis.from_url(
            f"redis://:{REDIS_PASSWORD}@{REDIS_HOST}:{REDIS_PORT}/0",
            encoding="utf-8",
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=3,
        )
        # Validate connectivity on startup
        await self._redis.ping()
        logger.info(f"RateLimiter connected to Redis at {REDIS_HOST}:{REDIS_PORT}")

    async def close(self):
        if self._redis:
            await self._redis.aclose()

    async def check(self, client_ip: str) -> Tuple[bool, float]:
        """
        Check whether client_ip is within the rate limit.

        Returns:
            (allowed: bool, retry_after: float)
            retry_after is 0.0 if allowed, else seconds until window resets
        """
        if self._redis is None:
            raise RuntimeError("RateLimiter.connect() not called")

        key = f"rate_limit:{client_ip}"
        now = time.monotonic_ns() / 1e9  # High-resolution float timestamp
        window_start = now - RATE_LIMIT_WINDOW_SECONDS

        # Atomic pipeline: remove old entries, add current, count, set TTL
        pipe = self._redis.pipeline(transaction=True)
        pipe.zremrangebyscore(key, "-inf", window_start)   # Slide window
        pipe.zadd(key, {str(now): now})                     # Record this request
        pipe.zcard(key)                                      # Count in window
        pipe.expire(key, RATE_KEY_TTL_SECONDS)               # Prevent stale key leak
        results = await pipe.execute()

        request_count: int = results[2]

        if request_count > RATE_LIMIT_REQUESTS:
            # Calculate when the oldest request in window expires
            oldest_entries = await self._redis.zrange(key, 0, 0, withscores=True)
            if oldest_entries:
                oldest_ts = oldest_entries[0][1]
                retry_after = round(RATE_LIMIT_WINDOW_SECONDS - (now - oldest_ts), 3)
            else:
                retry_after = RATE_LIMIT_WINDOW_SECONDS
            logger.debug(
                f"Rate limit exceeded: ip={client_ip} "
                f"count={request_count} retry_after={retry_after}s"
            )
            return False, max(0.0, retry_after)

        return True, 0.0
