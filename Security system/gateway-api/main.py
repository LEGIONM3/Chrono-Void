# gateway-api/main.py
# ============================================================
# Chrono-Vault V3.0 — Zero-Trust Gateway API
#
# Responsibilities:
#   - WebSocket ingress for client queries
#   - Rate limiting (via rate_limiter.py)
#   - Session pinning (via session_manager.py)
#   - Forwards authenticated requests to ai-pipeline
# ============================================================

import os
import uuid
import logging
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from rate_limiter import RateLimiter
from session_manager import SessionManager
from auth import EnclaveClient

# ── Configuration ─────────────────────────────────────────────
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
ENCLAVE_URL = os.environ.get("ENCLAVE_URL", "http://chrono-enclave:8400")
# R-2 / A-2 FIX: Read from env — no longer hardcoded to wrong port
PIPELINE_URL = os.environ.get("PIPELINE_URL", "http://chrono-pipeline:8080")

# R-8: Trusted CIDR ranges for proxy IP extraction
_TRUSTED_PROXY_PREFIXES = ("172.", "10.", "192.168.", "127.")


def get_trusted_client_ip(request) -> str:
    """
    Extract the real client IP, respecting X-Real-IP from trusted proxies only.

    If the TCP peer is a private/loopback address (i.e., a reverse proxy),
    and X-Real-IP is set, trust X-Real-IP. Otherwise use the TCP peer address.
    This prevents untrusted clients from spoofing their IP via the header.
    """
    peer = request.client.host if request.client else "unknown"
    x_real = request.headers.get("X-Real-IP")
    if x_real and peer.startswith(_TRUSTED_PROXY_PREFIXES):
        return x_real
    return peer

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("chrono.gateway")

# ── Application Lifecycle ─────────────────────────────────────
rate_limiter: RateLimiter
session_manager: SessionManager
enclave_client: EnclaveClient


@asynccontextmanager
async def lifespan(app: FastAPI):
    global rate_limiter, session_manager, enclave_client
    logger.info("Gateway starting — connecting to Redis and Enclave...")

    rate_limiter = RateLimiter()
    await rate_limiter.connect()

    session_manager = SessionManager()
    await session_manager.connect()

    enclave_client = EnclaveClient(ENCLAVE_URL)

    logger.info("Gateway ready.")
    yield

    logger.info("Gateway shutting down...")
    await rate_limiter.close()
    await session_manager.close()


# ── FastAPI App ───────────────────────────────────────────────
app = FastAPI(
    title="Chrono-Vault Gateway",
    version="3.0.0",
    lifespan=lifespan,
)

# R-1 FIX: CORS allowlist from ALLOWED_ORIGINS env var — no wildcard
_raw_origins = os.environ.get("ALLOWED_ORIGINS", "https://localhost")
_allowed_origins = [o.strip() for o in _raw_origins.split(",") if o.strip()] or ["https://localhost"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "X-Session-Token", "X-Real-IP"],
)


# ── Health endpoint (unauthenticated) ─────────────────────────
@app.get("/health")
async def health():
    return {"status": "healthy", "service": "chrono-gateway", "version": "3.0.0"}


# ── Enclave public key proxy ──────────────────────────────────
@app.get("/enclave/public-key")
async def get_enclave_public_key():
    """Proxy the enclave's current ML-KEM public key to clients."""
    try:
        key_data = await enclave_client.get_current_public_key()
        return JSONResponse(content=key_data)
    except Exception as e:
        logger.error(f"Failed to fetch enclave public key: {e}")
        raise HTTPException(status_code=503, detail="Enclave unavailable")


# ── WebSocket endpoint ────────────────────────────────────────
@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    # R-8: Use proxy-aware IP extraction
    client_ip = get_trusted_client_ip(websocket)
    session_id = str(uuid.uuid4())

    await websocket.accept()
    logger.info(f"WebSocket connection accepted: session={session_id} ip={client_ip}")

    try:
        # Rate limit check
        allowed, retry_after = await rate_limiter.check(client_ip)
        if not allowed:
            await websocket.send_json({
                "error": "rate_limited",
                "retry_after_seconds": retry_after,
            })
            await websocket.close(code=4029)
            logger.warning(f"Rate limit exceeded for ip={client_ip}")
            return

        # Register session (pins IP)
        await session_manager.register(session_id, client_ip)

        async for message in websocket.iter_json():
            query = message.get("query", "").strip()
            if not query:
                await websocket.send_json({"error": "empty_query"})
                continue

            # Validate session IP hasn't changed
            if not await session_manager.validate(session_id, client_ip):
                await websocket.send_json({"error": "session_hijacking_detected"})
                await websocket.close(code=4003)
                logger.warning(f"Session hijacking attempt: session={session_id}")
                return

            # Forward to AI pipeline
            async with httpx.AsyncClient(timeout=120.0) as client:
                try:
                    response = await client.post(
                        f"{PIPELINE_URL}/process",
                        json={"query": query, "session_id": session_id},
                    )
                    result = response.json()
                    await websocket.send_json(result)
                except httpx.TimeoutException:
                    await websocket.send_json({"error": "pipeline_timeout"})
                except Exception as e:
                    logger.error(f"Pipeline request failed: {e}")
                    await websocket.send_json({"error": "pipeline_unavailable"})

    except WebSocketDisconnect:
        logger.info(f"WebSocket disconnected: session={session_id}")
    finally:
        await session_manager.deregister(session_id)
