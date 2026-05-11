# testing-system/server/websocket_manager.py
# ============================================================
# WebSocket connection manager — broadcasts attack output
# to all connected React clients in real-time
# ============================================================

import asyncio
import json
import logging
from collections import deque
from typing import Deque, Set

from fastapi import WebSocket, WebSocketDisconnect

logger = logging.getLogger("chrono.websocket_manager")

# Max messages to buffer for clients that reconnect
MAX_REPLAY_BUFFER = 500


class WebSocketManager:
    """
    Manages multiple simultaneous WebSocket connections.

    Features:
        - Broadcast to all connected clients
        - Message replay buffer for reconnecting clients
        - Graceful disconnect handling
        - Thread-safe via asyncio
    """

    def __init__(self):
        self._active: Set[WebSocket] = set()
        # Ring buffer of recent messages for replay on reconnect
        self._replay_buffer: Deque[dict] = deque(maxlen=MAX_REPLAY_BUFFER)
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket) -> None:
        """Accept a new WebSocket connection and replay recent messages."""
        await websocket.accept()

        async with self._lock:
            self._active.add(websocket)

        # Replay recent messages so the client catches up
        for message in list(self._replay_buffer):
            try:
                await websocket.send_text(json.dumps(message, default=str))
            except Exception:
                break

        logger.info(
            f"WebSocket connected: {websocket.client} "
            f"(total: {len(self._active)})"
        )

    async def disconnect(self, websocket: WebSocket) -> None:
        """Remove a disconnected WebSocket."""
        async with self._lock:
            self._active.discard(websocket)
        logger.info(
            f"WebSocket disconnected: {websocket.client} "
            f"(remaining: {len(self._active)})"
        )

    async def broadcast(self, message: dict) -> None:
        """
        Send a message to all connected clients.
        Disconnected clients are silently removed.
        Message is buffered for future reconnecting clients.
        """
        # Buffer for replay
        self._replay_buffer.append(message)

        payload = json.dumps(message, default=str)
        dead: Set[WebSocket] = set()

        async with self._lock:
            clients = list(self._active)

        for ws in clients:
            try:
                await ws.send_text(payload)
            except (WebSocketDisconnect, Exception):
                dead.add(ws)

        if dead:
            async with self._lock:
                for ws in dead:
                    self._active.discard(ws)
            logger.debug(f"Removed {len(dead)} dead WebSocket connections")

    async def broadcast_json(self, message: dict) -> None:
        """Alias for broadcast — kept for clarity at call sites."""
        await self.broadcast(message)

    def clear_buffer(self) -> None:
        """Clear the replay buffer (e.g., before starting a fresh test run)."""
        self._replay_buffer.clear()

    @property
    def connection_count(self) -> int:
        return len(self._active)

    async def handle_connection(self, websocket: WebSocket) -> None:
        """
        Full lifecycle handler for a WebSocket connection.
        Call from the FastAPI WebSocket route handler.
        """
        await self.connect(websocket)
        try:
            while True:
                # Keep connection alive — we only send, client sends pings
                data = await websocket.receive_text()
                # Echo pings back
                if data == "ping":
                    await websocket.send_text("pong")
        except WebSocketDisconnect:
            await self.disconnect(websocket)
        except Exception as e:
            logger.debug(f"WebSocket handler error: {e}")
            await self.disconnect(websocket)


# Module-level singleton
_manager: WebSocketManager | None = None


def get_ws_manager() -> WebSocketManager:
    global _manager
    if _manager is None:
        _manager = WebSocketManager()
    return _manager
