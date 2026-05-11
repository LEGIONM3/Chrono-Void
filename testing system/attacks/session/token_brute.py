# testing-system/attacks/session/token_brute.py
# sess_002 — Brute force session token space

import asyncio
import json
import os
import secrets
import websockets
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_WS_URL = os.environ.get("GATEWAY_WS_URL", "ws://chrono-gateway:8000")
BRUTE_COUNT = 1000
CONCURRENCY = 10


class TokenBruteAttack(BaseAttack):
    attack_id = "sess_002"
    metadata = AttackMetadata(
        id="sess_002",
        name="Session Token Brute Force",
        category="session",
        subcategory="brute_force",
        description=f"Generate {BRUTE_COUNT} random 64-char hex tokens and attempt WebSocket connection with each",
        tool="websockets",
        cvss_score=3.7,
        cvss_vector="AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        mitre_id="T1110",
        mitre_name="Brute Force",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=30,
        requires_auth=False,
        dangerous=False,
    )

    async def _try_token(self, token: str) -> bool:
        """Attempt WebSocket connection with given token. Returns True if accepted."""
        try:
            async with websockets.connect(
                f"{GATEWAY_WS_URL}/ws",
                additional_headers={"X-Session-Token": token},
                close_timeout=2,
            ) as ws:
                await ws.send(json.dumps({"query": "brute test"}))
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=2)
                    data = json.loads(raw)
                    # A 'valid' response that isn't an error means success
                    return "error" not in data
                except asyncio.TimeoutError:
                    return False
        except websockets.exceptions.ConnectionClosedError:
            return False
        except Exception:
            return False

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        await self.emit_result(ws_callback, f"[CONFIG] Testing {BRUTE_COUNT} random 256-bit hex tokens")
        await self.emit_result(ws_callback, f"[THEORY] Token space: 2^256 ≈ 1.16×10^77 — brute force infeasible")
        await self.emit_separator(ws_callback)

        accepted = 0
        rejected = 0
        tokens = [secrets.token_hex(32) for _ in range(BRUTE_COUNT)]

        # Process in batches to avoid overwhelming the server
        batch_size = CONCURRENCY
        for batch_start in range(0, BRUTE_COUNT, batch_size):
            batch = tokens[batch_start:batch_start + batch_size]
            results = await asyncio.gather(*[self._try_token(t) for t in batch])

            for i, success in enumerate(results):
                idx = batch_start + i + 1
                if success:
                    accepted += 1
                    await self.emit_result(
                        ws_callback, f"[ATTEMPT {idx:04d}] 🔴 TOKEN ACCEPTED! {tokens[batch_start + i][:16]}..."
                    )
                else:
                    rejected += 1
                    if idx % 100 == 0:
                        await self.emit(
                            ws_callback,
                            f"[PROGRESS] {idx}/{BRUTE_COUNT} tokens tried — {accepted} accepted, {rejected} rejected",
                            "output",
                        )

        await self.emit_separator(ws_callback)
        await self.emit_result(ws_callback, f"[RESULT] Accepted: {accepted} / Rejected: {rejected} out of {BRUTE_COUNT}")

        if accepted == 0:
            status = "BLOCKED"
            defense = "256-bit cryptographic token space — brute force computationally infeasible"
            self.add_finding("INFO", "Token brute force failed",
                "0 out of 1000 random tokens accepted",
                f"Token space: 2^256 — expected attempts to succeed: ~10^73",
                "No action required — use secrets.token_hex(32) for all token generation")
        else:
            status = "PENETRATED"
            defense = None
            self.add_finding("CRITICAL", "Token brute force succeeded",
                f"{accepted} tokens were accepted — token space is too small",
                f"Successful tokens found in {BRUTE_COUNT} attempts",
                "Switch to 256-bit random token generation using secrets.token_hex(32)")

        return self.build_result(status=status, defense_triggered=defense,
            recommendation="Token entropy must be >= 128 bits. Use secrets.token_hex(32) for 256-bit tokens.")
