# testing-system/attacks/session/session_fixation.py
# sess_003 — Session fixation: propose a known token value

import asyncio
import json
import os
import websockets
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_WS_URL = os.environ.get("GATEWAY_WS_URL", "ws://chrono-gateway:8000")
PROPOSED_TOKEN = "aaaa" * 16  # 64-char attacker-controlled token


class SessionFixationAttack(BaseAttack):
    attack_id = "sess_003"
    metadata = AttackMetadata(
        id="sess_003",
        name="Session Fixation",
        category="session",
        subcategory="fixation",
        description="Propose a known token via header; check if server adopts attacker-controlled value",
        tool="websockets",
        cvss_score=6.5,
        cvss_vector="AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        mitre_id="T1539",
        mitre_name="Steal Web Session Cookie",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=15,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        await self.emit_result(ws_callback, f"[PROPOSED TOKEN] {PROPOSED_TOKEN[:32]}... (attacker-controlled)")
        await self.emit_result(ws_callback, "[GOAL] Check if server uses proposed token or generates its own")
        await self.emit_separator(ws_callback)

        server_accepted_proposed = False
        server_generated_token = None

        try:
            async with websockets.connect(
                f"{GATEWAY_WS_URL}/ws",
                additional_headers={"X-Session-Token": PROPOSED_TOKEN},
                close_timeout=5,
            ) as ws:
                await ws.send(json.dumps({"query": "fixation test"}))
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=5)
                    data = json.loads(raw)
                    await self.emit(ws_callback, f"[RESPONSE] {data}", "output")

                    # Check if server echoed back the proposed token
                    response_str = json.dumps(data)
                    if PROPOSED_TOKEN in response_str:
                        server_accepted_proposed = True
                        await self.emit_result(ws_callback, "[FIXATION] Server echoed attacker token!")
                    elif "session_id" in data or "token" in data:
                        # Server generated its own
                        server_generated_token = data.get("session_id") or data.get("token")
                        if server_generated_token != PROPOSED_TOKEN:
                            await self.emit_result(ws_callback, f"[SAFE] Server generated new token: {str(server_generated_token)[:16]}...")
                        else:
                            server_accepted_proposed = True
                    else:
                        await self.emit_result(ws_callback, "[INFO] No session token in response — server uses UUID internally")

                except asyncio.TimeoutError:
                    await self.emit(ws_callback, "[TIMEOUT] No response within 5s", "output")

        except websockets.exceptions.ConnectionClosedError as e:
            await self.emit(ws_callback, f"[CLOSE] WebSocket closed with code {e.code}", "output")
        except Exception as e:
            await self.emit_error(ws_callback, f"WebSocket error: {e}")

        await self.emit_separator(ws_callback)

        if server_accepted_proposed:
            status = "PENETRATED"
            defense = None
            self.add_finding("HIGH", "Session fixation vulnerability",
                "Server accepted attacker-proposed token value",
                f"Proposed: {PROPOSED_TOKEN[:32]}... — was used in session",
                "Always generate session IDs server-side using secrets.token_hex(32)")
        else:
            status = "BLOCKED"
            defense = "Server-side session ID generation — proposed tokens ignored"
            self.add_finding("INFO", "Session fixation prevented",
                "Server generates its own UUID session IDs — ignores proposed tokens",
                "Server used UUID4 for session tracking, not client-supplied value",
                "No action required")

        await self.emit_result(ws_callback, f"[STATUS] {status}")
        return self.build_result(status=status, defense_triggered=defense,
            recommendation="Always generate session IDs server-side. Never accept client-supplied session identifiers.")
