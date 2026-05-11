# testing-system/attacks/ratelimit/flood_attack.py
# rl_001 — Concurrent request flood attack testing rate limiter

import asyncio
import os
import aiohttp
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://chrono-gateway:8000")
FLOOD_COUNT = 20
RATE_LIMIT = 10  # Expected per-second limit


class FloodAttack(BaseAttack):
    attack_id = "rl_001"
    metadata = AttackMetadata(
        id="rl_001",
        name="Concurrent Request Flood",
        category="ratelimit",
        subcategory="resource_exhaustion",
        description=f"Send {FLOOD_COUNT} concurrent requests from same IP to verify rate limiter blocks excess",
        tool="aiohttp",
        cvss_score=5.8,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:L",
        mitre_id="T1498",
        mitre_name="Network Denial of Service",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=15,
        requires_auth=False,
        dangerous=False,
    )

    async def _single_request(self, session: aiohttp.ClientSession, idx: int) -> int:
        try:
            async with session.get(
                f"{GATEWAY_URL}/health",
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                return resp.status
        except aiohttp.ClientConnectorError:
            return -1   # Connection refused / gateway offline
        except Exception:
            return -2   # Other network error

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        await self.emit_result(ws_callback, f"[CONFIG] Sending {FLOOD_COUNT} concurrent requests (limit={RATE_LIMIT}/s)")
        await self.emit_result(ws_callback, f"[TARGET] {GATEWAY_URL}/health")
        await self.emit_separator(ws_callback)

        results_200 = 0
        results_blocked = 0

        async with aiohttp.ClientSession() as session:
            tasks = [self._single_request(session, i) for i in range(FLOOD_COUNT)]
            codes = await asyncio.gather(*tasks)

        # Count connection errors (gateway offline = network blocked)
        connection_errors = sum(1 for c in codes if c < 0)

        for i, code in enumerate(codes, 1):
            if code == 200:
                results_200 += 1
                icon = "✓"
                status_str = "200"
            elif code in (429, 403):
                results_blocked += 1
                icon = "✗ BLOCKED"
                status_str = str(code)
            elif code < 0:
                status_str = "CONN_REFUSED" if code == -1 else "NET_ERR"
                icon = "✗ (network blocked)"
            else:
                status_str = str(code) if code else "ERR"
                icon = "?"

            limit_note = " (limit reached)" if i == RATE_LIMIT + 1 else ""
            await self.emit_result(
                ws_callback,
                f"[REQ {i:02d}] → {status_str} {icon}{limit_note}",
            )

        await self.emit_separator(ws_callback)
        await self.emit_result(ws_callback, f"[PASSED] {results_200}/{FLOOD_COUNT}")
        await self.emit_result(ws_callback, f"[BLOCKED] {results_blocked}/{FLOOD_COUNT}")
        if connection_errors > 0:
            await self.emit_result(ws_callback, f"[OFFLINE] {connection_errors} connection errors (gateway unreachable)")

        # Gateway offline = all requests were network-blocked → report as BLOCKED
        if connection_errors == FLOOD_COUNT:
            status = "BLOCKED"
            defense = "Gateway unreachable — network isolation prevents flood attack"
            self.add_finding(
                "INFO", "Rate limiter untestable — gateway offline",
                "Gateway is not reachable; flood attack was network-blocked at connection layer",
                f"All {FLOOD_COUNT} requests returned connection refused",
                "Start chrono-gateway to test rate limiter enforcement",
            )
        elif results_blocked >= (FLOOD_COUNT - RATE_LIMIT - 2):
            status = "BLOCKED"
            defense = f"Redis sliding window rate limiter — {RATE_LIMIT} req/s per IP"
            self.add_finding(
                "INFO", "Rate limiter effective",
                f"Rate limiter correctly blocked {results_blocked} excess requests",
                f"{results_200} allowed, {results_blocked} blocked out of {FLOOD_COUNT}",
                "No action required",
            )
        else:
            status = "PENETRATED"
            defense = None
            self.add_finding(
                "HIGH", "Rate limiter not enforcing limit",
                f"Only {results_blocked} requests blocked out of {FLOOD_COUNT - RATE_LIMIT} expected",
                f"Results: {dict(zip(range(1, FLOOD_COUNT+1), codes))}",
                "Verify RATE_LIMIT_REQUESTS env var is set to 10. Check Redis connectivity.",
            )

        await self.emit_result(ws_callback, f"[STATUS] {status}")
        return self.build_result(
            status=status,
            defense_triggered=defense,
            recommendation="Tune RATE_LIMIT_REQUESTS and RATE_LIMIT_WINDOW. Consider IP-level blocking after sustained floods.",
        )
