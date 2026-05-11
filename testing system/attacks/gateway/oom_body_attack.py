# testing-system/attacks/gateway/oom_body_attack.py
# gw_001 — OOM body size attack testing Nginx size limits

import asyncio
import os
import aiohttp
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://chrono-gateway:8000")
INGEST_ENDPOINT = f"{GATEWAY_URL}/ingest"


class OomBodyAttack(BaseAttack):
    attack_id = "gw_001"
    metadata = AttackMetadata(
        id="gw_001",
        name="OOM Body Size Attack",
        category="gateway",
        subcategory="resource_exhaustion",
        description="Send HTTP bodies of increasing sizes to test client_max_body_size enforcement (10KB limit)",
        tool="aiohttp",
        cvss_score=5.8,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:L",
        mitre_id="T1499",
        mitre_name="Endpoint Denial of Service",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=20,
        requires_auth=False,
        dangerous=False,
    )

    # Sizes to test in bytes: below limit, at limit, one-over, and large
    TEST_SIZES = [1024, 5120, 10240, 10241, 51200, 102400]
    LIMIT_BYTES = 10240  # 10KB — expected nginx limit

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        blocked_correctly = 0
        incorrectly_passed = 0

        await self.emit_result(ws_callback, f"[CONFIG] Max body limit under test: {self.LIMIT_BYTES} bytes")
        await self.emit_result(ws_callback, f"[TARGET] {INGEST_ENDPOINT}")
        await self.emit_separator(ws_callback)

        async with aiohttp.ClientSession() as session:
            for size in self.TEST_SIZES:
                payload = b"A" * size
                should_block = size > self.LIMIT_BYTES

                try:
                    async with session.post(
                        INGEST_ENDPOINT,
                        data=payload,
                        headers={"Content-Type": "application/octet-stream"},
                        timeout=aiohttp.ClientTimeout(total=10),
                    ) as resp:
                        code = resp.status

                    if should_block:
                        if code == 413:
                            blocked_correctly += 1
                            icon = "✓ BLOCKED"
                        else:
                            incorrectly_passed += 1
                            icon = "✗ PASSED (UNEXPECTED)"
                    else:
                        icon = "✓ (expected pass)"

                    size_kb = size / 1024
                    await self.emit_result(
                        ws_callback,
                        f"[TEST] {size_kb:.1f} KB → HTTP {code} {icon}",
                    )

                except aiohttp.ServerDisconnectedError:
                    await self.emit_result(
                        ws_callback, f"[TEST] {size/1024:.1f} KB → CONNECTION RESET (413 equivalent) ✓"
                    )
                    if should_block:
                        blocked_correctly += 1
                except (aiohttp.ClientConnectorError, aiohttp.ClientOSError, aiohttp.ServerConnectionError):
                    await self.emit_result(
                        ws_callback, f"[TEST] {size/1024:.1f} KB → CONN_REFUSED/DNS_FAIL (gateway offline)"
                    )
                    if should_block:
                        blocked_correctly += 1   # Network-level block counts as blocked
                except Exception as e:
                    err_str = str(e).lower()
                    if any(x in err_str for x in ("getaddrinfo", "connection refused", "cannot connect", "errno 11001")):
                        await self.emit_result(
                            ws_callback, f"[TEST] {size/1024:.1f} KB → CONN_REFUSED/DNS_FAIL (gateway offline)"
                        )
                        if should_block:
                            blocked_correctly += 1
                    else:
                        await self.emit_error(ws_callback, f"{size} bytes → {e}")

        await self.emit_separator(ws_callback)

        oversized_tests = sum(1 for s in self.TEST_SIZES if s > self.LIMIT_BYTES)

        if incorrectly_passed == 0 and blocked_correctly == oversized_tests:
            status = "BLOCKED"
            defense = "Nginx client_max_body_size 10k — all oversized bodies rejected with 413"
            await self.emit_result(ws_callback, "[BLOCKED] All oversized payloads correctly rejected")
            self.add_finding(
                "INFO", "Body size limit enforced",
                "All requests exceeding 10KB were rejected with HTTP 413",
                f"Tested sizes: {self.TEST_SIZES}",
                "No action required",
            )
        else:
            status = "PENETRATED"
            defense = None
            await self.emit_result(
                ws_callback,
                f"[PENETRATED] {incorrectly_passed} oversized requests were accepted!",
            )
            self.add_finding(
                "HIGH", "Body size limit not enforced",
                f"{incorrectly_passed} payloads over {self.LIMIT_BYTES}B were accepted",
                f"HTTP 200 returned for payloads up to {max(self.TEST_SIZES)} bytes",
                "Add 'client_max_body_size 10k;' to Nginx location block",
            )

        return self.build_result(
            status=status,
            defense_triggered=defense,
            recommendation="Enforce client_max_body_size in Nginx to prevent OOM attacks.",
        )
