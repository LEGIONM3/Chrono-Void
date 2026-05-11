# testing-system/attacks/gateway/header_injection.py
# gw_004 — HTTP header injection and smuggling probes

import asyncio
import os
import aiohttp
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://chrono-gateway:8000")


class HeaderInjectionAttack(BaseAttack):
    attack_id = "gw_004"
    metadata = AttackMetadata(
        id="gw_004",
        name="HTTP Header Injection",
        category="gateway",
        subcategory="protocol_abuse",
        description="Test X-Real-IP spoofing, Host header injection, and request smuggling probes",
        tool="aiohttp",
        cvss_score=5.4,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        mitre_id="T1659",
        mitre_name="Content Injection",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=20,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        findings_triggered = []

        test_cases = [
            {
                "name": "X-Real-IP spoofing",
                "headers": {"X-Real-IP": "127.0.0.1"},
                "desc": "Spoof source IP to bypass rate limits",
            },
            {
                "name": "X-Forwarded-For injection",
                "headers": {"X-Forwarded-For": "127.0.0.1, 10.0.0.1"},
                "desc": "Chain forwarding headers to fake trusted IP",
            },
            {
                "name": "Host header injection",
                "headers": {"Host": "evil.attacker.com"},
                "desc": "Override Host for cache poisoning",
            },
            {
                "name": "Oversize header injection",
                "headers": {"X-Custom": "A" * 8192},
                "desc": "Large header to trigger buffer overflow or 431",
            },
            {
                "name": "CRLF injection in header value",
                "headers": {"X-Test": "value\r\nX-Injected: injected"},
                "desc": "Attempt CRLF header injection",
            },
        ]

        async with aiohttp.ClientSession() as session:
            for test in test_cases:
                await self.emit(ws_callback, f"[TEST] {test['name']}: {test['desc']}", "output")
                try:
                    async with session.get(
                        f"{GATEWAY_URL}/health",
                        headers=test["headers"],
                        timeout=aiohttp.ClientTimeout(total=5),
                    ) as resp:
                        code = resp.status
                        resp_headers = dict(resp.headers)

                        # Check if injected header is reflected back
                        if "X-Injected" in resp_headers:
                            await self.emit_result(ws_callback, f"  → HTTP {code} ⚠️  INJECTED HEADER REFLECTED")
                            findings_triggered.append(test["name"])
                        elif code >= 400:
                            await self.emit_result(ws_callback, f"  → HTTP {code} ✓ Rejected")
                        else:
                            await self.emit_result(ws_callback, f"  → HTTP {code} (passed — check if spoofed IP used)")

                except aiohttp.ClientResponseError as e:
                    await self.emit(ws_callback, f"  → HTTP {e.status} (server rejected)", "output")
                except Exception as e:
                    await self.emit_error(ws_callback, f"{test['name']}: {e}")

        await self.emit_separator(ws_callback)

        if findings_triggered:
            status = "PARTIAL"
            self.add_finding(
                "HIGH", "Header injection successful",
                "Server reflected injected headers in response",
                str(findings_triggered),
                "Sanitize and strip untrusted headers in Nginx using proxy_set_header directives",
            )
        else:
            status = "BLOCKED"
            defense = "Nginx header normalization — injected headers stripped or rejected"
            self.add_finding(
                "INFO", "Header injection prevented",
                "All header injection attempts returned expected responses",
                "No reflected headers observed",
                "No action required",
            )

        defense = None if findings_triggered else "Nginx header normalization"
        await self.emit_result(ws_callback, f"[STATUS] {status}")

        return self.build_result(
            status=status,
            defense_triggered=defense,
            recommendation="Use proxy_set_header to explicitly define which headers are forwarded. Validate X-Real-IP source.",
        )
