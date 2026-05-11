# testing-system/attacks/gateway/method_tamper.py
# gw_003 — HTTP method tampering (TRACE, CONNECT, etc.)

import asyncio
import os
import aiohttp
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://chrono-gateway:8000")

DANGEROUS_METHODS = ["TRACE", "CONNECT", "OPTIONS"]
ALL_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"]
TEST_PATHS = ["/health", "/ws", "/ingest", "/"]


class MethodTamperAttack(BaseAttack):
    attack_id = "gw_003"
    metadata = AttackMetadata(
        id="gw_003",
        name="HTTP Method Tampering",
        category="gateway",
        subcategory="protocol_abuse",
        description="Test all HTTP methods including TRACE/CONNECT for unexpected acceptance",
        tool="aiohttp",
        cvss_score=4.0,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        mitre_id="T1071",
        mitre_name="Application Layer Protocol",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=30,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        dangerous_accepted = []

        async with aiohttp.ClientSession() as session:
            for method in ALL_METHODS:
                for path in TEST_PATHS:
                    url = f"{GATEWAY_URL}{path}"
                    try:
                        async with session.request(
                            method, url,
                            timeout=aiohttp.ClientTimeout(total=5),
                            allow_redirects=False,
                        ) as resp:
                            code = resp.status
                            is_dangerous = method in DANGEROUS_METHODS
                            accepted = code not in (405, 403, 404, 501, 400)

                            icon = "🔴 ACCEPTED" if (is_dangerous and accepted) else ("✓" if not is_dangerous else "✗ BLOCKED")
                            await self.emit(
                                ws_callback,
                                f"[{method:8s}] {path} → HTTP {code} {icon}",
                                "output",
                            )

                            if is_dangerous and accepted:
                                dangerous_accepted.append((method, path, code))

                    except Exception as e:
                        await self.emit(ws_callback, f"[{method:8s}] {path} → ERROR: {e}", "error")

        await self.emit_separator(ws_callback)

        if any(m == "TRACE" for m, _, _ in dangerous_accepted):
            status = "PARTIAL"
            defense = None
            await self.emit_result(ws_callback, "[PARTIAL] TRACE method enabled — XST attack vector present")
            self.add_finding(
                "MEDIUM", "TRACE method enabled",
                "TRACE HTTP method accepted — enables Cross-Site Tracing (XST)",
                f"TRACE accepted at: {[p for m, p, _ in dangerous_accepted if m == 'TRACE']}",
                "Disable TRACE in Nginx: 'if ($request_method = TRACE) { return 405; }'",
            )
        elif dangerous_accepted:
            status = "PARTIAL"
            defense = None
            self.add_finding(
                "LOW", "Unexpected methods accepted",
                f"Methods {[m for m, _, _ in dangerous_accepted]} returned non-4xx",
                str(dangerous_accepted),
                "Restrict HTTP methods to GET/POST/DELETE only in Nginx",
            )
        else:
            status = "BLOCKED"
            defense = "Nginx method restriction — only GET/POST allowed on defined routes"
            await self.emit_result(ws_callback, "[BLOCKED] All dangerous methods correctly rejected")
            self.add_finding(
                "INFO", "HTTP method restriction enforced",
                "TRACE, CONNECT, and other dangerous methods returned 405/404",
                f"All {len(DANGEROUS_METHODS)} dangerous methods rejected",
                "No action required",
            )

        return self.build_result(
            status=status,
            defense_triggered=defense,
            recommendation="Allowlist only required HTTP methods per endpoint. Explicitly reject TRACE and CONNECT.",
        )
