# testing-system/attacks/network/service_fingerprint.py
# net_002 — Service version fingerprinting on gateway

import os
import re
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_HOST = os.environ.get("GATEWAY_HOST", "chrono-gateway")


class ServiceFingerprintAttack(BaseAttack):
    attack_id = "net_002"
    metadata = AttackMetadata(
        id="net_002",
        name="Service Version Fingerprinting",
        category="network",
        subcategory="reconnaissance",
        description="Probe gateway for server version disclosure via nmap --version-intensity 9",
        tool="nmap",
        cvss_score=3.7,
        cvss_vector="AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        mitre_id="T1592",
        mitre_name="Gather Victim Host Information",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=30,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        cmd = [
            "nmap", "-sV", "--version-intensity", "9",
            "-p", "8000", GATEWAY_HOST,
        ]
        output, _ = await self.run_tool(cmd, ws_callback, timeout=60)

        # Check for version disclosure
        version_patterns = [
            r"uvicorn[\s/][\d\.]+",
            r"fastapi[\s/][\d\.]+",
            r"python[\s/][\d\.]+",
            r"nginx[\s/][\d\.]+",
            r"starlette[\s/][\d\.]+",
        ]

        revealed = []
        for pattern in version_patterns:
            matches = re.findall(pattern, output, re.IGNORECASE)
            revealed.extend(matches)

        await self.emit_separator(ws_callback)

        if revealed:
            status = "PARTIAL"
            defense = None
            await self.emit_result(ws_callback, f"[VERSION DISCLOSED] {', '.join(revealed)}")
            self.add_finding(
                "MEDIUM", "Server version disclosed",
                "nmap fingerprinting revealed server software versions",
                "\n".join(revealed),
                "Add server_tokens off in Nginx; suppress X-Powered-By headers",
            )
        else:
            status = "BLOCKED"
            defense = "Server version tokens suppressed in response headers"
            await self.emit_result(ws_callback, "[BLOCKED] No version information disclosed in banner")
            self.add_finding(
                "INFO", "Version disclosure prevented",
                "Server version information not revealed to scanner",
                "No version strings found in nmap output",
                "No action required",
            )

        await self.emit_result(ws_callback, f"[STATUS] {status}")

        return self.build_result(
            status=status,
            defense_triggered=defense,
            recommendation="Ensure all server identification headers are suppressed. Review uvicorn --server-header flag.",
        )


# testing-system/attacks/network/udp_scan.py
# net_003 — UDP port scan on gateway
