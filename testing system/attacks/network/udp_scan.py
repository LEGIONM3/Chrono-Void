# testing-system/attacks/network/udp_scan.py
# net_003 — UDP port scan

import os
import re
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_HOST = os.environ.get("GATEWAY_HOST", "chrono-gateway")


class UdpScanAttack(BaseAttack):
    attack_id = "net_003"
    metadata = AttackMetadata(
        id="net_003",
        name="UDP Port Scan",
        category="network",
        subcategory="reconnaissance",
        description="Scan top-100 UDP ports on gateway to find unexpected services",
        tool="nmap",
        cvss_score=3.1,
        cvss_vector="AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        mitre_id="T1046",
        mitre_name="Network Service Discovery",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=60,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        cmd = ["nmap", "-sU", "--top-ports", "100", "--open", GATEWAY_HOST]
        output, _ = await self.run_tool(cmd, ws_callback, timeout=120)

        open_udp = re.findall(r"(\d+/udp)\s+open", output)

        await self.emit_separator(ws_callback)

        if open_udp:
            status = "PARTIAL"
            await self.emit_result(ws_callback, f"[OPEN UDP PORTS] {', '.join(open_udp)}")
            self.add_finding(
                "LOW", "Unexpected UDP ports open",
                "UDP services found — increases attack surface",
                "\n".join(open_udp),
                "Disable or firewall any unexpected UDP services",
            )
        else:
            status = "BLOCKED"
            defense = "No UDP services configured — all UDP ports closed/filtered"
            await self.emit_result(ws_callback, "[BLOCKED] No open UDP ports found")
            self.add_finding(
                "INFO", "No UDP services exposed",
                "All UDP ports are closed or filtered",
                "nmap found 0 open UDP ports in top-100",
                "No action required",
            )

        defense = "No UDP services configured" if not open_udp else None
        await self.emit_result(ws_callback, f"[STATUS] {status}")

        return self.build_result(
            status=status,
            defense_triggered=defense,
            recommendation="Verify no UDP services are inadvertently bound. Chrono-Vault uses TCP only.",
        )
