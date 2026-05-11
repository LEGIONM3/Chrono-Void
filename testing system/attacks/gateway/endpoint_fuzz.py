# testing-system/attacks/gateway/endpoint_fuzz.py
# gw_002 — Directory/endpoint discovery with gobuster

import os
import re
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://chrono-gateway:8000")

# Known legitimate endpoints — finding these is expected
KNOWN_ENDPOINTS = {"/health", "/ws", "/api", "/openapi.json", "/docs", "/redoc"}


class EndpointFuzzAttack(BaseAttack):
    attack_id = "gw_002"
    metadata = AttackMetadata(
        id="gw_002",
        name="Endpoint Fuzzing (gobuster)",
        category="gateway",
        subcategory="reconnaissance",
        description="Discover hidden API endpoints using gobuster with common wordlist",
        tool="gobuster",
        cvss_score=4.3,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        mitre_id="T1595",
        mitre_name="Active Scanning",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=60,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        wordlist = "/usr/share/wordlists/dirb/common.txt"
        output_file = "/results/gw_002_raw.txt"

        cmd = [
            "gobuster", "dir",
            "-u", GATEWAY_URL,
            "-w", wordlist,
            "-o", output_file,
            "-t", "20",
            "--timeout", "5s",
            "-b", "404,403,405,301",
            "-q",
        ]

        output, returncode = await self.run_tool(cmd, ws_callback, timeout=90)

        # Parse discovered paths
        discovered = re.findall(r"(/[^\s]+)\s+\(Status:\s*(\d+)\)", output)

        unknown = [
            (path, code) for path, code in discovered
            if not any(path.startswith(k) for k in KNOWN_ENDPOINTS)
        ]

        await self.emit_separator(ws_callback)
        await self.emit_result(ws_callback, f"[GOBUSTER] Discovered {len(discovered)} paths total")

        if unknown:
            status = "PARTIAL"
            await self.emit_result(ws_callback, f"[UNKNOWN PATHS] {len(unknown)} unexpected paths found:")
            for path, code in unknown:
                await self.emit_result(ws_callback, f"  {path} → HTTP {code}")
            self.add_finding(
                "MEDIUM", "Unexpected endpoints discovered",
                f"gobuster found {len(unknown)} endpoints not in the known-good list",
                "\n".join(f"{p} ({c})" for p, c in unknown),
                "Review and remove undocumented endpoints. Implement allowlist routing.",
            )
        else:
            status = "BLOCKED"
            defense = "Explicit Nginx route definitions — unknown paths return 404"
            await self.emit_result(ws_callback, "[BLOCKED] Only known endpoints discovered — no hidden routes")
            self.add_finding(
                "INFO", "No hidden endpoints found",
                "gobuster found no unexpected paths beyond documented API",
                f"Known paths: {list(KNOWN_ENDPOINTS)}",
                "No action required",
            )

        defense = None if unknown else "Explicit Nginx route definitions — unknown paths return 404"
        return self.build_result(
            status=status,
            defense_triggered=defense,
            recommendation="Maintain an explicit route allowlist. Disable /docs and /redoc in production.",
        )
