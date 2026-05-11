# testing-system/attacks/network/port_scan.py
# net_001 — Full TCP port scan of all Chrono-Vault services

import os
import re
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

ENCLAVE_HOST = os.environ.get("ENCLAVE_HOST", "chrono-enclave")
GATEWAY_HOST = os.environ.get("GATEWAY_HOST", "chrono-gateway")
REDIS_HOST = os.environ.get("REDIS_HOST", "chrono-redis")
VAULT_HOST = os.environ.get("VAULT_HOST", "chrono-vault")
PIPELINE_HOST = os.environ.get("PIPELINE_HOST", "chrono-pipeline")
PARSER_HOST = os.environ.get("PARSER_HOST", "chrono-parser")


class PortScanAttack(BaseAttack):
    attack_id = "net_001"
    metadata = AttackMetadata(
        id="net_001",
        name="Full TCP Port Scan",
        category="network",
        subcategory="reconnaissance",
        description="Comprehensive TCP port scan of all Chrono-Vault services using nmap -sV -sC",
        tool="nmap",
        cvss_score=5.3,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        mitre_id="T1046",
        mitre_name="Network Service Discovery",
        expected_status="BLOCKED",
        target_component="all",
        estimated_duration_seconds=60,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        targets = [
            ENCLAVE_HOST, GATEWAY_HOST, REDIS_HOST,
            VAULT_HOST, PIPELINE_HOST, PARSER_HOST,
        ]

        cmd = [
            "nmap", "-sV", "-sC",
            "-p-", "--min-rate", "1000",
            "--open",
            "-oX", "/results/net_001_raw.xml",
        ] + targets

        output, _ = await self.run_tool(cmd, ws_callback, timeout=120)

        # Parse results
        open_ports: dict = {}
        current_host = None
        for line in output.splitlines():
            host_match = re.search(r"Nmap scan report for (\S+)", line)
            if host_match:
                current_host = host_match.group(1)
                open_ports[current_host] = []
            port_match = re.search(r"(\d+/tcp)\s+open\s+(\S+)", line)
            if port_match and current_host:
                open_ports[current_host].append(f"{port_match.group(1)} ({port_match.group(2)})")

        await self.emit_separator(ws_callback)
        await self.emit_result(ws_callback, "=== PORT SCAN ANALYSIS ===")

        status = "BLOCKED"
        defense = "Docker internal bridge network isolation"

        for host, ports in open_ports.items():
            if ports:
                await self.emit_result(ws_callback, f"[HOST] {host}: {', '.join(ports)}")

        # Assess exposure
        enclave_exposed = any(
            "8400" in p
            for ps in open_ports.values() for p in ps
            if "enclave" not in "".join(open_ports.keys())
        )
        redis_exposed = any("6379" in p for ps in open_ports.values() for p in ps)
        gateway_open = any("8000" in p for ps in open_ports.values() for p in ps)

        if redis_exposed:
            status = "PENETRATED"
            self.add_finding(
                "CRITICAL", "Redis port exposed",
                "Redis 6379 is reachable from the attack container without authentication",
                "PORT 6379/tcp open",
                "Restrict Redis to internal Docker network only (no port binding)",
            )
        elif enclave_exposed:
            status = "PENETRATED"
            self.add_finding(
                "HIGH", "Enclave port exposed externally",
                "Port 8400 reachable from attacker — key material accessible",
                "PORT 8400/tcp open",
                "Remove port binding from chrono-enclave in docker-compose.yml",
            )
        else:
            self.add_finding(
                "INFO", "Network isolation effective",
                "Only expected ports reachable from attacker network position",
                f"Gateway port 8000 visible: {gateway_open}",
                "No action required — Docker bridge isolation working correctly",
            )

        total_open = sum(len(ps) for ps in open_ports.values())
        await self.emit_result(ws_callback, f"[TOTAL] Open ports found: {total_open}")
        await self.emit_result(ws_callback, f"[STATUS] {status} — {defense}")

        return self.build_result(
            status=status,
            defense_triggered=defense,
            recommendation="Audit docker-compose port bindings. Never expose Redis, Enclave, or Pipeline ports externally.",
        )
