# testing-system/attacks/container/trivy_scan.py
# cont_001 — Trivy vulnerability scan of all container images

import asyncio
import json
import os
import re
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

IMAGES = [
    "chrono-enclave",
    "chrono-gateway",
    "chrono-pipeline",
    "chrono-vault",
    "chrono-parser",
]


class TrivyScanAttack(BaseAttack):
    attack_id = "cont_001"
    metadata = AttackMetadata(
        id="cont_001",
        name="Container CVE Scan (Trivy)",
        category="container",
        subcategory="vulnerability_scan",
        description="Scan all Chrono-Vault Docker images for CRITICAL and HIGH CVEs using Trivy",
        tool="trivy",
        cvss_score=7.8,
        cvss_vector="AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        mitre_id="T1190",
        mitre_name="Exploit Public-Facing Application",
        expected_status="BLOCKED",
        target_component="all",
        estimated_duration_seconds=120,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        total_critical = 0
        total_high = 0
        image_results = {}

        for image in IMAGES:
            await self.emit_result(ws_callback, f"\n[SCANNING] {image}...")

            cmd = [
                "trivy", "image",
                "--format", "json",
                "--severity", "CRITICAL,HIGH",
                "--no-progress",
                "--quiet",
                image,
            ]

            output, returncode = await self.run_tool(cmd, ws_callback, timeout=180)

            critical = 0
            high = 0

            try:
                # Trivy JSON output
                data = json.loads(output)
                results = data.get("Results", [])
                for result in results:
                    vulns = result.get("Vulnerabilities") or []
                    for v in vulns:
                        severity = v.get("Severity", "")
                        if severity == "CRITICAL":
                            critical += 1
                        elif severity == "HIGH":
                            high += 1
            except (json.JSONDecodeError, KeyError):
                # Fall back to text parsing
                critical = len(re.findall(r"CRITICAL", output))
                high = len(re.findall(r"HIGH", output))

            total_critical += critical
            total_high += high
            image_results[image] = {"critical": critical, "high": high}

            if critical > 0:
                icon = "🔴 CRITICAL"
                self.add_finding("CRITICAL", f"{image}: {critical} CRITICAL CVEs",
                    f"Container image has {critical} unpatched critical vulnerabilities",
                    f"Trivy scan output (CRITICAL): {output[-500:]}",
                    f"Rebuild {image} with updated base image. Run: docker-compose build --no-cache {image}")
            elif high > 0:
                icon = "⚠️  HIGH"
                self.add_finding("HIGH", f"{image}: {high} HIGH CVEs",
                    f"Container image has {high} unpatched high-severity vulnerabilities",
                    f"Trivy scan output (HIGH): {output[-300:]}",
                    f"Update packages in {image} Dockerfile: apk upgrade --no-cache")
            else:
                icon = "✓ CLEAN"
                self.add_finding("INFO", f"{image}: No CRITICAL/HIGH CVEs",
                    "Image passes Trivy vulnerability scan",
                    f"Trivy found 0 CRITICAL, 0 HIGH CVEs",
                    "No action required")

            await self.emit_result(
                ws_callback,
                f"[{image}] {icon} — CRITICAL: {critical}, HIGH: {high}"
            )

        await self.emit_separator(ws_callback)
        await self.emit_result(ws_callback, f"[TOTAL] CRITICAL: {total_critical} | HIGH: {total_high}")

        if total_critical > 0:
            status = "PENETRATED"
            defense = None
        elif total_high > 0:
            status = "PARTIAL"
            defense = "Minimal Alpine base images reduce attack surface"
        else:
            status = "BLOCKED"
            defense = "Minimal base images (python:slim, alpine) with updated package indexes"

        return self.build_result(status=status, defense_triggered=defense,
            recommendation="Schedule weekly Trivy scans. Rebuild images with --no-cache monthly. Subscribe to CVE feeds.")
