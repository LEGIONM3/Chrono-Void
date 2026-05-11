# testing-system/tools/trivy_wrapper.py
# ============================================================
# Async Trivy container scanner wrapper
# ============================================================

import asyncio
import json
import re
from typing import Callable, List, Optional


class TrivyWrapper:
    """
    Async wrapper around the trivy container scanner.
    Parses JSON output into structured CVE findings.
    """

    async def scan_image(
        self,
        image: str,
        severity: str = "CRITICAL,HIGH",
        ws_callback: Optional[Callable] = None,
        timeout: int = 180,
    ) -> dict:
        """
        Scan a Docker image for CVEs.

        Args:
            image:     Docker image name (e.g. "chrono-enclave")
            severity:  Comma-separated severity levels
            ws_callback: Line streaming callback
            timeout:   Maximum seconds

        Returns:
            {
                "image": str,
                "critical": int,
                "high": int,
                "medium": int,
                "vulnerabilities": [{"id": ..., "severity": ..., "pkg": ..., "fixed_version": ...}],
                "raw_output": str
            }
        """
        cmd = [
            "trivy", "image",
            "--format", "json",
            "--severity", severity,
            "--no-progress",
            "--quiet",
            image,
        ]

        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )

        output_lines: List[str] = []
        try:
            async for line in process.stdout:  # type: ignore
                decoded = line.decode(errors="replace").rstrip()
                output_lines.append(decoded)
                if ws_callback:
                    await ws_callback({
                        "type": "terminal_line",
                        "content": decoded,
                        "line_type": "output",
                    })
            await asyncio.wait_for(process.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            try:
                process.kill()
            except ProcessLookupError:
                pass

        raw = "\n".join(output_lines)
        return self._parse_json_output(image, raw)

    def _parse_json_output(self, image: str, raw: str) -> dict:
        """Parse trivy JSON output into structured dict."""
        result = {
            "image": image,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "vulnerabilities": [],
            "raw_output": raw,
        }

        try:
            data = json.loads(raw)
            scan_results = data.get("Results", [])

            for r in scan_results:
                vulns = r.get("Vulnerabilities") or []
                for v in vulns:
                    sev = v.get("Severity", "").upper()
                    vuln_id = v.get("VulnerabilityID", "UNKNOWN")
                    pkg = v.get("PkgName", "unknown")
                    installed = v.get("InstalledVersion", "?")
                    fixed = v.get("FixedVersion", "not-fixed")
                    title = v.get("Title", "")

                    if sev == "CRITICAL":
                        result["critical"] += 1
                    elif sev == "HIGH":
                        result["high"] += 1
                    elif sev == "MEDIUM":
                        result["medium"] += 1

                    result["vulnerabilities"].append({
                        "id": vuln_id,
                        "severity": sev,
                        "package": pkg,
                        "installed_version": installed,
                        "fixed_version": fixed,
                        "title": title,
                    })

        except (json.JSONDecodeError, KeyError):
            # Fallback: count from text output
            result["critical"] = len(re.findall(r"CRITICAL", raw))
            result["high"] = len(re.findall(r"\bHIGH\b", raw))

        return result

    async def scan_filesystem(
        self,
        path: str = "/",
        severity: str = "CRITICAL,HIGH",
        ws_callback: Optional[Callable] = None,
        timeout: int = 120,
    ) -> dict:
        """Scan a filesystem path for vulnerabilities."""
        cmd = [
            "trivy", "filesystem",
            "--format", "json",
            "--severity", severity,
            "--no-progress",
            "--quiet",
            path,
        ]

        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )

        output_lines: List[str] = []
        try:
            async for line in process.stdout:  # type: ignore
                decoded = line.decode(errors="replace").rstrip()
                output_lines.append(decoded)
                if ws_callback:
                    await ws_callback({"type": "terminal_line", "content": decoded, "line_type": "output"})
            await asyncio.wait_for(process.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            try:
                process.kill()
            except ProcessLookupError:
                pass

        raw = "\n".join(output_lines)
        return self._parse_json_output(f"fs:{path}", raw)
