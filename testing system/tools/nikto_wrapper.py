# testing-system/tools/nikto_wrapper.py
# ============================================================
# Async Nikto web scanner wrapper
# ============================================================

import asyncio
import re
from typing import Callable, List, Optional


class NiktoWrapper:
    """
    Async wrapper around the nikto web scanner.
    Parses findings into structured vulnerability list.
    """

    async def run(
        self,
        target_url: str,
        output_file: str = "/tmp/nikto_out.txt",
        ws_callback: Optional[Callable] = None,
        timeout: int = 120,
    ) -> dict:
        """
        Run Nikto scan against a web target.

        Args:
            target_url:  Target URL e.g. "http://chrono-gateway:8000"
            output_file: Path for text output
            ws_callback: Line streaming callback
            timeout:     Maximum seconds

        Returns:
            {
                "findings": [{"id": ..., "description": ..., "uri": ...}],
                "total": int,
                "server": str,
                "raw_output": str
            }
        """
        cmd = [
            "nikto", "-h", target_url,
            "-output", output_file,
            "-Format", "txt",
            "-nointeractive",
            "-Tuning", "0123456789abc",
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
        return self._parse_output(raw)

    def _parse_output(self, raw: str) -> dict:
        """Parse nikto text output into structured findings."""
        findings = []
        server = ""

        # Extract server header
        server_match = re.search(r"Server: (.+)", raw)
        if server_match:
            server = server_match.group(1).strip()

        # Extract findings (lines starting with + that are findings)
        # Nikto format: + OSVDB-XXXX: /path: Description
        finding_pattern = re.compile(
            r"^\+\s+(?:OSVDB-(\d+):\s+)?(/[^\s:]*)?:\s+(.+)$", re.MULTILINE
        )
        for match in finding_pattern.finditer(raw):
            osvdb_id = match.group(1) or "N/A"
            uri = match.group(2) or "/"
            description = match.group(3).strip()

            # Skip informational lines
            if any(skip in description.lower() for skip in ["target ip", "target hostname", "start time"]):
                continue

            findings.append({
                "id": f"OSVDB-{osvdb_id}" if osvdb_id != "N/A" else "INFO",
                "uri": uri,
                "description": description,
            })

        return {
            "findings": findings,
            "total": len(findings),
            "server": server,
            "raw_output": raw,
        }
