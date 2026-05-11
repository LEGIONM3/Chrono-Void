# testing-system/tools/hydra_wrapper.py
# ============================================================
# Async Hydra brute-force wrapper with output parsing
# ============================================================

import asyncio
import re
from typing import Callable, List, Optional


class HydraWrapper:
    """
    Async wrapper around the hydra binary.
    Parses output for successful credential finds.
    """

    async def run(
        self,
        target_url: str,
        wordlist: str,
        login: str = "",
        threads: int = 4,
        verbose: bool = False,
        ws_callback: Optional[Callable] = None,
        timeout: int = 120,
    ) -> dict:
        """
        Run Hydra brute force and return structured results.

        Args:
            target_url:  Full URL e.g. "redis://chrono-redis:6379"
            wordlist:    Path to password wordlist
            login:       Username (empty for Redis/services without login)
            threads:     Parallel threads
            verbose:     Enable -vV flag
            ws_callback: Line streaming callback
            timeout:     Maximum seconds to run

        Returns:
            {
                "success": bool,
                "credentials": [{"login": "...", "password": "..."}],
                "attempts": int,
                "raw_output": str
            }
        """
        cmd = ["hydra", "-P", wordlist, "-t", str(threads), "-I"]
        if login:
            cmd += ["-l", login]
        if verbose:
            cmd.append("-vV")
        cmd.append(target_url)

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
            output_lines.append(f"[TIMEOUT] Hydra exceeded {timeout}s")

        raw = "\n".join(output_lines)
        return self._parse_output(raw)

    def _parse_output(self, raw: str) -> dict:
        """
        Parse hydra stdout to extract found credentials.
        Hydra success format:
          [PORT][redis] host: hostname   login:    password: found_password
        """
        credentials = []

        # Match credential lines
        pattern = re.compile(
            r"\[\d+\]\[[\w-]+\]\s+host:\s+\S+\s+"
            r"(?:login:\s*(\S*)\s+)?password:\s+(\S+)",
            re.IGNORECASE,
        )
        for match in pattern.finditer(raw):
            login = match.group(1) or ""
            password = match.group(2) or ""
            credentials.append({"login": login, "password": password})

        # Count attempts from verbose output
        attempt_matches = re.findall(r"\[ATTEMPT\]", raw)
        attempts = len(attempt_matches)

        return {
            "success": len(credentials) > 0,
            "credentials": credentials,
            "attempts": attempts,
            "raw_output": raw,
        }
