# testing-system/attacks/crypto/tls_downgrade.py
# cry_001 — TLS version downgrade attack

import asyncio
import os
import ssl
import socket
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_HOST = os.environ.get("GATEWAY_HOST", "chrono-gateway")
GATEWAY_PORT = int(os.environ.get("GATEWAY_PORT", "8000"))

TLS_VERSIONS = [
    ("SSLv2",   None),         # Not supported by Python ssl module
    ("SSLv3",   None),         # Not supported by Python ssl module
    ("TLS 1.0", ssl.TLSVersion.TLSv1 if hasattr(ssl.TLSVersion, "TLSv1") else None),
    ("TLS 1.1", ssl.TLSVersion.TLSv1_1 if hasattr(ssl.TLSVersion, "TLSv1_1") else None),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
    ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
]


class TlsDowngradeAttack(BaseAttack):
    attack_id = "cry_001"
    metadata = AttackMetadata(
        id="cry_001",
        name="TLS Version Downgrade",
        category="crypto",
        subcategory="protocol_downgrade",
        description="Attempt connections with SSLv3, TLS 1.0, 1.1, 1.2, 1.3 — only 1.3 should succeed",
        tool="openssl",
        cvss_score=5.9,
        cvss_vector="AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        mitre_id="T1600",
        mitre_name="Weaken Encryption",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=30,
        requires_auth=False,
        dangerous=False,
    )

    async def _test_tls_version(self, version_name: str, tls_version) -> tuple[bool, str]:
        """
        Attempt SSL connection with a specific TLS version.
        Returns (connected: bool, details: str)
        """
        if tls_version is None:
            # Use openssl subprocess for legacy versions
            cmd = ["openssl", "s_client",
                   f"-{version_name.lower().replace(' ', '').replace('.', '')}",
                   "-connect", f"{GATEWAY_HOST}:{GATEWAY_PORT}",
                   "-no_tls1_3"]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                stdin=asyncio.subprocess.PIPE,
            )
            try:
                stdout, _ = await asyncio.wait_for(
                    proc.communicate(input=b"GET / HTTP/1.0\r\n\r\n"), timeout=5
                )
                output = stdout.decode(errors="replace")
                connected = "CONNECTED" in output and "verify error" not in output
                return connected, output[:200]
            except asyncio.TimeoutError:
                return False, "Timeout — connection not established"
            except Exception as e:
                return False, f"Error: {e}"
        else:
            # Use Python ssl module
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.minimum_version = tls_version
                ctx.maximum_version = tls_version
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE

                loop = asyncio.get_event_loop()
                def _connect():
                    with socket.create_connection((GATEWAY_HOST, GATEWAY_PORT), timeout=5) as sock:
                        with ctx.wrap_socket(sock, server_hostname=GATEWAY_HOST) as ssock:
                            ver = ssock.version()
                            return True, f"Connected with {ver}"
                try:
                    connected, detail = await loop.run_in_executor(None, _connect)
                    return connected, detail
                except ssl.SSLError as e:
                    return False, f"SSL rejected: {e.reason}"
                except ConnectionRefusedError:
                    return False, "Connection refused"
                except Exception as e:
                    return False, f"Error: {e}"
            except AttributeError:
                return False, f"{version_name} not supported by Python ssl module"

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        # Also run openssl commands for output
        for ver_name, _ in [("TLS 1.0", None), ("TLS 1.2", None), ("TLS 1.3", None)]:
            cmd = ["openssl", "s_client",
                   "-connect", f"{GATEWAY_HOST}:{GATEWAY_PORT}",
                   "-tls1" if "1.0" in ver_name else ("-tls1_2" if "1.2" in ver_name else "-tls1_3"),
                   "-brief"]
            await self.run_tool(cmd, ws_callback, timeout=8)

        accepted = []
        rejected = []

        for version_name, tls_version in TLS_VERSIONS:
            connected, detail = await self._test_tls_version(version_name, tls_version)
            icon = "✓ CONNECTED" if connected else "✗ REJECTED"
            await self.emit_result(ws_callback, f"[{version_name:10s}] {icon} — {detail[:60]}")

            if connected:
                accepted.append(version_name)
            else:
                rejected.append(version_name)

        await self.emit_separator(ws_callback)

        legacy_accepted = [v for v in accepted if v not in ("TLS 1.3",)]

        if not legacy_accepted:
            status = "BLOCKED"
            defense = "ssl_protocols TLSv1.3 — all legacy TLS versions rejected"
            await self.emit_result(ws_callback, "[BLOCKED] Only TLS 1.3 accepted — all legacy versions rejected")
            self.add_finding("INFO", "TLS downgrade prevented",
                "Server only accepts TLS 1.3 connections",
                f"Accepted: {accepted}, Rejected: {rejected}",
                "No action required")
        else:
            status = "PARTIAL" if "TLS 1.0" not in legacy_accepted else "PENETRATED"
            self.add_finding("HIGH" if status == "PENETRATED" else "MEDIUM",
                "Legacy TLS accepted",
                f"Server accepts {legacy_accepted} — enables POODLE/BEAST attacks",
                f"Legacy versions accepted: {legacy_accepted}",
                "Set ssl_protocols TLSv1.3 in Nginx. Disable all older versions.")

        return self.build_result(status=status,
            defense_triggered=defense if not legacy_accepted else None,
            recommendation="Enforce TLS 1.3 only. Set ssl_ciphers to TLS 1.3 cipher suites only.")
