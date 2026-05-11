# testing-system/tools/nmap_wrapper.py
# ============================================================
# Structured nmap wrapper — parses XML output into findings
# ============================================================

import asyncio
import xml.etree.ElementTree as ET
from typing import Callable, Coroutine, List


class NmapWrapper:
    """
    Async wrapper around the nmap binary.
    Parses XML output into structured port/host findings.
    """

    async def run(
        self,
        targets: List[str],
        ports: str = "-",
        flags: List[str] = None,
        output_xml: str = "/tmp/nmap_out.xml",
        ws_callback: Callable = None,
        timeout: int = 120,
    ) -> dict:
        """
        Run nmap and return structured findings.

        Args:
            targets:    List of hostnames/IPs
            ports:      Port spec (e.g. "1-1024", "-", "80,443,8080")
            flags:      Additional nmap flags (e.g. ["-sV", "-sC"])
            output_xml: Path to write XML output
            ws_callback: Async callable for line streaming
            timeout:    Seconds before kill

        Returns:
            {
                "hosts": {
                    "hostname": {
                        "open_ports": ["80/tcp (http)", ...],
                        "os_guess": "Linux",
                        "is_up": True
                    }
                },
                "total_open": int,
                "raw_xml": str
            }
        """
        cmd = ["nmap", "-p", ports, "--open", "-oX", output_xml]
        if flags:
            cmd.extend(flags)
        cmd.extend(targets)

        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )

        output_lines = []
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

        return self._parse_xml(output_xml, "\n".join(output_lines))

    def _parse_xml(self, xml_path: str, raw_text: str) -> dict:
        """Parse nmap XML output into structured dict."""
        result = {"hosts": {}, "total_open": 0, "raw_xml": ""}

        try:
            with open(xml_path, "r", errors="replace") as f:
                xml_content = f.read()
            result["raw_xml"] = xml_content

            root = ET.fromstring(xml_content)
            for host in root.findall("host"):
                status = host.find("status")
                if status is None or status.get("state") != "up":
                    continue

                # Get hostname
                address_elem = host.find("address")
                hostname_elem = host.find("hostnames/hostname")
                host_id = (
                    hostname_elem.get("name") if hostname_elem is not None
                    else (address_elem.get("addr") if address_elem is not None else "unknown")
                )

                open_ports = []
                ports_elem = host.find("ports")
                if ports_elem is not None:
                    for port in ports_elem.findall("port"):
                        state = port.find("state")
                        if state is not None and state.get("state") == "open":
                            portid = port.get("portid", "?")
                            protocol = port.get("protocol", "tcp")
                            service = port.find("service")
                            svc_name = service.get("name", "") if service is not None else ""
                            open_ports.append(f"{portid}/{protocol} ({svc_name})")

                result["hosts"][host_id] = {
                    "open_ports": open_ports,
                    "is_up": True,
                }
                result["total_open"] += len(open_ports)

        except (FileNotFoundError, ET.ParseError, Exception):
            pass

        return result

    def has_port(self, result: dict, port: int, host_contains: str = "") -> bool:
        """Check if a specific port is open (optionally filtered by hostname)."""
        for host, data in result["hosts"].items():
            if host_contains and host_contains not in host:
                continue
            for port_str in data["open_ports"]:
                if str(port) in port_str:
                    return True
        return False
