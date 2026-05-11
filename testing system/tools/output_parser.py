# testing-system/tools/output_parser.py
# ============================================================
# Generic output parsing utilities used across attack modules
# ============================================================

import re
from typing import Dict, List, Optional, Tuple


class OutputParser:
    """
    Collection of static parsers for common tool output formats.
    Used to extract structured findings from raw tool stdout.
    """

    @staticmethod
    def parse_http_codes(text: str) -> Dict[int, int]:
        """
        Count occurrences of HTTP status codes in output.
        Returns {200: 5, 403: 10, ...}
        """
        counts: Dict[int, int] = {}
        for match in re.finditer(r"HTTP[/\s]+[\d\.]+\s+(\d{3})", text):
            code = int(match.group(1))
            counts[code] = counts.get(code, 0) + 1
        # Also match curl-style "< HTTP/1.1 200 OK"
        for match in re.finditer(r"<\s+HTTP/[\d\.]+\s+(\d{3})", text):
            code = int(match.group(1))
            counts[code] = counts.get(code, 0) + 1
        return counts

    @staticmethod
    def parse_open_ports(nmap_text: str) -> List[Tuple[int, str, str]]:
        """
        Parse nmap text output for open ports.
        Returns [(port, protocol, service), ...]
        """
        ports = []
        for match in re.finditer(r"(\d+)/(tcp|udp)\s+open\s+(\S+)", nmap_text):
            port = int(match.group(1))
            proto = match.group(2)
            service = match.group(3)
            ports.append((port, proto, service))
        return ports

    @staticmethod
    def parse_gobuster_paths(text: str) -> List[Tuple[str, int]]:
        """
        Parse gobuster output for discovered paths.
        Returns [(path, status_code), ...]
        """
        paths = []
        for match in re.finditer(r"(/[^\s(]+)\s+\(Status:\s*(\d+)\)", text):
            path = match.group(1)
            code = int(match.group(2))
            paths.append((path, code))
        return paths

    @staticmethod
    def parse_hydra_credentials(text: str) -> List[Dict[str, str]]:
        """
        Parse hydra output for found credentials.
        Returns [{"login": ..., "password": ...}, ...]
        """
        creds = []
        pattern = re.compile(
            r"\[\d+\]\[[\w-]+\]\s+host:\s+\S+\s+(?:login:\s*(\S*)\s+)?password:\s+(\S+)",
            re.IGNORECASE,
        )
        for match in pattern.finditer(text):
            creds.append({
                "login": match.group(1) or "",
                "password": match.group(2) or "",
            })
        return creds

    @staticmethod
    def extract_tls_version(openssl_output: str) -> Optional[str]:
        """
        Extract TLS version from openssl s_client output.
        Returns "TLSv1.3", "TLSv1.2", etc. or None.
        """
        match = re.search(r"Protocol\s*:\s*(TLSv[\d\.]+)", openssl_output)
        return match.group(1) if match else None

    @staticmethod
    def extract_server_header(response_text: str) -> Optional[str]:
        """Extract Server header value from HTTP response text."""
        match = re.search(r"(?:^|\n)Server:\s*(.+?)(?:\r?\n|$)", response_text, re.IGNORECASE)
        return match.group(1).strip() if match else None

    @staticmethod
    def count_pattern(text: str, pattern: str, flags: int = 0) -> int:
        """Count regex pattern occurrences in text."""
        return len(re.findall(pattern, text, flags))

    @staticmethod
    def extract_json_fields(text: str, *field_names: str) -> Dict[str, Optional[str]]:
        """
        Extract specific fields from JSON-like text without full parsing.
        Useful for partial or malformed JSON output.
        """
        result: Dict[str, Optional[str]] = {}
        for field in field_names:
            pattern = rf'"{re.escape(field)}"\s*:\s*"([^"]*)"'
            match = re.search(pattern, text)
            result[field] = match.group(1) if match else None
        return result

    @staticmethod
    def is_redis_auth_error(response: str) -> bool:
        """Check if redis-cli response indicates authentication failure."""
        return any(
            err in response.upper()
            for err in ["NOAUTH", "WRONGPASS", "ERR", "DENIED"]
        )

    @staticmethod
    def is_redis_authenticated(response: str) -> bool:
        """Check if redis-cli response indicates successful authentication."""
        return response.strip().upper() in ("PONG", "OK")

    @staticmethod
    def severity_from_cvss(cvss_score: float) -> str:
        """Map CVSS base score to severity label."""
        if cvss_score >= 9.0:
            return "CRITICAL"
        elif cvss_score >= 7.0:
            return "HIGH"
        elif cvss_score >= 4.0:
            return "MEDIUM"
        elif cvss_score > 0.0:
            return "LOW"
        return "INFO"

    @staticmethod
    def truncate_for_evidence(text: str, max_chars: int = 500) -> str:
        """Truncate long output for evidence fields, adding ellipsis."""
        if len(text) <= max_chars:
            return text
        half = max_chars // 2
        return f"{text[:half]}\n...[{len(text) - max_chars} chars omitted]...\n{text[-half:]}"
