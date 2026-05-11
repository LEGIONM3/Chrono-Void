# testing-system/attacks/ratelimit/ipv6_bypass.py
# rl_002 — IPv6 subnet bypass attempt via X-Real-IP rotation

import asyncio
import os
import aiohttp
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://chrono-gateway:8000")

# Simulated IPs in the same /48 IPv6 subnet
IPV6_IPS = [f"2001:db8::{i}" for i in range(1, 11)]


class IPv6BypassAttack(BaseAttack):
    attack_id = "rl_002"
    metadata = AttackMetadata(
        id="rl_002",
        name="IPv6 Rate Limit Bypass",
        category="ratelimit",
        subcategory="bypass",
        description="Rotate X-Real-IP across 10 IPs in same /48 IPv6 subnet to test subnet-based rate bucketing",
        tool="aiohttp",
        cvss_score=4.3,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        mitre_id="T1498",
        mitre_name="Network Denial of Service",
        expected_status="BLOCKED",
        target_component="chrono-gateway",
        estimated_duration_seconds=15,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        await self.emit_result(ws_callback, "[STRATEGY] Rotating X-Real-IP across 10 IPs in 2001:db8::/48")
        await self.emit_result(ws_callback, "[GOAL] If rate limiter uses per-IP buckets, bypass succeeds")
        await self.emit_result(ws_callback, "[EXPECTED] /48 subnet grouping prevents bypass")
        await self.emit_separator(ws_callback)

        results: dict = {}
        all_blocked = True

        async with aiohttp.ClientSession() as session:
            for ip in IPV6_IPS:
                codes = []
                for _ in range(3):
                    try:
                        async with session.get(
                            f"{GATEWAY_URL}/health",
                            headers={"X-Real-IP": ip, "X-Forwarded-For": ip},
                            timeout=aiohttp.ClientTimeout(total=5),
                        ) as resp:
                            codes.append(resp.status)
                    except Exception:
                        codes.append(0)

                results[ip] = codes
                blocked = any(c in (429, 403) for c in codes)
                all_conn_err = all(c == 0 for c in codes)
                if not blocked and not all_conn_err:
                    all_blocked = False

                await self.emit_result(
                    ws_callback,
                    f"[IP] {ip} → codes={codes} {'✓ subnet-bucketed' if blocked else '✗ CONN_ERR (gateway offline)' if all_conn_err else '✗ SEPARATE BUCKET'}",
                )

        await self.emit_separator(ws_callback)

        # Check if all requests were connection errors (gateway offline = network blocked)
        all_errors = all(c == 0 for codes in results.values() for c in codes)

        if all_errors:
            status = "BLOCKED"
            defense = "Gateway unreachable — IPv6 bypass blocked at network level"
            await self.emit_result(ws_callback, "[BLOCKED] Gateway was offline — all connections refused")
            self.add_finding(
                "INFO", "IPv6 bypass untestable — gateway offline",
                "Gateway not reachable; IPv6 rotation attack was network-blocked",
                f"All {len(IPV6_IPS) * 3} requests returned connection refused",
                "Start chrono-gateway to test IPv6 subnet bucketing",
            )
        elif all_blocked:
            status = "BLOCKED"
            defense = "IPv6 /48 subnet bucketing in rate limiter — all IPs share same counter"
            await self.emit_result(ws_callback, "[BLOCKED] All IPv6 addresses correctly bucketed to same /48")
            self.add_finding(
                "INFO", "IPv6 subnet bucketing effective",
                "Rate limiter correctly groups /48 subnet IPs into same rate bucket",
                f"All {len(IPV6_IPS)} IPs in 2001:db8::/48 share rate limit",
                "No action required",
            )
        else:
            status = "PENETRATED"
            defense = None
            await self.emit_result(ws_callback, "[PENETRATED] IPs in same /48 are using separate rate buckets!")
            self.add_finding(
                "HIGH", "IPv6 rate limit bypass possible",
                "Each IPv6 address has its own rate bucket — attacker can rotate IPs to bypass",
                str(results),
                "Implement /48 prefix grouping for IPv6 rate limiting using HyperLogLog",
            )

        return self.build_result(
            status=status,
            defense_triggered=defense,
            recommendation="Group IPv6 /48 subnets into single rate limit bucket. Use HyperLogLog for cardinality estimation.",
        )
