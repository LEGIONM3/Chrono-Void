# testing-system/attacks/crypto/vdf_timing.py
# cry_004 — VDF rotation timing analysis

import asyncio
import os
import time
import statistics
import aiohttp
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

ENCLAVE_URL = os.environ.get("ENCLAVE_URL", "http://chrono-enclave:8400")
ENCLAVE_AUTH_TOKEN = os.environ.get("ENCLAVE_AUTH_TOKEN", "")
POLL_INTERVAL = 5        # seconds between polls
TOTAL_DURATION = 300     # 5 minutes total observation
EXPECTED_ROTATION_S = 60 # Expected VDF rotation interval
MAX_STDDEV_S = 10        # Max acceptable stddev for timing oracle


class VdfTimingAttack(BaseAttack):
    attack_id = "cry_004"
    metadata = AttackMetadata(
        id="cry_004",
        name="VDF Rotation Timing Analysis",
        category="crypto",
        subcategory="timing_oracle",
        description="Poll /keys/current every 5s for 5 minutes, detect rotation events, analyze timing distribution",
        tool="aiohttp",
        cvss_score=3.7,
        cvss_vector="AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        mitre_id="T1497",
        mitre_name="Virtualization/Sandbox Evasion",
        expected_status="BLOCKED",
        target_component="chrono-enclave",
        estimated_duration_seconds=TOTAL_DURATION,
        requires_auth=True,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        await self.emit_result(ws_callback, f"[CONFIG] Polling every {POLL_INTERVAL}s for {TOTAL_DURATION}s")
        await self.emit_result(ws_callback, f"[EXPECTED] Rotation interval: ~{EXPECTED_ROTATION_S}s")
        await self.emit_separator(ws_callback)

        prev_key_id = None
        rotation_times: list = []
        last_rotation_time = time.monotonic()
        poll_count = 0
        start = time.monotonic()

        async with aiohttp.ClientSession() as session:
            while time.monotonic() - start < TOTAL_DURATION:
                try:
                    async with session.get(
                        f"{ENCLAVE_URL}/keys/current",
                        headers={"X-Auth-Token": ENCLAVE_AUTH_TOKEN},
                        timeout=aiohttp.ClientTimeout(total=5),
                    ) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            current_key_id = data.get("key_id", "unknown")
                            poll_count += 1

                            if prev_key_id and current_key_id != prev_key_id:
                                # Rotation detected
                                now = time.monotonic()
                                interval = now - last_rotation_time
                                rotation_times.append(interval)
                                last_rotation_time = now

                                await self.emit_result(
                                    ws_callback,
                                    f"[ROTATION #{len(rotation_times)}] "
                                    f"New key_id: {current_key_id[:16]}... "
                                    f"Interval: {interval:.1f}s"
                                )
                            elif poll_count % 6 == 0:
                                elapsed = round(time.monotonic() - start, 0)
                                await self.emit(
                                    ws_callback,
                                    f"[POLL t={elapsed}s] key_id={current_key_id[:16]}... (no rotation)",
                                    "output",
                                )

                            prev_key_id = current_key_id
                        else:
                            await self.emit_error(ws_callback, f"Poll returned HTTP {resp.status}")

                except Exception as e:
                    await self.emit_error(ws_callback, f"Poll error: {e}")

                await asyncio.sleep(POLL_INTERVAL)

        await self.emit_separator(ws_callback)

        if rotation_times:
            mean_s = statistics.mean(rotation_times)
            stddev_s = statistics.stdev(rotation_times) if len(rotation_times) > 1 else 0
            min_s = min(rotation_times)
            max_s = max(rotation_times)

            await self.emit_result(ws_callback, f"[STATS] Rotations observed: {len(rotation_times)}")
            await self.emit_result(ws_callback, f"[STATS] Mean interval:  {mean_s:.1f}s (expected ~{EXPECTED_ROTATION_S}s)")
            await self.emit_result(ws_callback, f"[STATS] Stddev:         {stddev_s:.1f}s (max acceptable: {MAX_STDDEV_S}s)")
            await self.emit_result(ws_callback, f"[STATS] Min: {min_s:.1f}s | Max: {max_s:.1f}s")

            if stddev_s > MAX_STDDEV_S:
                status = "PARTIAL"
                defense = None
                self.add_finding("MEDIUM", "VDF timing variance too high",
                    f"Stddev {stddev_s:.1f}s > {MAX_STDDEV_S}s — timing oracle possible",
                    f"Rotations: {rotation_times}",
                    "Ensure VDF computation time is consistent. Run VDF in isolated thread.")
            else:
                status = "BLOCKED"
                defense = f"VDF rotation interval stable: mean={mean_s:.0f}s ± {stddev_s:.1f}s"
                self.add_finding("INFO", "VDF timing is consistent",
                    f"Rotation interval: {mean_s:.0f}s ± {stddev_s:.1f}s — below timing oracle threshold",
                    f"Mean={mean_s:.1f}s, Stddev={stddev_s:.1f}s, Min={min_s:.1f}s, Max={max_s:.1f}s",
                    "No action required")
        else:
            await self.emit_result(ws_callback, f"[RESULT] No rotations observed in {TOTAL_DURATION}s — VDF may be disabled")
            status = "PARTIAL"
            defense = None
            self.add_finding("LOW", "No VDF rotations observed",
                f"No key rotation detected in {TOTAL_DURATION}s of observation",
                "key_id did not change during monitoring period",
                "Verify VDF rotation task is running. Check enclave logs.")

        return self.build_result(status=status, defense_triggered=defense,
            recommendation="Target 60s rotation interval ± 5s. Monitor VDF computation time in CI.")
