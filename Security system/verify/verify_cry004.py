#!/usr/bin/env python3
# verify/verify_cry004.py
# Verifies cry_004 patch: VDF rotation timing jitter.
#
# Polls the enclave /keys/current endpoint, detects key fingerprint
# changes, and measures the interval between rotations.
#
# Expected outcome:
#   - Intervals vary between 45-75s  (not a fixed 60s)
#   - StdDev > 5s confirms jitter is real and not noise
#
# Usage:
#   export ENCLAVE_AUTH_TOKEN=<token>
#   python3 verify/verify_cry004.py
#
# For quick validation (3+ rotations): let run for ~5-10 minutes.

import httpx
import time
import statistics
import json
import os
import sys
from datetime import datetime, timezone

ENCLAVE_URL = os.environ.get("ENCLAVE_URL", "http://localhost:8400")
AUTH_TOKEN  = os.environ.get("ENCLAVE_AUTH_TOKEN", "")
POLL_INTERVAL_S    = 5    # seconds between polls
MONITOR_DURATION_S = 600  # 10 minutes — observes ~8 rotations at ~60s avg
MIN_ROTATIONS      = 3    # minimum needed for stdev calculation

print("╔════════════════════════════════════════════════╗")
print("║  CRY_004 VERIFICATION: VDF Timing Jitter      ║")
print("╚════════════════════════════════════════════════╝")
print(f"\nEnclave URL:  {ENCLAVE_URL}")
print(f"Monitor time: {MONITOR_DURATION_S // 60} minutes")
print(f"Expected:     rotation intervals 45-75s, stddev > 5s")
print(f"Press Ctrl+C to stop early (need {MIN_ROTATIONS}+ rotations)\n")

if not AUTH_TOKEN:
    print("WARNING: ENCLAVE_AUTH_TOKEN not set. Set via environment.")
    print("         export ENCLAVE_AUTH_TOKEN=<your_token>\n")

headers = {"X-Auth-Token": AUTH_TOKEN}
intervals      = []
last_fp        = None
last_change_t  = None
start_t        = time.time()


def get_key_info() -> tuple[str | None, int]:
    """Return (fingerprint_hex[:32], vdf_tick_count) or (None, 0) on error."""
    try:
        r = httpx.get(
            f"{ENCLAVE_URL}/keys/current",
            headers=headers,
            timeout=5.0
        )
        if r.status_code == 200:
            data = r.json()
            key  = data.get("kem_public_key", data.get("public_key_hex", ""))
            tick = data.get("vdf_tick_count", 0)
            return key[:32], int(tick)
        elif r.status_code == 503:
            return None, 0   # key not yet generated
        else:
            return None, 0
    except Exception:
        return None, 0


print(f"{'Elapsed':>8} | {'Event':45} | {'Interval':>10}")
print("-" * 70)

try:
    while time.time() - start_t < MONITOR_DURATION_S:
        fp, tick = get_key_info()
        elapsed  = time.time() - start_t

        if fp is None:
            print(f"{elapsed:>7.1f}s | {'Waiting for first VDF key...':45} |")
            time.sleep(POLL_INTERVAL_S)
            continue

        if last_fp is None:
            # First key observed
            last_fp       = fp
            last_change_t = time.time()
            print(f"{elapsed:>7.1f}s | {'First key observed — monitoring rotations...':45} | {'—':>10}")

        elif fp != last_fp:
            # Key rotated!
            interval      = time.time() - last_change_t
            last_fp       = fp
            last_change_t = time.time()
            intervals.append(interval)

            if 45 <= interval <= 75:
                flag = "✓ IN RANGE"
            elif interval < 45:
                flag = "⚠ SHORT"
            else:
                flag = "⚠ LONG"

            event_str = f"Rotation #{len(intervals)} tick={tick} [{fp[:8]}...] {flag}"
            print(f"{elapsed:>7.1f}s | {event_str:45} | {interval:>9.1f}s")

            if len(intervals) >= MIN_ROTATIONS:
                sd = statistics.stdev(intervals)
                if sd > 5.0:
                    print(f"\n  ✓ Jitter confirmed early (stddev={sd:.1f}s). "
                          f"Continuing to accumulate data...")

        time.sleep(POLL_INTERVAL_S)

except KeyboardInterrupt:
    print("\nMonitoring stopped by user.")

# ── Analysis ─────────────────────────────────────────────────
print("\n" + "═" * 70)
print("VDF ROTATION TIMING ANALYSIS")
print("═" * 70)

if len(intervals) < MIN_ROTATIONS:
    print(f"⚠  Only {len(intervals)} rotation(s) observed (need ≥{MIN_ROTATIONS}).")
    print("   Run for longer or reduce MONITOR_DURATION_S.")
    result_status = "INSUFFICIENT_DATA"
    jitter_confirmed = False
else:
    mean_s   = statistics.mean(intervals)
    stddev_s = statistics.stdev(intervals) if len(intervals) > 1 else 0.0
    min_s    = min(intervals)
    max_s    = max(intervals)

    print(f"Rotations observed:  {len(intervals)}")
    print(f"Intervals (s):       {[f'{i:.1f}' for i in intervals]}")
    print(f"Mean:    {mean_s:.1f}s   (target ~60s)")
    print(f"StdDev:  {stddev_s:.1f}s  (need >5s)")
    print(f"Min:     {min_s:.1f}s    (floor target ~45s)")
    print(f"Max:     {max_s:.1f}s    (ceiling target ~75s)")
    print()

    jitter_present = stddev_s > 5.0
    range_ok       = min_s >= 40 and max_s <= 80   # ±5s tolerance
    mean_ok        = 50 <= mean_s <= 70

    print(f"{'✓' if jitter_present else '✗'} Jitter present: "
          f"stddev={stddev_s:.1f}s {'> 5s ✓' if jitter_present else '<= 5s ✗'}")
    print(f"{'✓' if range_ok    else '⚠'} Range: {min_s:.1f}-{max_s:.1f}s")
    print(f"{'✓' if mean_ok     else '⚠'} Mean: {mean_s:.1f}s")

    jitter_confirmed = jitter_present
    result_status    = "BLOCKED" if jitter_present else "PARTIAL"

    print()
    if jitter_confirmed:
        print("╔════════════════════════════════════════════╗")
        print("║ RESULT: BLOCKED ✓                         ║")
        print("║ VDF timing side-channel patched            ║")
        print("║ cry_004: PARTIAL → BLOCKED                 ║")
        print("║ Score impact: +4 points                    ║")
        print("╚════════════════════════════════════════════╝")
    else:
        print("╔════════════════════════════════════════════╗")
        print("║ RESULT: STILL PARTIAL ✗                   ║")
        print("║ Jitter insufficient (stddev <= 5s)         ║")
        print("╚════════════════════════════════════════════╝")

# ── Write result JSON ─────────────────────────────────────────
result = {
    "attack_id": "cry_004",
    "verification_timestamp": datetime.now(timezone.utc).isoformat(),
    "status": result_status,
    "rotations_observed": len(intervals),
    "intervals_seconds": [round(i, 2) for i in intervals],
    "mean_s":   round(statistics.mean(intervals), 2) if intervals else 0,
    "stddev_s": round(statistics.stdev(intervals), 2) if len(intervals) > 1 else 0,
    "min_s":    round(min(intervals), 2) if intervals else 0,
    "max_s":    round(max(intervals), 2) if intervals else 0,
    "jitter_confirmed": jitter_confirmed,
}

with open("/tmp/cry004_verify.json", "w") as f:
    json.dump(result, f, indent=2)

print("\nResult written to: /tmp/cry004_verify.json")
sys.exit(0 if result_status == "BLOCKED" else 1)
