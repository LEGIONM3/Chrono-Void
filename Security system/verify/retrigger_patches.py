#!/usr/bin/env python3
# verify/retrigger_patches.py
# Re-runs patched attacks via the testing system API.
# Shows before/after status comparison and projected score delta.
#
# Usage:
#   python3 verify/retrigger_patches.py
#
# Requires testing API running: http://localhost:9001

import httpx
import time
import json
import sys
from datetime import datetime, timezone

TESTING_API = os.environ.get("TESTING_API_URL", "http://localhost:9001")

import os
TESTING_API = os.environ.get("TESTING_API_URL", "http://localhost:9001")

PATCHED_ATTACKS = [
    {
        "id":             "cont_002",
        "name":           "Container Privilege Configuration",
        "before":         "PENETRATED",
        "expected_after": "BLOCKED",
        "cvss":           8.8,
        "score_gain":     15.0,
        "timeout":        30,
    },
    {
        "id":             "cry_004",
        "name":           "VDF Rotation Timing Side-Channel",
        "before":         "PARTIAL",
        "expected_after": "BLOCKED",
        "cvss":           4.5,
        "score_gain":     4.0,
        "timeout":        120,
    },
]


def trigger_attack(attack_id: str) -> str | None:
    """POST /attacks/<id>/run — returns job_id or None."""
    try:
        r = httpx.post(
            f"{TESTING_API}/attacks/{attack_id}/run",
            timeout=10.0
        )
        if r.status_code == 200:
            return r.json().get("job_id", attack_id)
        else:
            print(f"  HTTP {r.status_code} triggering {attack_id}")
            return None
    except Exception as e:
        print(f"  Cannot reach testing API: {e}")
        print(f"  Is it running? Check: http://localhost:9001/health")
        return None


def wait_for_result(attack_id: str, timeout: int) -> dict:
    """Poll /attacks/<id>/result until done or timeout."""
    start = time.time()
    while time.time() - start < timeout:
        try:
            r = httpx.get(
                f"{TESTING_API}/attacks/{attack_id}/result",
                timeout=5.0
            )
            if r.status_code == 200:
                result = r.json()
                if result.get("status") not in ("RUNNING", "PENDING"):
                    return result
        except Exception:
            pass
        time.sleep(2)
        print(".", end="", flush=True)
    return {"status": "TIMEOUT"}


print("╔════════════════════════════════════════════════╗")
print("║  CHRONO-VAULT — PATCH VERIFICATION VIA API    ║")
print("╚════════════════════════════════════════════════╝")
print(f"\nTesting API: {TESTING_API}")
print(f"Timestamp:   {datetime.now(timezone.utc).isoformat()}\n")

results    = []
score_delta = 0.0

for attack in PATCHED_ATTACKS:
    print(f"\n{'═' * 55}")
    print(f"Attack:   {attack['id']} — {attack['name']}")
    print(f"Before:   {attack['before']}")
    print(f"Expected: {attack['expected_after']}")
    print(f"Triggering...", end="", flush=True)

    job_id = trigger_attack(attack["id"])
    if not job_id:
        print("\n  SKIP: Cannot reach testing API")
        results.append({**attack, "actual": "SKIP", "passed": False})
        continue

    print(f" OK (job: {job_id})")
    print(f"Polling for result (timeout: {attack['timeout']}s)", end="", flush=True)

    result        = wait_for_result(attack["id"], attack["timeout"])
    actual_status = result.get("status", "UNKNOWN")
    print()

    passed = actual_status == attack["expected_after"]

    if passed:
        score_delta += attack["score_gain"]
        print(f"✓ PASS: {attack['before']} → {actual_status}  "
              f"(+{attack['score_gain']:.1f} pts)")
    else:
        print(f"✗ FAIL: expected {attack['expected_after']}, got {actual_status}")

    defense = result.get("defense_triggered", "N/A")
    print(f"  Defense: {defense}")

    results.append({
        **attack,
        "actual":  actual_status,
        "passed":  passed,
        "defense": defense,
    })

# ── Summary ───────────────────────────────────────────────────
print(f"\n{'═' * 55}")
print("PATCH VERIFICATION RESULTS")
print(f"{'═' * 55}")

passed_count  = sum(1 for r in results if r["passed"])
total         = len(results)
prev_score    = 69.9
new_score     = prev_score + score_delta

print(f"\nPrevious score:   {prev_score:.1f} / 100")
print(f"Score gain:      +{score_delta:.1f}")
print(f"Projected score:  {new_score:.1f} / 100")
print(f"\nPatches verified: {passed_count}/{total}")

for r in results:
    sym   = "✓" if r["passed"] else "✗"
    label = "PASS" if r["passed"] else "FAIL"
    print(f"  {sym} {label}: {r['id']} ({r['before']} → {r['actual']})")

print(f"\nDashboard: http://localhost:3000")

# ── Save report ───────────────────────────────────────────────
report = {
    "timestamp":      datetime.now(timezone.utc).isoformat(),
    "testing_api":    TESTING_API,
    "previous_score": prev_score,
    "score_gain":     score_delta,
    "new_score":      new_score,
    "patches":        results,
}

out = "/tmp/patch_verification_report.json"
with open(out, "w") as f:
    json.dump(report, f, indent=2)

print(f"Report: {out}")
sys.exit(0 if passed_count == total else 1)
