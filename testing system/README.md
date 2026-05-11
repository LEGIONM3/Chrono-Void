# Chrono-Vault V3.0 — Red Team Testing System

## Overview

The **Testing System** is a Kali Linux–based containerized red team framework that:
- Executes **30 attack modules** across 9 categories against live Chrono-Vault services
- Streams all tool output live via **WebSocket** to a React dashboard
- Produces structured **JSON results** (BLOCKED / PARTIAL / PENETRATED / ERROR) per attack
- Includes CVSS scores, MITRE ATT&CK IDs, and remediation for every finding

---

## Quick Start

### Prerequisites
- All Chrono-Vault services running (`docker-compose up -d` in `Security system/`)
- Secrets generated (`bash Security system/secrets/generate_secrets.sh`)
- `.env` loaded

### Build and Run

```bash
# From testing system/ directory
export $(cat ../Security\ system/.env | xargs)

docker-compose \
  -f ../Security\ system/docker-compose.yml \
  -f docker-compose.test.yml \
  up -d kali-tester result-server
```

### Verify API is Running

```bash
curl http://localhost:9001/health
# {"status":"healthy","attacks_registered":30}
```

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | API health check |
| `GET` | `/attacks` | List all 30 attacks with metadata |
| `GET` | `/attacks/{id}` | Single attack metadata |
| `POST` | `/attacks/{id}/run` | Run a specific attack → `job_id` |
| `GET` | `/attacks/{id}/result` | Get completed result JSON |
| `GET` | `/results/summary` | Aggregated security score |
| `GET` | `/results/live` | Current running attack status |
| `DELETE` | `/results` | Clear all stored results |
| `POST` | `/attacks/run-all` | Run all attacks in sequence |
| `POST` | `/attacks/run-category/{cat}` | Run by category |
| `WS` | `/ws/live` | Live terminal output stream |

### Example: Run a single attack

```bash
curl -X POST http://localhost:9001/attacks/net_001/run
# {"job_id":"a3f9b2c1","attack_id":"net_001","status":"started","stream":"/ws/live"}
```

### Example: Get result

```bash
curl http://localhost:9001/attacks/net_001/result | python3 -m json.tool
```

### Example: WebSocket stream (wscat)

```bash
wscat -c ws://localhost:9001/ws/live
```

---

## Attack Categories

| Category | Count | Attacks |
|---|---|---|
| `network` | 3 | Port scan, service fingerprint, UDP scan |
| `gateway` | 4 | OOM body, endpoint fuzz, method tamper, header injection |
| `ratelimit` | 3 | Flood, IPv6 bypass, Slowloris |
| `session` | 3 | Token hijack, brute force, session fixation |
| `prompt_injection` | 4 | Direct injection, firewall stress, executor traversal, quantization gap |
| `crypto` | 4 | TLS downgrade, classical crypto, nonce collision, VDF timing |
| `container` | 3 | Trivy scan, privilege check, namespace escape |
| `redis` | 3 | Unauth access, brute force, persistence |
| `rag` | 3 | Malicious PDF, pickle RCE, embedding poison |

---

## Attack Result Schema

Every completed attack produces a JSON file at `/results/{attack_id}.json`:

```json
{
  "attack_id": "net_001",
  "name": "Full TCP Port Scan",
  "category": "network",
  "tool": "nmap",
  "status": "BLOCKED",
  "cvss_score": 5.3,
  "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  "mitre_id": "T1046",
  "mitre_name": "Network Service Discovery",
  "target_component": "all",
  "defense_triggered": "Docker internal bridge network isolation",
  "start_time": "2026-05-04T14:00:00Z",
  "end_time": "2026-05-04T14:00:30Z",
  "duration_ms": 30000,
  "raw_output": ["..."],
  "findings": [
    {
      "severity": "INFO",
      "title": "Network isolation effective",
      "description": "Only expected ports reachable",
      "evidence": "0 unexpected ports found",
      "remediation": "No action required"
    }
  ],
  "recommendation": "Audit docker-compose port bindings."
}
```

---

## WebSocket Message Format

### Terminal line (per tool output line):
```json
{
  "type": "terminal_line",
  "attack_id": "net_001",
  "timestamp": "2026-05-04T14:00:01.234Z",
  "content": "[NMAP] Scanning chrono-gateway:8000...",
  "line_type": "command"
}
```

`line_type` values: `command` | `output` | `result` | `error` | `separator`

### Attack complete:
```json
{
  "type": "attack_complete",
  "attack_id": "net_001",
  "status": "BLOCKED",
  "duration_ms": 28750,
  "defense_triggered": "Docker bridge network isolation",
  "cvss": "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  "findings_count": 1
}
```

---

## Adding a New Attack

1. **Create the file** in the appropriate category directory:
   ```
   attacks/category/my_attack.py
   ```

2. **Implement the class**:
   ```python
   from attacks.base_attack import BaseAttack, WsCallback
   from schemas.attack_registry_schema import AttackMetadata
   from schemas.attack_result import AttackResult

   class MyAttack(BaseAttack):
       attack_id = "cat_XXX"
       metadata = AttackMetadata(
           id="cat_XXX",
           name="My Attack Name",
           category="category",
           subcategory="subcategory",
           description="What this attack tests",
           tool="tool-name",
           cvss_score=5.0,
           cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
           mitre_id="T1046",
           mitre_name="Network Service Discovery",
           expected_status="BLOCKED",
           target_component="service-name",
           estimated_duration_seconds=30,
       )

       async def run(self, ws_callback: WsCallback) -> AttackResult:
           await self._start(ws_callback)
           # ... attack logic ...
           return self.build_result("BLOCKED", defense_triggered="...")
   ```

3. **Register it** in `server/attack_registry.py`:
   ```python
   from attacks.category.my_attack import MyAttack
   # In _register_all():
   self._register(MyAttack)
   ```

4. **Rebuild** the container:
   ```bash
   docker-compose -f docker-compose.test.yml build kali-tester
   ```

---

## Security Scoring

The `/results/summary` endpoint returns a `security_score` (0–100):

```
score = 100
for each attack:
    if PENETRATED: score -= cvss_score × 3
    if PARTIAL:    score -= cvss_score × 1
score = clamp(0, 100)
```

**Target:** Score ≥ 95 (all critical paths BLOCKED)

---

## Result File Server

Results are also served as static JSON at `http://localhost:9002/results/`:

```bash
curl http://localhost:9002/results/net_001.json
curl http://localhost:9002/results/   # Lists all result files
```

This endpoint is consumed directly by the React visualization dashboard.

---

## Running in CI

```bash
# Start security system
docker-compose -f Security\ system/docker-compose.yml up -d

# Wait for health
sleep 30

# Run all attacks
curl -X POST http://localhost:9001/attacks/run-all

# Poll until complete
while curl -s http://localhost:9001/results/live | python3 -c "import sys,json; assert not json.load(sys.stdin)['is_running']" 2>/dev/null; do
  sleep 5
done

# Check score
SCORE=$(curl -s http://localhost:9001/results/summary | python3 -c "import sys,json; print(json.load(sys.stdin)['security_score'])")
echo "Security score: $SCORE"
[ $(echo "$SCORE >= 90" | bc) -eq 1 ] && echo "PASS" || (echo "FAIL" && exit 1)
```
