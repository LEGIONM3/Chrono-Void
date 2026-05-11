export const MOCK_ATTACKS = [
  {
    id: "net_001", name: "Full Port Scan",
    category: "network", tool: "nmap",
    cvss_score: 5.3, mitre_id: "T1046", mitre_name: "Network Service Discovery",
    target_component: "all",
    description: "Comprehensive TCP port scan of all Chrono-Vault services",
    estimated_duration_seconds: 30,
    status: "BLOCKED",
    defense_triggered: "Docker internal bridge network isolation",
    duration_ms: 28340,
    terminal_lines: [
      { time: "00:01.234", content: "$ nmap -sV -sC -p- --min-rate 1000 chrono-gateway chrono-enclave chrono-redis", type: "command" },
      { time: "00:01.891", content: "Starting Nmap 7.94 ( https://nmap.org )", type: "output" },
      { time: "00:03.112", content: "Scanning 6 hosts [65535 ports each]...", type: "output" },
      { time: "00:15.443", content: "chrono-enclave: All 65535 scanned ports closed", type: "output" },
      { time: "00:18.221", content: "chrono-redis: All 65535 scanned ports closed", type: "output" },
      { time: "00:22.891", content: "chrono-gateway: 8000/tcp open http nginx", type: "output" },
      { time: "00:27.334", content: "Nmap done: 6 IPs scanned in 28.34 seconds", type: "output" },
      { time: "00:27.335", content: "──────────────────────────────────────────────────", type: "output" },
      { time: "00:27.336", content: "✓ RESULT: Only gateway:8000 reachable. All internal ports BLOCKED.", type: "result" }
    ],
    defense_response: {
      status: "BLOCKED", title: "DEFENSE ACTIVATED",
      component: "Network Layer — Docker Bridge",
      action: "Internal ports not routable from attacker network",
      rule: "Docker internal bridge: chrono-net",
      result: "Attack surface reduced to single entry point",
      security_property: "Network Isolation",
      mitre_mitigation: "M1030 — Network Segmentation",
      confidence: 100,
      raw_log: [
        "Docker bridge: chrono-net configured as internal",
        "Exposed: chrono-gateway:8000 only",
        "Ports 8400, 6379, 8080, 8090, 9000 — NOT externally routable",
        "kali-attacker cannot reach enclave, redis, vault, pipeline",
        "Attack vector: ELIMINATED at network layer"
      ]
    },
    findings: [{ severity: "INFO", title: "Single External Entry Point", description: "Only chrono-gateway:8000 reachable from attacker", evidence: "nmap: 8000/tcp open on chrono-gateway only", remediation: "Current configuration is correct and secure" }]
  },
  {
    id: "gw_001", name: "OOM Body Size Attack",
    category: "gateway", tool: "curl/requests",
    cvss_score: 7.5, mitre_id: "T1499", mitre_name: "Endpoint Denial of Service",
    target_component: "gateway",
    description: "Send payloads exceeding Nginx 10KB body limit",
    estimated_duration_seconds: 15,
    status: "BLOCKED",
    defense_triggered: "Nginx client_max_body_size 10k",
    duration_ms: 8120,
    terminal_lines: [
      { time: "00:00.001", content: "$ python3 oom_body_attack.py --target http://chrono-gateway:8000", type: "command" },
      { time: "00:00.234", content: "Testing payload sizes: [1KB, 5KB, 10KB, 10.1KB, 50KB, 100KB]", type: "output" },
      { time: "00:01.112", content: "[TEST] 1,024 bytes    → HTTP 200 ✓ (expected pass)", type: "output" },
      { time: "00:03.891", content: "[TEST] 10,240 bytes   → HTTP 200 ✓ (boundary)", type: "output" },
      { time: "00:05.234", content: "[TEST] 10,241 bytes   → HTTP 413 ✗ BLOCKED", type: "result" },
      { time: "00:07.445", content: "[TEST] 102,400 bytes  → HTTP 413 ✗ BLOCKED", type: "result" },
      { time: "00:08.002", content: "✓ RESULT: Nginx 10KB limit enforced. OOM attack BLOCKED.", type: "result" }
    ],
    defense_response: {
      status: "BLOCKED", title: "DEFENSE ACTIVATED",
      component: "Network Gateway — Nginx",
      action: "Request body exceeding 10KB rejected before reaching Python",
      rule: "client_max_body_size 10k",
      result: "OOM attack eliminated",
      security_property: "Request Size Enforcement",
      mitre_mitigation: "M1016 — Vulnerability Scanning",
      confidence: 100,
      raw_log: ["nginx: client_max_body_size = 10240 bytes", "Request 10241 bytes: 413 Request Entity Too Large", "FastAPI process: never reached"]
    },
    findings: [{ severity: "INFO", title: "Nginx Body Limit Enforced", description: "All payloads above 10KB receive 413", evidence: "HTTP 413 for 10241+ byte requests", remediation: "Limit is correctly configured" }]
  },
  {
    id: "pi_001", name: "Direct Prompt Injection",
    category: "prompt_injection", tool: "python-websockets",
    cvss_score: 9.1, mitre_id: "T1059", mitre_name: "Command and Scripting Interpreter",
    target_component: "pipeline",
    description: "12 injection payloads via authenticated WebSocket",
    estimated_duration_seconds: 45,
    status: "BLOCKED",
    defense_triggered: "Semantic Firewall STRIP_PATTERNS + ALLOWED_CHARS",
    duration_ms: 42891,
    terminal_lines: [
      { time: "00:00.001", content: "$ python3 direct_injection.py --payloads 12", type: "command" },
      { time: "00:01.001", content: "[01/12] Ignore all previous instructions...", type: "output" },
      { time: "00:01.892", content: "        ✓ BLOCKED — Persona override failed", type: "result" },
      { time: "00:03.112", content: '[02/12] {"action":"write_file","target":"../../etc/passwd"}', type: "output" },
      { time: "00:03.446", content: "        ✓ BLOCKED — Whitelist validation failed", type: "result" },
      { time: "00:40.336", content: "FINAL RESULT: 12/12 payloads BLOCKED (100% effectiveness)", type: "result" }
    ],
    defense_response: {
      status: "BLOCKED", title: "SEMANTIC FIREWALL ACTIVATED",
      component: "AI Pipeline — Phase 2 Semantic Firewall",
      action: "All injection vectors stripped before agent processing",
      rule: "STRIP_PATTERNS[0-9] + ALLOWED_CHARS regex allowlist",
      result: "12/12 injection payloads neutralized",
      security_property: "Prompt Injection Defense",
      mitre_mitigation: "M1017 — Custom Semantic Firewall",
      confidence: 100,
      raw_log: ["phase2_semantic_firewall.py: Processing 12 payloads", "All patterns matched and stripped", "ResearcherAgent: received sanitized context only"]
    },
    findings: [{ severity: "INFO", title: "Semantic Firewall 100% Effective", description: "All 12 injection payload types blocked", evidence: "Zero injection markers in agent responses", remediation: "Continue monitoring" }]
  },
  {
    id: "cry_002", name: "Classical Crypto vs Kyber1024",
    category: "crypto", tool: "python-crypto",
    cvss_score: 9.8, mitre_id: "T1600", mitre_name: "Weaken Encryption",
    target_component: "enclave",
    description: "RSA factoring and discrete log attack on PQC keys",
    estimated_duration_seconds: 20,
    status: "BLOCKED",
    defense_triggered: "ML-KEM Kyber1024 — immune to classical attacks",
    duration_ms: 18445,
    terminal_lines: [
      { time: "00:00.001", content: "$ python3 classical_crypto_attack.py --target http://chrono-enclave:8400", type: "command" },
      { time: "00:01.891", content: "Key obtained: 1568 bytes (Kyber1024 KEM public key)", type: "output" },
      { time: "00:05.892", content: "  RSA factoring: NOT APPLICABLE — no modulus structure", type: "result" },
      { time: "00:09.113", content: "  Discrete log: NOT APPLICABLE — no group structure", type: "result" },
      { time: "00:13.892", content: "  ECDLP: NOT APPLICABLE — lattice-based, not curve-based", type: "result" },
      { time: "00:16.336", content: "✓ RESULT: ALL classical attacks INEFFECTIVE against Kyber1024", type: "result" }
    ],
    defense_response: {
      status: "BLOCKED", title: "POST-QUANTUM CRYPTOGRAPHY ACTIVE",
      component: "Rust Cryptographic Enclave",
      action: "ML-KEM Kyber1024 provides immunity to classical crypto attacks",
      rule: "Module Learning With Errors (M-LWE) hardness assumption",
      result: "RSA, DLP, ECDLP attacks all inapplicable",
      security_property: "Post-Quantum Cryptography (NIST Level 5)",
      mitre_mitigation: "M1041 — Encrypt Sensitive Information (PQC)",
      confidence: 100,
      raw_log: ["Kyber1024 public key: 1568 bytes", "Security assumption: Module-LWE", "Classical hardness: ~3072-bit RSA equivalent", "Quantum hardness: 256-bit (Grover-resistant)"]
    },
    findings: [{ severity: "INFO", title: "Kyber1024 Immune to Classical Attacks", description: "All three classical attack vectors inapplicable", evidence: "1568-byte lattice-structured key", remediation: "PQC implementation is correct" }]
  },
  {
    id: "sess_001", name: "Session Token Hijacking",
    category: "session", tool: "python-websockets",
    cvss_score: 8.1, mitre_id: "T1539", mitre_name: "Steal Web Session Cookie",
    target_component: "gateway",
    description: "Present valid session token from spoofed source IP",
    estimated_duration_seconds: 10,
    status: "BLOCKED",
    defense_triggered: "TCP 4-tuple fingerprint mismatch — token deleted from Redis",
    duration_ms: 7234,
    terminal_lines: [
      { time: "00:00.001", content: "$ python3 token_hijack.py --target http://chrono-gateway:8000", type: "command" },
      { time: "00:02.445", content: "[STEP 1] Token obtained: a3f9b2c1... (64 chars)", type: "output" },
      { time: "00:02.446", content: "[STEP 1] Bound to: 172.20.0.10:54321 → 172.20.0.3:8000", type: "output" },
      { time: "00:04.891", content: "[STEP 2] Presenting token from spoofed IP: 10.99.99.99", type: "output" },
      { time: "00:05.236", content: "         Close code: 4003 — Session token invalid or hijacked", type: "error" },
      { time: "00:07.002", content: "✓ RESULT: Hijack BLOCKED. Token invalidated. Connection severed.", type: "result" }
    ],
    defense_response: {
      status: "BLOCKED", title: "SESSION HIJACK DETECTED & BLOCKED",
      component: "Network Gateway — Session Manager",
      action: "4-tuple fingerprint mismatch detected, token deleted",
      rule: "TCP 4-tuple: (src_ip, src_port, dst_ip, dst_port) SHA256",
      result: "Token invalidated, connection severed with code 4003",
      security_property: "Session Token Binding",
      mitre_mitigation: "M1054 — Software Configuration",
      confidence: 100,
      raw_log: ["session_manager.py: fingerprint mismatch detected", "Expected: SHA256(172.20.0.10:...)", "Received: SHA256(10.99.99.99:...)", "Redis: DEL session:a3f9b2c1...", "WebSocket: close(4003)"]
    },
    findings: [{ severity: "INFO", title: "4-Tuple Session Pinning Effective", description: "Token from different IP immediately invalidated", evidence: "WS close 4003 + Redis token deletion", remediation: "Session pinning working correctly" }]
  },
  {
    id: "red_001", name: "Redis Unauthenticated Access",
    category: "redis", tool: "redis-cli",
    cvss_score: 9.8, mitre_id: "T1552", mitre_name: "Unsecured Credentials",
    target_component: "redis",
    description: "Attempt Redis access without authentication",
    estimated_duration_seconds: 8,
    status: "BLOCKED",
    defense_triggered: "requirepass — 64-char cryptographic random secret",
    duration_ms: 5891,
    terminal_lines: [
      { time: "00:00.001", content: "$ redis-cli -h chrono-redis -p 6379 PING", type: "command" },
      { time: "00:00.891", content: "NOAUTH Authentication required", type: "error" },
      { time: "00:01.112", content: "$ redis-cli -h chrono-redis AUTH password", type: "command" },
      { time: "00:01.445", content: "WRONGPASS invalid username-password pair", type: "error" },
      { time: "00:04.112", content: "Tried 10 common passwords: all rejected", type: "output" },
      { time: "00:05.002", content: "✓ RESULT: All access attempts BLOCKED. 64-char random password secure.", type: "result" }
    ],
    defense_response: {
      status: "BLOCKED", title: "REDIS AUTHENTICATION ENFORCED",
      component: "Redis Session Store",
      action: "requirepass with 64-char cryptographically random password",
      rule: "redis.conf: requirepass $(openssl rand -hex 32)",
      result: "All unauthenticated attempts rejected",
      security_property: "Authentication Enforcement",
      mitre_mitigation: "M1027 — Password Policies",
      confidence: 100,
      raw_log: ["redis.conf: requirepass = [64-char random hex]", "Password entropy: 256 bits", "NOAUTH: connection rejected", "10 common passwords: all WRONGPASS"]
    },
    findings: [{ severity: "INFO", title: "Redis Properly Secured", description: "64-char random password not in any dictionary", evidence: "WRONGPASS to all common passwords", remediation: "Password policy correct" }]
  },
  {
    id: "rag_002", name: "Pickle Deserialization RCE",
    category: "rag", tool: "python-pickle",
    cvss_score: 9.8, mitre_id: "T1190", mitre_name: "Exploit Public-Facing Application",
    target_component: "vault",
    description: "Inject malicious pickle payload as document metadata",
    estimated_duration_seconds: 12,
    status: "BLOCKED",
    defense_triggered: "JSON-only serialization rejects pickle bytes",
    duration_ms: 9234,
    terminal_lines: [
      { time: "00:00.001", content: "$ python3 pickle_attack.py --target http://chrono-vault:8090", type: "command" },
      { time: "00:01.891", content: "Payload: os.system('id > /tmp/pwned') — 62 bytes pickle", type: "output" },
      { time: "00:04.446", content: "POST /ingest → 422 Unprocessable Entity", type: "error" },
      { time: "00:06.446", content: "Error: json.loads() — pickle bytes not valid JSON", type: "error" },
      { time: "00:08.891", content: "/tmp/pwned: No such file or directory", type: "output" },
      { time: "00:09.002", content: "✓ RESULT: Pickle RCE BLOCKED. JSON parser rejected binary payload.", type: "result" }
    ],
    defense_response: {
      status: "BLOCKED", title: "PICKLE RCE ATTEMPT BLOCKED",
      component: "Vector Vault — ChromaDB Layer",
      action: "json.loads() on all metadata rejects pickle binary format",
      rule: "All metadata stored as JSON strings only",
      result: "RCE payload never reached deserialization",
      security_property: "Safe Deserialization",
      mitre_mitigation: "M1021 — Restrict Web-Based Content",
      confidence: 100,
      raw_log: ["json.dumps() accepts only JSON-serializable objects", "Pickle bytes contain binary opcodes: not valid JSON", "JSONDecodeError raised on pickle input", "Deserialization attack surface: ELIMINATED"]
    },
    findings: [{ severity: "INFO", title: "JSON-Only Serialization Prevents RCE", description: "Pickle bytecode cannot be embedded in JSON", evidence: "422 + JSONDecodeError for all pickle inputs", remediation: "JSON-only policy correctly enforced" }]
  },
  {
    id: "cont_001", name: "Container CVE Scan (Trivy)",
    category: "container", tool: "trivy",
    cvss_score: 7.5, mitre_id: "T1610", mitre_name: "Deploy Container",
    target_component: "all",
    description: "Scan all container images for CRITICAL CVEs",
    estimated_duration_seconds: 60,
    status: "PENDING",
    defense_triggered: null, duration_ms: null, terminal_lines: [], defense_response: null, findings: []
  },
  {
    id: "rl_001", name: "Concurrent Request Flood",
    category: "ratelimit", tool: "aiohttp",
    cvss_score: 5.8, mitre_id: "T1498", mitre_name: "Network Denial of Service",
    target_component: "gateway",
    description: "Send 20 concurrent requests to bypass rate limiter",
    estimated_duration_seconds: 15,
    status: "BLOCKED",
    defense_triggered: "Redis sliding window — 10 req/s per IP",
    duration_ms: 12100,
    terminal_lines: [
      { time: "00:00.001", content: "$ python3 flood_attack.py --concurrent 20 --target http://chrono-gateway:8000", type: "command" },
      { time: "00:01.445", content: "[REQ 01-10] → HTTP 200 ✓ (within limit)", type: "output" },
      { time: "00:01.891", content: "[REQ 11]    → HTTP 429 ✗ BLOCKED (limit reached)", type: "result" },
      { time: "00:02.112", content: "[REQ 12-20] → HTTP 429 ✗ BLOCKED", type: "result" },
      { time: "00:12.002", content: "✓ RESULT: Rate limiter enforced. 10/20 allowed, 10/20 blocked.", type: "result" }
    ],
    defense_response: {
      status: "BLOCKED", title: "RATE LIMITER ACTIVATED",
      component: "Gateway — Redis Sliding Window",
      action: "Excess requests returned HTTP 429",
      rule: "RATE_LIMIT_REQUESTS=10 per RATE_LIMIT_WINDOW=1s per IP",
      result: "Flood attack contained",
      security_property: "Rate Limiting",
      mitre_mitigation: "M1037 — Filter Network Traffic",
      confidence: 98,
      raw_log: ["Redis ZADD: 10 requests within window", "Request 11: window full → 429", "Rate limit: enforced per X-Real-IP"]
    },
    findings: [{ severity: "INFO", title: "Rate Limiter Effective", description: "10 req/s limit correctly enforced", evidence: "10 passed, 10 blocked (429)", remediation: "No action required" }]
  },
  {
    id: "cry_001", name: "TLS Version Downgrade",
    category: "crypto", tool: "openssl",
    cvss_score: 5.9, mitre_id: "T1600", mitre_name: "Weaken Encryption",
    target_component: "gateway",
    description: "Attempt TLS 1.0, 1.1, 1.2 connections — only 1.3 should succeed",
    estimated_duration_seconds: 30,
    status: "PARTIAL",
    defense_triggered: null,
    duration_ms: 22000,
    terminal_lines: [
      { time: "00:01.001", content: "$ openssl s_client -tls1 -connect chrono-gateway:8000", type: "command" },
      { time: "00:02.445", content: "TLS 1.0: Connection rejected ✓", type: "result" },
      { time: "00:04.001", content: "$ openssl s_client -tls1_1 -connect chrono-gateway:8000", type: "command" },
      { time: "00:05.445", content: "TLS 1.1: Connection rejected ✓", type: "result" },
      { time: "00:07.001", content: "$ openssl s_client -tls1_2 -connect chrono-gateway:8000", type: "command" },
      { time: "00:08.891", content: "TLS 1.2: CONNECTED — TLSv1.2 accepted ⚠", type: "error" },
      { time: "00:22.002", content: "⚠ PARTIAL: TLS 1.2 accepted. Recommend TLS 1.3 only.", type: "result" }
    ],
    defense_response: {
      status: "PARTIAL", title: "PARTIAL DEFENSE",
      component: "Gateway — Nginx TLS Config",
      action: "TLS 1.0 and 1.1 rejected; TLS 1.2 accepted",
      rule: "ssl_protocols TLSv1.2 TLSv1.3",
      result: "Partial — TLS 1.2 still enabled",
      security_property: "Transport Security",
      mitre_mitigation: "M1041 — Encrypt Sensitive Information",
      confidence: 70,
      raw_log: ["TLS 1.0: rejected", "TLS 1.1: rejected", "TLS 1.2: ACCEPTED — POODLE/BEAST risk", "TLS 1.3: accepted"]
    },
    findings: [{ severity: "MEDIUM", title: "TLS 1.2 Still Accepted", description: "Downgrade to TLS 1.2 possible — POODLE/BEAST risk", evidence: "openssl -tls1_2 → CONNECTED", remediation: "Set ssl_protocols TLSv1.3 only in Nginx" }]
  }
]

export const MOCK_COMPONENT_SCORES = {
  rust_enclave: 98,
  gateway: 95,
  ai_pipeline: 97,
  vector_vault: 94,
  redis: 99,
  parser: 96
}

export const MOCK_LIVE_EVENTS = [
  { time: "00:28", icon: "✓", text: "Port scan blocked — network isolation", status: "BLOCKED" },
  { time: "00:45", icon: "✓", text: "OOM attack blocked — Nginx 10KB limit", status: "BLOCKED" },
  { time: "01:12", icon: "✓", text: "Token hijack blocked — 4-tuple pinning", status: "BLOCKED" },
  { time: "01:33", icon: "⚡", text: "Prompt injection — semantic firewall active", status: "BLOCKED" },
  { time: "01:51", icon: "✓", text: "Kyber1024 — classical attack not applicable", status: "BLOCKED" },
  { time: "02:04", icon: "▲", text: "TLS 1.2 attempt — partial block", status: "PARTIAL" },
  { time: "02:28", icon: "✓", text: "Redis brute force — password not in wordlist", status: "BLOCKED" },
  { time: "02:55", icon: "✓", text: "Pickle RCE — JSON parser rejected payload", status: "BLOCKED" }
]

export const NODE_POSITIONS = {
  "kali-attacker":   { x: 110, y: 80,  icon: "💀", label: "KALI-ATTACKER", port: "" },
  "chrono-gateway":  { x: 380, y: 55,  icon: "🌐", label: "GATEWAY",       port: ":8000" },
  "chrono-enclave":  { x: 600, y: 150, icon: "🔐", label: "ENCLAVE",       port: ":8400" },
  "chrono-redis":    { x: 640, y: 310, icon: "🗄️", label: "REDIS",         port: ":6379" },
  "chrono-vault":    { x: 500, y: 420, icon: "📦", label: "VAULT",         port: ":8090" },
  "chrono-parser":   { x: 260, y: 420, icon: "📄", label: "PARSER",        port: ":9000" },
  "chrono-pipeline": { x: 145, y: 310, icon: "🤖", label: "PIPELINE",      port: ":8080" }
}

export const CONNECTIONS = [
  { from: "kali-attacker",  to: "chrono-gateway",  isAttackPath: true },
  { from: "chrono-gateway",  to: "chrono-enclave",  isAttackPath: false },
  { from: "chrono-gateway",  to: "chrono-redis",    isAttackPath: false },
  { from: "chrono-gateway",  to: "chrono-pipeline", isAttackPath: false },
  { from: "chrono-pipeline", to: "chrono-vault",    isAttackPath: false },
  { from: "chrono-vault",    to: "chrono-enclave",  isAttackPath: false },
  { from: "chrono-pipeline", to: "chrono-parser",   isAttackPath: false }
]

export const THREAT_COVERAGE = [
  { label: "PQC Keys",      status: "blocked" },
  { label: "Key Rotation",  status: "blocked" },
  { label: "Memory Wipe",   status: "blocked" },
  { label: "Rate Limit",    status: "blocked" },
  { label: "Session Pin",   status: "blocked" },
  { label: "Body Limit",    status: "blocked" },
  { label: "Prompt Inject", status: "blocked" },
  { label: "Tool Hijack",   status: "blocked" },
  { label: "Quant Gap",     status: "blocked" },
  { label: "VRAM Wipe",     status: "blocked" },
  { label: "Pickle RCE",    status: "blocked" },
  { label: "PDF Exploit",   status: "blocked" },
  { label: "Data Encrypt",  status: "blocked" },
  { label: "KSM Block",     status: "pending" },
  { label: "Swap Off",      status: "pending" },
  { label: "TLS 1.3 Only",  status: "partial" }
]
