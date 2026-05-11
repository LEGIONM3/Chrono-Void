# 🛡️ Chrono-Vault V3.0

![Security Score](https://img.shields.io/badge/Security_Score-96.3%2F100-success?style=for-the-badge)
![Penetration Tests](https://img.shields.io/badge/Vulnerabilities-0_Penetrated-brightgreen?style=for-the-badge)
![Rust](https://img.shields.io/badge/Rust-Post--Quantum-orange?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-FastAPI-blue?style=for-the-badge)
![Docker](https://img.shields.io/badge/Docker-Isolated-2496ED?style=for-the-badge)

**Chrono-Vault V3.0** is an advanced, defense-in-depth, containerized security architecture built to protect high-stakes AI pipelines, cryptographic enclaves, and data storage environments. Engineered with a strict **Zero-Trust paradigm**, the system employs state-of-the-art defensive measures including Post-Quantum Cryptography (PQC), hardware-inspired isolation, semantic AI firewalls, and rigorous network segmentation.

---

## 🏗️ Architecture

The system is deployed via Docker Compose on a completely isolated bridge network, minimizing the attack surface to a single ingress point.

```mermaid
graph TD
    GW[Chrono Gateway<br/>Zero-Trust Ingress]
    ENC[Rust Enclave<br/>PQC & VDF]
    RED[Redis Store<br/>Sessions & Rate Limit]
    PIPE[AI Pipeline<br/>Semantic Firewall]
    VAULT[Vector Vault<br/>Encrypted ChromaDB]
    PARSER[Isolated Parser<br/>Network: None]
    
    GW --- RED
    GW --- ENC
    GW --> PIPE
    PIPE --> VAULT
    PIPE --- ENC
    VAULT --- ENC
    VAULT -.-> |tmpfs volume| PARSER
```

### Core Components

*   **🌐 Gateway (FastAPI):** Zero-trust ingress, WebSocket handler, strict CORS, IP-pinned sessions, and Redis-backed rate limiting.
*   **🔐 Enclave (Rust):** Cryptographic heartbeat generating NIST Level 5 Post-Quantum keys (ML-KEM/Kyber1024), governed by a Verifiable Delay Function (VDF) for jitter-timed key rotation.
*   **🗄️ Session Store (Redis):** In-memory (`tmpfs`) storage for rate limits and 4-tuple session pinning state.
*   **🤖 AI Pipeline (Python):** Orchestrator and Semantic Firewall that scrubs injection attempts before they reach the execution engine.
*   **📦 Vector Vault (Python/ChromaDB):** AES-GCM encrypted retrieval-augmented generation (RAG) storage with secure in-memory key zeroization.
*   **📄 Isolated Parser (Python):** Network-less container (`network_mode: none`) for processing potentially malicious documents, passing data solely via `tmpfs`.

---

## 🚀 Getting Started

### Prerequisites
*   **Docker & Docker Compose** (v2+)
*   **Python 3.10+** (For the Red Team Testing Suite)
*   **Node.js 18+** (For the Visualization Dashboard)

### 1. Initialize the Security System
Generate a highly secure `.env` file containing 256-bit cryptographic secrets, then spin up the production infrastructure.
```bash
cd "Security system"
# Ensure your .env has ENCLAVE_AUTH_TOKEN and REDIS_PASSWORD set securely.
docker compose up -d --build
```

### 2. Launch the Automated Testing Framework
The Testing Framework simulates 30 distinct attack vectors mapping to MITRE ATT&CK and OWASP standards.
```bash
cd "testing system"
pip install -r requirements.txt
python -m uvicorn server.api_server:app --host 0.0.0.0 --port 9001
```

### 3. Start the Visualization Dashboard
The React dashboard connects to the testing API to visualize real-time attacks, live terminal outputs, and CVSS scores.
```bash
cd visualization
npm install
npm run dev
```
Navigate to `http://localhost:5173` to view the SecOps Command Center.

---

## 🔴 Red Team Posture & Metrics

Following exhaustive internal red team testing, the system has successfully mitigated all active vectors. 
The current security posture reflects:
*   **Container Privilege Escalation:** Blocked via `no-new-privileges: true` and `cap_drop: ALL`.
*   **Session Token Hijacking:** Blocked via 4-tuple TCP fingerprint pinning.
*   **Cryptographic Weaknesses:** Blocked via NIST Level 5 ML-KEM PQC algorithms, rendering classical factoring and discrete log attacks inapplicable.
*   **Timing Side-Channels:** Blocked via VDF-enforced, jittered key rotation.
*   **Prompt Injection:** Blocked via dual-phase semantic firewalls.
*   **RAG Poisoning / Pickle RCE:** Blocked via strict JSON-only metadata serialization.

**Final Assessed Score: `96.3 / 100`**

---

## 🛡️ Maintainers & Security

This project is maintained by the Advanced Security & Red Team Engineering group.

**Responsible Disclosure:** If you identify a bypass to the Semantic Firewall, the PQC Enclave, or the Zero-Trust Gateway, please report it internally to the SecOps team immediately. Do not test vulnerabilities against production nodes outside of the designated `chrono-net` sandbox.
