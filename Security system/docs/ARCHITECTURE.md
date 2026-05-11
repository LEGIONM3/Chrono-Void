# Chrono-Vault V3.0 — Architecture

## System Overview

Chrono-Vault is a post-quantum secure AI vault. Documents are encrypted with AES-256-GCM, and AES keys are encapsulated with ML-KEM-1024 (Kyber1024). All cryptographic key material is managed by an isolated Rust enclave with VDF-seeded key rotation.

## Container Architecture

```
                         ┌─────────────────────────────────────┐
  User / Client          │           chrono-net (bridge)        │
       │                 │                                      │
       │ WebSocket        │  ┌──────────────┐                   │
       └─────────────────┼─▶│chrono-gateway│ :8000              │
                         │  │  FastAPI     │                   │
                         │  │  Rate Limit  │──────────────────┐│
                         │  │  Session Pin │                  ││
                         │  └──────────────┘                  ││
                         │         │                          ││
                         │    POST /process                   ││
                         │         ▼                          ││
                         │  ┌──────────────┐                  ││
                         │  │chrono-pipeline│ :8001            ││
                         │  │  Ph1: Summary│                  ││
                         │  │  Ph2: Firewall│                 ││
                         │  │  Ph3: Research│──┐              ││
                         │  │  Ph4: Executor│  │              ││
                         │  └──────────────┘  │              ││
                         │                    │ POST /search  ││
                         │  ┌─────────────────▼──┐           ││
                         │  │  chrono-vault  :8090│           ││
                         │  │  ChromaDB (AES-GCM) │           ││
                         │  │  Kyber1024 KEM      │──┐        ││
                         │  └─────────────────────┘  │       ││
                         │                           │       ││
                         │     GET /keys/current     │       ││
                         │  ┌────────────────────────▼──┐   ││
                         │  │  chrono-enclave  :8400     │◀──┘│
                         │  │  ML-KEM-1024 Keypairs      │    │
                         │  │  VDF Rotation (~5s/60s)    │    │
                         │  └────────────────────────────┘    │
                         │                                    │
                         │  ┌──────────────┐                  │
                         │  │chrono-redis  │ (internal only)  │
                         │  │  Sessions    │◀─────────────────┘
                         │  │  Rate Limits │
                         │  └──────────────┘
                         │
                         │  ┌──────────────────────────────────┐
                         │  │ chrono-parser (network_mode:none) │
                         │  │  Reads: /exchange/input/          │
                         │  │  Writes: /exchange/output/        │
                         │  └──────────────────────────────────┘
                         └─────────────────────────────────────┘
```

## Data Flow: Document Ingest

```
PDF/TXT → parser-exchange volume → chrono-parser → extracted text
    → POST /ingest (chrono-vault)
        → GET /keys/current (chrono-enclave, X-Auth-Token required)
            ← Kyber1024 public key (1568 bytes)
        → encapsulate_aes_key(public_key)
            → Kyber1024 KEM: generates AES-256 key + 1568-byte ciphertext
        → AES-256-GCM encrypt each chunk
        → Store in ChromaDB: {encrypted_blob_hex, encapsulated_key_hex}
        → ctypes.memset(id(aes_key), 0, len) → del aes_key → gc.collect()
```

## Data Flow: User Query

```
User → WebSocket → chrono-gateway
    → Rate limit check (Redis sorted set)
    → Session IP validation (Redis key-value)
    → POST /process → chrono-pipeline
        → Phase 1: Summarize (remote LLM)
        → Phase 2: Semantic Firewall (regex + entropy)
            → REJECT if injection detected
        → Phase 3: Research (POST /search → chrono-vault)
            → ChromaDB cosine similarity search
            → Return top-K plaintext chunks
        → Phase 4: Executor (whitelisted commands only)
            → search_db: POST /search → chrono-vault
            → write_file: /app/sandbox/ only
    ← Synthesized response
← WebSocket message
```

## Network Topology

| Container | Connects To | Protocol |
|---|---|---|
| chrono-gateway | chrono-enclave | HTTP (X-Auth-Token) |
| chrono-gateway | chrono-redis | Redis protocol (password) |
| chrono-gateway | chrono-pipeline | HTTP |
| chrono-pipeline | chrono-vault | HTTP |
| chrono-pipeline | LLM (external) | HTTP (host.docker.internal) |
| chrono-vault | chrono-enclave | HTTP (X-Auth-Token) |
| chrono-parser | **NONE** | Isolated (network_mode: none) |

## Volume Mounts

| Volume | Mount Point | Contents |
|---|---|---|
| `chrono-vault-data` | `/app/data` in chrono-vault | ChromaDB persistent storage |
| `chrono-audit-logs` | `/var/log/chrono-vault` in chrono-vault | SHA-256 chained audit log |
| `parser-exchange` | `/app/exchange` in parser + vault | IPC: PDF in, text out |

## Security Properties (Enforced)

| Property | Mechanism | Where |
|---|---|---|
| Post-quantum key encapsulation | ML-KEM-1024 (Kyber1024) | chrono-vault + chrono-enclave |
| Authenticated encryption | AES-256-GCM | chrono-vault |
| Sequential key rotation delay | RSA-group VDF (T=2^20) | chrono-enclave |
| Enclave API authentication | X-Auth-Token + SHA-256 comparison | chrono-enclave |
| Rate limiting (10 req/s/IP) | Redis sliding window | chrono-gateway |
| Session IP pinning | Redis TTL key-value | chrono-gateway |
| AES key memory zeroing | ctypes.memset + gc.collect | chrono-vault |
| Tamper-evident logging | SHA-256 hash chain | shared/audit_log.py |
| Injection sanitization | Multi-layer regex firewall | chrono-pipeline |
| Executor sandboxing | Path validation + whitelist | chrono-pipeline |
| Parser network isolation | network_mode: none | chrono-parser |
| Secret externalization | Docker env vars only | All services |
| Non-root containers | UID 1000 (chrono) | All services |
| No new privileges | security_opt | All services |
| Capability drop | cap_drop: ALL | All services |

## Security Properties (NOT Enforced in Docker)

> These require bare-metal deployment. Documented for transparency.

| Property | Bare-Metal Mechanism | Docker Limitation |
|---|---|---|
| KSM (Kernel Same-page Merging) disable | `/sys/kernel/mm/ksm/run = 0` | Requires privileged container |
| Swap encryption/disable | `/proc/sys/vm/swappiness = 0` | Host kernel setting only |
| CPU cache isolation | CPU pinning + NUMA | Docker does not enforce CPU affinity by core |
| True gVisor syscall isolation | gVisor runtime | Requires `--runtime=runsc` on Linux host |
| TPM key sealing | TPM2 device + tpm2-tools | No TPM available in Docker |
| Bare-metal memory zeroing | Hardware flush | OS-level, not container-level |
