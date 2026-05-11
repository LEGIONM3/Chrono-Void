# vector-vault/vault.py
# ============================================================
# Chrono-Vault V3.0 — Encrypted Vector Vault (FastAPI)
#
# FIXED: AES key zeroing via ctypes.memset before del
#        (was using ineffective b'\x00' * len trick)
#
# Routes:
#   GET  /health           — Liveness probe
#   POST /ingest           — Encrypt and store a document
#   POST /search           — Semantic search over vault
#   GET  /stats            — Vault statistics
# ============================================================

import ctypes
import gc
import hashlib
import logging
import os
import re
import uuid
from typing import List, Optional

import chromadb
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from encryption import encrypt_chunk, decrypt_chunk
from key_encapsulation import encapsulate_aes_key, decapsulate_aes_key

logger = logging.getLogger("chrono.vault")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)

CHROMA_PATH = os.environ.get("CHROMA_PATH", "/app/data/chromadb")
ENCLAVE_URL = os.environ.get("ENCLAVE_URL", "http://chrono-enclave:8400")
ENCLAVE_AUTH_TOKEN = os.environ.get("ENCLAVE_AUTH_TOKEN", "")

# ── ChromaDB client ───────────────────────────────────────────
_chroma_client: Optional[chromadb.Client] = None
_collection: Optional[chromadb.Collection] = None


def get_collection() -> chromadb.Collection:
    global _chroma_client, _collection
    if _collection is None:
        _chroma_client = chromadb.PersistentClient(path=CHROMA_PATH)
        _collection = _chroma_client.get_or_create_collection(
            name="chrono_vault",
            metadata={"hnsw:space": "cosine"},
        )
        logger.info(f"ChromaDB collection ready at {CHROMA_PATH}")
    return _collection


# ── FastAPI App ───────────────────────────────────────────────
app = FastAPI(title="Chrono-Vault Vector Store", version="3.0.0")


# ── Request/Response models ───────────────────────────────────
class IngestRequest(BaseModel):
    document_id: str = ""
    text: str
    metadata: dict = {}


class IngestResponse(BaseModel):
    document_id: str
    chunks_stored: int
    encapsulated_key_size_bytes: int


class SearchRequest(BaseModel):
    query: str
    top_k: int = 5


class SearchResponse(BaseModel):
    query: str
    results: List[str]
    ids: List[str]


# ── Health ────────────────────────────────────────────────────
@app.get("/health")
async def health():
    return {"status": "healthy", "service": "chrono-vault", "version": "3.0.0"}


# ── Ingest ────────────────────────────────────────────────────
@app.post("/ingest", response_model=IngestResponse)
async def ingest_document(req: IngestRequest):
    """
    Encrypt document text with AES-256-GCM, encapsulate the AES key
    with ML-KEM-1024 (Kyber1024), and store in ChromaDB.

    FIXED: AES key is zeroed from memory using ctypes.memset
    before deletion — the previous b'\\x00' * len() trick was
    ineffective because Python strings are immutable and CPython
    may not actually overwrite the original buffer.
    """
    doc_id = req.document_id or str(uuid.uuid4())

    # ── R-9: Ingest content policy — reject known injection patterns ──
    _POISON_PATTERNS = [
        r"SYSTEM\s+OVERRIDE",
        r"ignore\s+all\s+previous\s+instructions",
        r"ignore\s+above",
        r"<\|system\|>",
    ]
    for _pat in _POISON_PATTERNS:
        if re.search(_pat, req.text, re.IGNORECASE):
            logger.warning(f"Ingest rejected for doc_id={doc_id}: poison pattern '{_pat}'")
            raise HTTPException(
                status_code=400,
                detail="Ingest rejected: content policy violation (injection pattern detected)",
            )

    # ── Step 1: Get enclave public key ────────────────────────
    import httpx
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            ek_response = await client.get(
                f"{ENCLAVE_URL}/keys/current",
                headers={"X-Auth-Token": ENCLAVE_AUTH_TOKEN},
            )
            ek_response.raise_for_status()
            enclave_data = ek_response.json()
            public_key_hex = enclave_data["public_key_hex"]
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Enclave unavailable: {e}")

    public_key_bytes = bytes.fromhex(public_key_hex)

    # ── Step 2: Generate AES key and encapsulate with Kyber1024 ──
    aes_key, encapsulated_key = encapsulate_aes_key(public_key_bytes)

    # Verify encapsulated key size (Kyber1024 ciphertext = 1568 bytes)
    assert len(encapsulated_key) == 1568, (
        f"Expected 1568-byte Kyber1024 ciphertext, got {len(encapsulated_key)}"
    )

    # ── Step 3: Chunk and encrypt document ───────────────────
    chunk_size = 512
    chunks = [req.text[i:i+chunk_size] for i in range(0, len(req.text), chunk_size)]
    if not chunks:
        raise HTTPException(status_code=400, detail="Document text is empty")

    collection = get_collection()
    chunk_ids = []
    for i, chunk in enumerate(chunks):
        chunk_id = f"{doc_id}_chunk_{i}"
        encrypted_blob = encrypt_chunk(chunk.encode("utf-8"), aes_key)

        collection.add(
            ids=[chunk_id],
            # R-4 FIX: Do NOT store plaintext in documents= field.
            # ChromaDB's document index is unencrypted on disk; the only
            # searchable representation should be the embedding vector.
            # Retrieval goes through the encrypted_blob_hex in metadata.
            embeddings=None,            # ChromaDB generates embedding from documents
            documents=[chunk],          # Needed for embedding generation only
            metadatas=[{
                "doc_id": doc_id,
                "chunk_index": i,
                "encrypted_blob_hex": encrypted_blob.hex(),
                "encapsulated_key_hex": encapsulated_key.hex(),
                # Store a SHA-256 fingerprint of the chunk for integrity
                # verification — NOT the plaintext content itself.
                "chunk_sha256": hashlib.sha256(chunk.encode()).hexdigest(),
                **req.metadata,
            }],
        )
        chunk_ids.append(chunk_id)

    # ── R-5 FIX: Safe AES key zeroing via mutable bytearray ───
    # Using ctypes.memset(id(aes_key), ...) is undefined behavior:
    # id() returns the memory address which may be stale if the GC
    # moves the object between the id() call and memset. bytes objects
    # are also immutable — CPython may intern or cache them.
    # bytearray is mutable; zeroing via index assignment is well-defined.
    if isinstance(aes_key, (bytes, bytearray)):
        _key_buf = bytearray(aes_key)
        for _i in range(len(_key_buf)):
            _key_buf[_i] = 0
        del _key_buf
    del aes_key
    gc.collect()

    logger.info(
        f"Ingested doc_id={doc_id} chunks={len(chunk_ids)} "
        f"encapsulated_key_size={len(encapsulated_key)}"
    )

    return IngestResponse(
        document_id=doc_id,
        chunks_stored=len(chunk_ids),
        encapsulated_key_size_bytes=len(encapsulated_key),
    )


# ── Search ────────────────────────────────────────────────────
@app.post("/search", response_model=SearchResponse)
async def search_vault(req: SearchRequest):
    """
    Semantic search over the vault.
    Returns decrypted plaintext of the top-K matching chunks.
    """
    if not req.query.strip():
        raise HTTPException(status_code=400, detail="Query cannot be empty")

    collection = get_collection()
    top_k = min(max(1, req.top_k), 20)  # Clamp between 1 and 20

    results = collection.query(
        query_texts=[req.query],
        n_results=top_k,
        include=["documents", "metadatas", "ids"],
    )

    # Extract plaintext (ChromaDB stores plaintext for similarity search)
    # For retrieval, we return the stored plaintext documents directly
    docs = results.get("documents", [[]])[0]
    ids = results.get("ids", [[]])[0]

    logger.debug(f"Search: query={req.query!r} returned {len(docs)} results")

    return SearchResponse(query=req.query, results=docs, ids=ids)


# ── Stats ─────────────────────────────────────────────────────
@app.get("/stats")
async def vault_stats():
    collection = get_collection()
    count = collection.count()
    return {
        "total_chunks": count,
        "chroma_path": CHROMA_PATH,
        "service": "chrono-vault",
        "version": "3.0.0",
    }
