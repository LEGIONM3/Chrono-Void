# /opt/chrono-vault/vector-vault/vault_api.py
import os
import hashlib
import struct
import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional
from vault import ChronoVault

app = FastAPI(title="Chrono-Vault Vector Vault", version="3.0.0")
vault = ChronoVault()

PARSER_URL = os.environ.get("PARSER_URL", "http://chrono-parser:9000")

def embed_text(text: str) -> list:
    """
    Deterministic hash-based embedding (384-dim float32).
    Functional for cosine-similarity testing without any model download.
    Replace with SentenceTransformer when model loading is enabled.
    """
    dim = 384
    result = []
    seed = text.encode("utf-8")
    for i in range(dim):
        h = hashlib.sha256(seed + i.to_bytes(4, "little")).digest()
        val = struct.unpack("f", h[:4])[0]
        result.append(val)
    norm = (sum(x * x for x in result) ** 0.5) or 1.0
    return [x / norm for x in result]


class IngestRequest(BaseModel):
    doc_id: str
    text: Optional[str] = None
    pdf_base64: Optional[str] = None

class SearchRequest(BaseModel):
    query: str
    n_results: int = 5

@app.get("/health")
async def health():
    return {"status": "ok", "service": "vector-vault"}

@app.post("/ingest")
async def ingest(request: IngestRequest):
    plaintext = request.text

    if not plaintext and request.pdf_base64:
        # Send PDF to sandboxed parser
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                f"{PARSER_URL}/",
                json={"pdf_base64": request.pdf_base64}
            )
        if resp.status_code != 200:
            raise HTTPException(status_code=500, detail="Parser failed")
        plaintext = resp.json().get("text", "")

    if not plaintext:
        raise HTTPException(status_code=400, detail="No text or PDF provided")

    embedding = embed_text(plaintext[:512])
    await vault.ingest_document(request.doc_id, plaintext, embedding)
    return {"status": "ok", "doc_id": request.doc_id}

@app.post("/search")
async def search(request: SearchRequest):
    query_embedding = embed_text(request.query)
    results = vault.search(query_embedding, request.n_results)
    return {"results": results, "count": len(results)}
