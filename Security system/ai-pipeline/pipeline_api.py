# /opt/chrono-vault/ai-pipeline/pipeline_api.py
# FastAPI wrapper — exposes pipeline as HTTP service for gateway-api to call
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional
from pipeline import ChronoVaultPipeline

app = FastAPI(title="Chrono-Vault AI Pipeline", version="3.0.0")

# Lazy singleton — initialized on first request, not at module load
# This prevents a crash if Ollama isn't up yet when the container starts
_pipeline: Optional[ChronoVaultPipeline] = None

def get_pipeline() -> ChronoVaultPipeline:
    global _pipeline
    if _pipeline is None:
        _pipeline = ChronoVaultPipeline()
    return _pipeline

class ProcessRequest(BaseModel):
    query: str
    rag_chunk: str = ""

class ProcessResponse(BaseModel):
    result: str

@app.get("/health")
async def health():
    return {"status": "ok", "service": "ai-pipeline"}

@app.post("/process", response_model=ProcessResponse)
async def process(request: ProcessRequest):
    try:
        pipeline = get_pipeline()
        result = await pipeline.process(request.rag_chunk, request.query)
        return ProcessResponse(result=result)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
