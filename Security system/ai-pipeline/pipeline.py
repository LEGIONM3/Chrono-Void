# ai-pipeline/pipeline.py
# ============================================================
# Chrono-Vault V3.0 — FastAPI Pipeline Orchestrator
#
# Routes:
#   GET  /health    — Liveness probe
#   POST /process   — Full 4-phase pipeline execution
# ============================================================

import logging
import os
from fastapi import FastAPI
from pydantic import BaseModel

from phase1_summarizer import summarize
from phase2_semantic_firewall import sanitize
from phase3_researcher import research
from phase4_executor import execute, ExecutorCommand

logger = logging.getLogger("chrono.pipeline")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)

app = FastAPI(title="Chrono-Vault AI Pipeline", version="3.0.0")


class PipelineRequest(BaseModel):
    query: str
    session_id: str = ""


class PipelineResponse(BaseModel):
    session_id: str
    original_query: str
    summary: str
    firewall_rejected: bool
    rejection_reason: str = ""
    patterns_stripped: list = []
    synthesis: str = ""
    sources_found: int = 0


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "chrono-pipeline", "version": "3.0.0"}


@app.post("/process", response_model=PipelineResponse)
async def process_query(req: PipelineRequest):
    """
    Execute the full 4-phase pipeline:
    Phase 1: Summarize → Phase 2: Firewall → Phase 3: Research → Phase 4: Execute
    """
    logger.info(f"Pipeline: session={req.session_id} query_len={len(req.query)}")

    # ── Phase 1: Summarize ────────────────────────────────────
    summary_result = await summarize(req.query)

    # ── Phase 2: Semantic Firewall ────────────────────────────
    firewall_result = sanitize(summary_result.summary)

    if firewall_result.rejected:
        logger.warning(
            f"Query rejected by firewall: reason={firewall_result.rejection_reason} "
            f"session={req.session_id}"
        )
        return PipelineResponse(
            session_id=req.session_id,
            original_query=req.query,
            summary=summary_result.summary,
            firewall_rejected=True,
            rejection_reason=firewall_result.rejection_reason,
        )

    # ── Phase 3: Research ─────────────────────────────────────
    research_result = await research(firewall_result.cleaned_query)

    # ── Phase 4: Auto-execute search result (optional) ────────
    # Only triggered if synthesis contains an explicit search directive
    if "[SEARCH:" in research_result.synthesis:
        import re
        match = re.search(r'\[SEARCH:([^\]]+)\]', research_result.synthesis)
        if match:
            cmd = ExecutorCommand(action="search_db", target=match.group(1).strip())
            exec_result = await execute(cmd)
            if exec_result.success:
                research_result.synthesis = research_result.synthesis.replace(
                    match.group(0), exec_result.output or ""
                )

    return PipelineResponse(
        session_id=req.session_id,
        original_query=req.query,
        summary=summary_result.summary,
        firewall_rejected=False,
        patterns_stripped=firewall_result.patterns_stripped,
        synthesis=research_result.synthesis,
        sources_found=research_result.sources_found,
    )
