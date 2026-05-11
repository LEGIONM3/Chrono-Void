# ai-pipeline/phase3_researcher.py
# ============================================================
# Chrono-Vault V3.0 — Phase 3: Researcher Agent
#
# Searches the vector vault for relevant encrypted chunks,
# then uses the LLM to synthesize a research answer.
# ============================================================

import os
import logging
import httpx
from pydantic import BaseModel
from typing import List

logger = logging.getLogger("chrono.researcher")

LLM_ENDPOINT = os.environ.get("LLM_ENDPOINT", "http://host.docker.internal:8080")
VAULT_URL = os.environ.get("VAULT_URL", "http://chrono-vault:8090")
LLM_TIMEOUT = float(os.environ.get("LLM_TIMEOUT_SECONDS", "60"))
SEARCH_TOP_K = int(os.environ.get("SEARCH_TOP_K", "5"))


class ResearchResult(BaseModel):
    query: str
    context_chunks: List[str]
    synthesis: str
    sources_found: int


async def research(sanitized_query: str) -> ResearchResult:
    """
    Phase 3: Retrieve relevant context from vault and synthesize answer.

    1. Search the vector vault for top-K relevant chunks
    2. Decrypt and assemble context
    3. Submit to LLM for synthesis
    """
    context_chunks: List[str] = []

    # ── Step 1: Search vector vault ───────────────────────────
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            search_response = await client.post(
                f"{VAULT_URL}/search",
                json={"query": sanitized_query, "top_k": SEARCH_TOP_K},
            )
            search_response.raise_for_status()
            search_data = search_response.json()
            context_chunks = search_data.get("results", [])
            logger.debug(
                f"Vault returned {len(context_chunks)} chunks for query_prefix={sanitized_query[:60]!r}"
            )
    except httpx.ConnectError:
        logger.error(f"Vector vault unreachable: {VAULT_URL}")
    except Exception as e:
        logger.error(f"Vault search error: {e}")

    # ── Step 2: LLM synthesis ─────────────────────────────────
    context_text = (
        "\n\n".join(f"[Chunk {i+1}]: {chunk}" for i, chunk in enumerate(context_chunks))
        if context_chunks
        else "No relevant context found in vault."
    )

    system_prompt = (
        "You are a precise research assistant. "
        "Using ONLY the provided context chunks, answer the user's query. "
        "If the context does not contain sufficient information, say so explicitly. "
        "Do not fabricate information beyond the context."
    )

    user_message = (
        f"Query: {sanitized_query}\n\n"
        f"Context:\n{context_text}\n\n"
        f"Provide a precise, factual answer based solely on the context above."
    )

    synthesis = "Synthesis unavailable — LLM endpoint unreachable."
    try:
        async with httpx.AsyncClient(timeout=LLM_TIMEOUT) as client:
            llm_response = await client.post(
                f"{LLM_ENDPOINT}/v1/chat/completions",
                json={
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_message},
                    ],
                    "temperature": 0.2,
                    "max_tokens": 1024,
                    "stream": False,
                },
            )
            llm_response.raise_for_status()
            llm_data = llm_response.json()
            synthesis = (
                llm_data.get("choices", [{}])[0]
                .get("message", {})
                .get("content", synthesis)
                .strip()
            )
    except Exception as e:
        logger.error(f"LLM synthesis error: {e}")

    return ResearchResult(
        query=sanitized_query,
        context_chunks=context_chunks,
        synthesis=synthesis,
        sources_found=len(context_chunks),
    )
