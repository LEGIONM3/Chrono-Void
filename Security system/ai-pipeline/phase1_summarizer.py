# ai-pipeline/phase1_summarizer.py
# ============================================================
# Chrono-Vault V3.0 — Phase 1: LLM Summarizer
#
# Sends a raw query to the remote LLM backend (vLLM / LM Studio)
# and returns a structured, concise summary.
#
# The LLM endpoint is REMOTE (outside Docker) — this service
# only performs HTTP calls, no local model loading.
# ============================================================

import os
import logging
import httpx
from pydantic import BaseModel

logger = logging.getLogger("chrono.summarizer")

LLM_ENDPOINT = os.environ.get("LLM_ENDPOINT", "http://host.docker.internal:8080")
LLM_TIMEOUT = float(os.environ.get("LLM_TIMEOUT_SECONDS", "60"))


class SummaryResult(BaseModel):
    original_query: str
    summary: str
    tokens_used: int = 0


async def summarize(query: str) -> SummaryResult:
    """
    Phase 1: Condense and structure the raw user query.

    Sends query to the LLM backend with a summarization system prompt.
    Returns a SummaryResult with the condensed query.
    """
    system_prompt = (
        "You are a query preprocessor. Condense the user's query into a clear, "
        "concise instruction. Remove filler words, clarify intent, and preserve "
        "all key technical terms. Respond with only the condensed query text."
    )

    payload = {
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": query},
        ],
        "temperature": 0.1,
        "max_tokens": 512,
        "stream": False,
    }

    async with httpx.AsyncClient(timeout=LLM_TIMEOUT) as client:
        try:
            response = await client.post(
                f"{LLM_ENDPOINT}/v1/chat/completions",
                json=payload,
            )
            response.raise_for_status()
            data = response.json()

            summary_text = (
                data.get("choices", [{}])[0]
                .get("message", {})
                .get("content", query)
                .strip()
            )
            tokens_used = data.get("usage", {}).get("total_tokens", 0)

            logger.debug(
                f"Summarizer: tokens={tokens_used} "
                f"original_len={len(query)} summary_len={len(summary_text)}"
            )

            return SummaryResult(
                original_query=query,
                summary=summary_text,
                tokens_used=tokens_used,
            )

        except httpx.ConnectError:
            logger.error(f"LLM endpoint unreachable: {LLM_ENDPOINT}")
            # Fallback: use original query
            return SummaryResult(original_query=query, summary=query)
        except Exception as e:
            logger.error(f"Summarizer error: {e}")
            return SummaryResult(original_query=query, summary=query)
