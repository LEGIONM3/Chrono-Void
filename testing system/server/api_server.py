# testing-system/server/api_server.py
# ============================================================
# FastAPI attack orchestration server — port 9001
#
# Endpoints:
#   GET  /health
#   GET  /attacks                       list all registered attacks
#   GET  /attacks/{id}                  single attack metadata
#   POST /attacks/{id}/run              trigger attack → job_id
#   GET  /attacks/{id}/result           get completed result JSON
#   GET  /results/summary               aggregated security score
#   GET  /results/live                  current running status
#   DELETE /results                     clear all results
#   POST /attacks/run-all               run all attacks in sequence
#   POST /attacks/run-category/{cat}    run attacks by category
#   WS   /ws/live                       live terminal stream
# ============================================================

import asyncio
import logging
import os
import uuid
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import (
    BackgroundTasks,
    FastAPI,
    HTTPException,
    WebSocket,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from server.attack_registry import get_registry
from server.result_store import get_result_store
from server.websocket_manager import get_ws_manager

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("chrono.api_server")

CORS_ORIGINS = os.environ.get(
    "CORS_ORIGINS", "http://localhost:3000,http://localhost:5173"
).split(",")

# ── Application lifecycle ─────────────────────────────────────
_current_job_id: Optional[str] = None
_is_running: bool = False


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Chrono-Vault Testing System API starting on port 9001")
    registry = get_registry()
    logger.info(f"Attack registry loaded: {len(registry.all_attacks())} attacks registered")
    yield
    logger.info("API server shutting down")


app = FastAPI(
    title="Chrono-Vault Red Team Testing API",
    version="3.0.0",
    description="Attack orchestration API for Chrono-Vault security testing",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Health ────────────────────────────────────────────────────
@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "service": "chrono-vault-testing-api",
        "version": "3.0.0",
        "attacks_registered": len(get_registry().all_attacks()),
    }


# ── Attack listing ────────────────────────────────────────────
@app.get("/attacks")
async def list_attacks(category: Optional[str] = None):
    """List all registered attacks, optionally filtered by category."""
    registry = get_registry()
    attacks = registry.all_attacks()
    if category:
        attacks = [a for a in attacks if a["category"] == category]
    return {"attacks": attacks, "total": len(attacks)}


@app.get("/attacks/{attack_id}")
async def get_attack(attack_id: str):
    """Get metadata for a single attack."""
    registry = get_registry()
    meta = registry.get(attack_id)
    if not meta:
        raise HTTPException(status_code=404, detail=f"Attack '{attack_id}' not found")
    return meta


# ── Attack execution ──────────────────────────────────────────
# IMPORTANT: run-all and run-category MUST be declared BEFORE /{attack_id}/run
# to avoid FastAPI swallowing 'run-all' as an attack_id parameter.

@app.post("/attacks/run-all")
async def run_all_attacks(background_tasks: BackgroundTasks):
    """Run all registered attacks in sequence."""
    global _is_running
    if _is_running:
        raise HTTPException(status_code=409, detail="Already running")

    registry = get_registry()
    attacks = registry.all_attacks()
    job_id = str(uuid.uuid4())[:8]
    background_tasks.add_task(_run_attack_list, attacks, job_id)

    return {
        "job_id": job_id,
        "total_attacks": len(attacks),
        "status": "started",
        "stream": "/ws/live",
    }


@app.post("/attacks/run-category/{category}")
async def run_category(category: str, background_tasks: BackgroundTasks):
    """Run all attacks in a specific category."""
    global _is_running
    if _is_running:
        raise HTTPException(status_code=409, detail="Already running")

    registry = get_registry()
    attacks = [a for a in registry.all_attacks() if a["category"] == category]
    if not attacks:
        raise HTTPException(
            status_code=404, detail=f"No attacks found for category '{category}'"
        )

    job_id = str(uuid.uuid4())[:8]
    background_tasks.add_task(_run_attack_list, attacks, job_id)
    return {"job_id": job_id, "category": category, "count": len(attacks), "status": "started"}


@app.post("/attacks/{attack_id}/run")
async def run_attack(attack_id: str, background_tasks: BackgroundTasks):
    """
    Trigger a single attack asynchronously.
    Returns a job_id immediately. Results stream via WebSocket.
    """
    global _is_running

    # Guard: prevent route collision with 'run-all' or 'run-category'
    if attack_id in ("run-all",) or attack_id.startswith("run-category"):
        raise HTTPException(status_code=400, detail="Invalid attack_id")

    registry = get_registry()
    attack_cls = registry.get_class(attack_id)
    if not attack_cls:
        raise HTTPException(status_code=404, detail=f"Attack '{attack_id}' not found")

    if _is_running:
        raise HTTPException(
            status_code=409,
            detail="An attack is already running. Wait for it to complete or check /results/live",
        )

    job_id = str(uuid.uuid4())[:8]
    background_tasks.add_task(_run_single_attack, attack_id, attack_cls, job_id)

    return {
        "job_id": job_id,
        "attack_id": attack_id,
        "status": "started",
        "stream": "/ws/live",
    }


# ── Results ───────────────────────────────────────────────────
@app.get("/attacks/{attack_id}/result")
async def get_result(attack_id: str):
    """Get the stored result JSON for a completed attack."""
    store = get_result_store()
    result = store.load(attack_id)
    if not result:
        raise HTTPException(
            status_code=404,
            detail=f"No result found for attack '{attack_id}'. Run it first.",
        )
    return result.model_dump(mode="json")


@app.get("/results/summary")
async def get_summary():
    """Aggregated security score and statistics across all attacks."""
    return get_result_store().get_summary()


@app.get("/results/live")
async def get_live_status():
    """Current running attack status."""
    return get_result_store().get_live_status().model_dump()


@app.delete("/results")
async def clear_results():
    """Delete all stored attack results."""
    count = get_result_store().clear_all()
    get_ws_manager().clear_buffer()
    return {"deleted": count, "status": "cleared"}


# ── WebSocket ─────────────────────────────────────────────────
@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket):
    """Live WebSocket endpoint — streams attack terminal output to React."""
    manager = get_ws_manager()
    await manager.handle_connection(websocket)


# ── Background task helpers ───────────────────────────────────
async def _run_single_attack(attack_id: str, attack_cls, job_id: str) -> None:
    global _is_running
    _is_running = True
    store = get_result_store()
    ws_manager = get_ws_manager()

    store.start_run(1, [attack_id])

    try:
        attack_instance = attack_cls()
        await attack_instance._start(ws_manager.broadcast)
        result = await attack_instance.run(ws_manager.broadcast)
        await attack_instance._finish(ws_manager.broadcast, result)
        store.save(result)
        store.update_live_status(
            attacks_completed=1,
            last_result_status=result.status,
            last_result_defense=result.defense_triggered,
        )
    except Exception as e:
        logger.error(f"Attack {attack_id} failed with unhandled exception: {e}")
        await ws_manager.broadcast({
            "type": "terminal_line",
            "attack_id": attack_id,
            "timestamp": "now",
            "content": f"[FATAL] Unhandled exception: {e}",
            "line_type": "error",
        })
    finally:
        _is_running = False
        store.finish_run()


async def _run_attack_list(attacks: list, job_id: str) -> None:
    global _is_running
    _is_running = True
    store = get_result_store()
    ws_manager = get_ws_manager()
    registry = get_registry()

    total = len(attacks)
    queue = [a["id"] for a in attacks]
    store.start_run(total, queue)

    blocked = partial = penetrated = error = 0

    for i, attack_meta in enumerate(attacks):
        aid = attack_meta["id"]
        attack_cls = registry.get_class(aid)
        if not attack_cls:
            continue

        store.update_live_status(
            current_attack_id=aid,
            current_attack_name=attack_meta["name"],
            current_tool=attack_meta["tool"],
            progress_percent=round((i / total) * 100, 1),
            queue=queue[i + 1 :],
        )

        try:
            attack_instance = attack_cls()
            await attack_instance._start(ws_manager.broadcast)
            result = await attack_instance.run(ws_manager.broadcast)
            await attack_instance._finish(ws_manager.broadcast, result)
            store.save(result)

            if result.status == "BLOCKED":
                blocked += 1
            elif result.status == "PARTIAL":
                partial += 1
            elif result.status == "PENETRATED":
                penetrated += 1
            else:
                error += 1

            completed_count = i + 1
            store.update_live_status(
                attacks_completed=completed_count,
                attacks_blocked=blocked,
                attacks_partial=partial,
                attacks_penetrated=penetrated,
                attacks_error=error,
                last_result_status=result.status,
                last_result_defense=result.defense_triggered,
                progress_percent=round((completed_count / total) * 100, 1),
            )
        except Exception as e:
            logger.error(f"Attack {aid} crashed: {e}")
            error += 1

        # Brief pause between attacks
        await asyncio.sleep(1)

    _is_running = False
    store.finish_run()
    logger.info(
        f"Attack run complete: {total} attacks "
        f"BLOCKED={blocked} PARTIAL={partial} PENETRATED={penetrated} ERROR={error}"
    )
