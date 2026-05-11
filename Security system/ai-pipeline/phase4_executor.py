# ai-pipeline/phase4_executor.py
# ============================================================
# Chrono-Vault V3.0 — Phase 4: Executor Agent
#
# FIXED: search_db command now performs real HTTP POST to vault
# SECURITY: Strict whitelist for all commands and targets
# SANDBOX: write_file restricted to /app/sandbox/ only
# ============================================================

import os
import re
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import httpx
from pydantic import BaseModel

logger = logging.getLogger("chrono.executor")

VAULT_URL = os.environ.get("VAULT_URL", "http://chrono-vault:8090")
SANDBOX_DIR = Path(os.environ.get("SANDBOX_DIR", "/app/sandbox"))

# ── Allowed commands whitelist ────────────────────────────────
ALLOWED_ACTIONS = {"search_db", "write_file", "read_file", "list_files"}

# Allowed target patterns for each action
# Prevents path traversal and command injection
TARGET_PATTERNS = {
    "search_db": re.compile(r'^[a-zA-Z0-9 _\-\.,\?!]{1,512}$'),
    "write_file": re.compile(r'^[a-zA-Z0-9_\-\.]{1,64}$'),   # filename only, no paths
    "read_file": re.compile(r'^[a-zA-Z0-9_\-\.]{1,64}$'),
    "list_files": re.compile(r'^$'),  # no target needed
}


class ExecutorCommand(BaseModel):
    action: str
    target: str = ""
    payload: str = ""


class ExecutorResult(BaseModel):
    action: str
    success: bool
    output: Optional[str] = None
    error: Optional[str] = None


async def execute(command: ExecutorCommand) -> ExecutorResult:
    """
    Execute a whitelisted command in the secure sandbox.

    All commands are validated against the whitelist before execution.
    """
    # ── Whitelist check ───────────────────────────────────────
    if command.action not in ALLOWED_ACTIONS:
        logger.warning(f"Executor rejected unknown action: {command.action!r}")
        return ExecutorResult(
            action=command.action,
            success=False,
            error=f"Action '{command.action}' is not in the allowed whitelist: {ALLOWED_ACTIONS}",
        )

    # ── Target validation ─────────────────────────────────────
    pattern = TARGET_PATTERNS.get(command.action)
    if pattern and not pattern.match(command.target):
        logger.warning(
            f"Executor rejected invalid target: action={command.action!r} target={command.target!r}"
        )
        return ExecutorResult(
            action=command.action,
            success=False,
            error=f"Target '{command.target}' is invalid for action '{command.action}'",
        )

    # ── Dispatch ──────────────────────────────────────────────
    try:
        if command.action == "search_db":
            return await _search_db(command)
        elif command.action == "write_file":
            return await _write_file(command)
        elif command.action == "read_file":
            return await _read_file(command)
        elif command.action == "list_files":
            return await _list_files(command)
    except Exception as e:
        logger.error(f"Executor error: action={command.action} error={e}")
        return ExecutorResult(action=command.action, success=False, error=str(e))


async def _search_db(command: ExecutorCommand) -> ExecutorResult:
    """
    FIXED: Performs real HTTP POST to chrono-vault:8090/search
    (was returning a stub message)
    """
    async with httpx.AsyncClient(timeout=15.0) as client:
        response = await client.post(
            f"{VAULT_URL}/search",
            json={"query": command.target, "top_k": 5},
        )
        response.raise_for_status()
        data = response.json()
        results = data.get("results", [])
        logger.info(f"search_db: query={command.target!r} results={len(results)}")
        return ExecutorResult(
            action="search_db",
            success=True,
            output=str(results),
        )


async def _write_file(command: ExecutorCommand) -> ExecutorResult:
    """Write payload to a file in /app/sandbox/ only."""
    # Ensure sandbox directory exists
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)

    # Resolve and validate path stays inside sandbox
    target_path = (SANDBOX_DIR / command.target).resolve()
    if not str(target_path).startswith(str(SANDBOX_DIR.resolve())):
        return ExecutorResult(
            action="write_file",
            success=False,
            error="Path traversal detected — target must be inside sandbox",
        )

    target_path.write_text(command.payload, encoding="utf-8")
    logger.info(f"write_file: wrote {len(command.payload)} chars to {target_path}")
    return ExecutorResult(
        action="write_file",
        success=True,
        output=f"Wrote {len(command.payload)} bytes to sandbox/{command.target}",
    )


async def _read_file(command: ExecutorCommand) -> ExecutorResult:
    """Read a file from /app/sandbox/ only."""
    target_path = (SANDBOX_DIR / command.target).resolve()
    if not str(target_path).startswith(str(SANDBOX_DIR.resolve())):
        return ExecutorResult(
            action="read_file",
            success=False,
            error="Path traversal detected",
        )
    if not target_path.exists():
        return ExecutorResult(action="read_file", success=False, error="File not found")
    content = target_path.read_text(encoding="utf-8")
    return ExecutorResult(action="read_file", success=True, output=content)


async def _list_files(command: ExecutorCommand) -> ExecutorResult:
    """List files in the sandbox directory."""
    SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
    files = [f.name for f in SANDBOX_DIR.iterdir() if f.is_file()]
    return ExecutorResult(action="list_files", success=True, output=str(files))
