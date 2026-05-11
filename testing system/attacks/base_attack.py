# testing-system/attacks/base_attack.py
# ============================================================
# Abstract base class for all Chrono-Vault attack modules
# ============================================================

import asyncio
import logging
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Callable, Coroutine, List, Optional

from schemas.attack_result import AttackResult, Finding
from schemas.attack_registry_schema import AttackMetadata

logger = logging.getLogger("chrono.attacks")

# Type alias for the WebSocket callback
WsCallback = Callable[[dict], Coroutine]


class BaseAttack(ABC):
    """
    Abstract base class that all attack modules inherit from.

    Subclasses must implement:
        run(ws_callback) -> AttackResult

    Subclasses should use:
        emit()      — stream a line to WebSocket + log buffer
        run_tool()  — run a subprocess and stream its output
        build_result() — construct the final AttackResult
    """

    attack_id: str
    metadata: AttackMetadata

    def __init__(self):
        self._output_lines: List[str] = []
        self._findings: List[Finding] = []
        self._start_time: Optional[datetime] = None

    # ── Abstract method ───────────────────────────────────────

    @abstractmethod
    async def run(self, ws_callback: WsCallback) -> AttackResult:
        """
        Execute the attack. Must be implemented by each subclass.

        Args:
            ws_callback: Async callable that sends a dict to all WebSocket clients.
                         Call with a TerminalLine or AttackCompleteMessage dict.
        Returns:
            AttackResult with status BLOCKED | PARTIAL | PENETRATED | ERROR
        """
        raise NotImplementedError

    # ── Streaming helpers ─────────────────────────────────────

    async def emit(
        self,
        ws_callback: WsCallback,
        content: str,
        line_type: str = "output",
    ) -> None:
        """
        Stream a single line to all WebSocket clients and buffer it locally.

        line_type options:
            "command"   — the command being run (shown in bold in UI)
            "output"    — raw tool output
            "result"    — parsed finding summary
            "error"     — error or warning
            "separator" — visual divider
        """
        message = {
            "type": "terminal_line",
            "attack_id": self.attack_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "content": content,
            "line_type": line_type,
        }
        self._output_lines.append(content)
        try:
            await ws_callback(message)
        except Exception as e:
            logger.debug(f"ws_callback failed (client may have disconnected): {e}")

    async def emit_separator(self, ws_callback: WsCallback) -> None:
        """Emit a visual separator line."""
        await self.emit(ws_callback, "─" * 60, "separator")

    async def emit_command(self, ws_callback: WsCallback, cmd: str) -> None:
        """Emit the command being executed."""
        await self.emit(ws_callback, f"$ {cmd}", "command")

    async def emit_result(self, ws_callback: WsCallback, text: str) -> None:
        """Emit a parsed result summary line."""
        await self.emit(ws_callback, text, "result")

    async def emit_error(self, ws_callback: WsCallback, text: str) -> None:
        """Emit an error line."""
        await self.emit(ws_callback, f"[ERROR] {text}", "error")

    # ── Subprocess helper ─────────────────────────────────────

    async def run_tool(
        self,
        cmd: List[str],
        ws_callback: WsCallback,
        timeout: int = 60,
        cwd: Optional[str] = None,
        env: Optional[dict] = None,
    ) -> tuple[str, int]:
        """
        Run an external tool as an async subprocess, streaming every line of output.

        Args:
            cmd:     Command and arguments list
            ws_callback: WebSocket broadcast function
            timeout: Seconds before killing the process (default 60)
            cwd:     Working directory
            env:     Environment variables override

        Returns:
            (full_output: str, return_code: int)
        """
        cmd_str = " ".join(str(c) for c in cmd)
        await self.emit_command(ws_callback, cmd_str)

        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=cwd,
            env=env,
        )

        output_lines: List[str] = []

        try:
            async for line in process.stdout:  # type: ignore
                decoded = line.decode(errors="replace").rstrip()
                output_lines.append(decoded)
                await self.emit(ws_callback, decoded, "output")

            await asyncio.wait_for(process.wait(), timeout=timeout)

        except asyncio.TimeoutError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            timeout_msg = f"[TIMEOUT] Tool exceeded {timeout}s limit — process killed"
            output_lines.append(timeout_msg)
            await self.emit(ws_callback, timeout_msg, "error")

        except Exception as e:
            err_msg = f"[SUBPROCESS ERROR] {type(e).__name__}: {e}"
            output_lines.append(err_msg)
            await self.emit(ws_callback, err_msg, "error")

        return_code = process.returncode if process.returncode is not None else -1
        return "\n".join(output_lines), return_code

    # ── Finding helper ────────────────────────────────────────

    def add_finding(
        self,
        severity: str,
        title: str,
        description: str,
        evidence: str,
        remediation: str,
    ) -> Finding:
        """Create a Finding and add it to the internal list."""
        finding = Finding(
            severity=severity,  # type: ignore
            title=title,
            description=description,
            evidence=evidence,
            remediation=remediation,
        )
        self._findings.append(finding)
        return finding

    # ── Result builder ────────────────────────────────────────

    def build_result(
        self,
        status: str,
        defense_triggered: Optional[str] = None,
        recommendation: Optional[str] = None,
    ) -> AttackResult:
        """
        Construct a standardized AttackResult from accumulated state.

        Args:
            status:            BLOCKED | PARTIAL | PENETRATED | ERROR
            defense_triggered: Which defense mechanism blocked the attack
            recommendation:    Suggested security improvement
        Returns:
            Fully populated AttackResult
        """
        end_time = datetime.now(timezone.utc)
        start_time = self._start_time or end_time
        duration_ms = int((end_time - start_time).total_seconds() * 1000)

        meta = self.metadata

        return AttackResult(
            attack_id=self.attack_id,
            name=meta.name,
            category=meta.category,
            tool=meta.tool,
            status=status,  # type: ignore
            cvss_score=meta.cvss_score,
            cvss_vector=meta.cvss_vector,
            mitre_id=meta.mitre_id,
            mitre_name=meta.mitre_name,
            target_component=meta.target_component,
            defense_triggered=defense_triggered,
            start_time=start_time,
            end_time=end_time,
            duration_ms=duration_ms,
            raw_output=self._output_lines.copy(),
            findings=self._findings.copy(),
            recommendation=recommendation,
        )

    async def _start(self, ws_callback: WsCallback) -> None:
        """Record start time and emit header."""
        self._start_time = datetime.now(timezone.utc)
        self._output_lines = []
        self._findings = []
        await self.emit_separator(ws_callback)
        await self.emit(
            ws_callback,
            f"[ATTACK START] {self.attack_id} — {self.metadata.name}",
            "separator",
        )
        await self.emit(
            ws_callback,
            f"[TARGET] {self.metadata.target_component}  "
            f"[TOOL] {self.metadata.tool}  "
            f"[MITRE] {self.metadata.mitre_id}",
            "separator",
        )
        await self.emit_separator(ws_callback)

    async def _finish(
        self,
        ws_callback: WsCallback,
        result: AttackResult,
    ) -> None:
        """Emit completion message to WebSocket."""
        await self.emit_separator(ws_callback)
        status_icon = {"BLOCKED": "🛡", "PARTIAL": "⚠️", "PENETRATED": "🔴", "ERROR": "💥"}.get(
            result.status, "?"
        )
        await self.emit_result(
            ws_callback,
            f"[ATTACK COMPLETE] {status_icon} {result.status} "
            f"| duration={result.duration_ms}ms "
            f"| findings={len(result.findings)}",
        )

        complete_msg = {
            "type": "attack_complete",
            "attack_id": self.attack_id,
            "status": result.status,
            "duration_ms": result.duration_ms or 0,
            "defense_triggered": result.defense_triggered,
            "cvss": result.cvss_vector,
            "findings_count": len(result.findings),
        }
        try:
            await ws_callback(complete_msg)
        except Exception:
            pass
