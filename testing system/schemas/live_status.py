# testing-system/schemas/live_status.py
# ============================================================
# Pydantic models for live attack status streaming
# ============================================================

from typing import List, Optional
from pydantic import BaseModel


class LiveStatus(BaseModel):
    """Real-time status of the attack orchestrator."""
    is_running: bool
    current_attack_id: Optional[str] = None
    current_attack_name: Optional[str] = None
    current_tool: Optional[str] = None
    progress_percent: float = 0.0
    attacks_completed: int = 0
    attacks_total: int = 0

    # Outcome counters
    attacks_blocked: int = 0
    attacks_partial: int = 0
    attacks_penetrated: int = 0
    attacks_error: int = 0

    # Last result
    last_result_status: Optional[str] = None
    last_result_defense: Optional[str] = None

    # Queue
    queue: List[str] = []

    # Timing
    elapsed_seconds: float = 0.0
    estimated_remaining_seconds: float = 0.0


class TerminalLine(BaseModel):
    """A single streamed line of tool output."""
    type: str = "terminal_line"
    attack_id: str
    timestamp: str
    content: str
    line_type: str  # "command" | "output" | "result" | "error" | "separator"


class AttackCompleteMessage(BaseModel):
    """WebSocket message sent when an attack finishes."""
    type: str = "attack_complete"
    attack_id: str
    status: str       # BLOCKED | PARTIAL | PENETRATED | ERROR
    duration_ms: int
    defense_triggered: Optional[str] = None
    cvss: str
    findings_count: int = 0


class StatusUpdateMessage(BaseModel):
    """WebSocket message for overall progress updates."""
    type: str = "status_update"
    status: LiveStatus
