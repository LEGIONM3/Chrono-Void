# testing-system/schemas/attack_result.py
# ============================================================
# Pydantic models for attack results and findings
# ============================================================

from datetime import datetime
from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class Finding(BaseModel):
    """A single security finding discovered during an attack."""
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    title: str
    description: str
    evidence: str          # Raw output / proof
    remediation: str       # Recommended fix

    class Config:
        json_schema_extra = {
            "example": {
                "severity": "HIGH",
                "title": "Redis port exposed",
                "description": "Redis 6379 reachable without authentication",
                "evidence": "PORT 6379/tcp open redis",
                "remediation": "Restrict to internal network only"
            }
        }


class AttackResult(BaseModel):
    """Complete result of a single attack execution."""
    attack_id: str
    name: str
    category: str
    tool: str

    # Outcome
    status: Literal["BLOCKED", "PARTIAL", "PENETRATED", "ERROR", "RUNNING", "PENDING"]

    # CVSS / MITRE
    cvss_score: float
    cvss_vector: str
    mitre_id: str
    mitre_name: str

    # Target
    target_component: str

    # Defense
    defense_triggered: Optional[str] = None

    # Timing
    start_time: datetime
    end_time: Optional[datetime] = None
    duration_ms: Optional[int] = None

    # Output
    raw_output: List[str] = Field(default_factory=list)
    findings: List[Finding] = Field(default_factory=list)
    recommendation: Optional[str] = None

    def compute_duration(self) -> None:
        """Compute duration_ms from start/end times."""
        if self.end_time and self.start_time:
            delta = self.end_time - self.start_time
            self.duration_ms = int(delta.total_seconds() * 1000)

    class Config:
        json_encoders = {datetime: lambda v: v.isoformat()}


class AttackSummary(BaseModel):
    """Lightweight summary for listing attacks."""
    attack_id: str
    name: str
    category: str
    status: str
    cvss_score: float
    mitre_id: str
    duration_ms: Optional[int] = None
    defense_triggered: Optional[str] = None
    findings_count: int = 0
