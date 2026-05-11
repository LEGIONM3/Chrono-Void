# testing-system/schemas/attack_registry_schema.py
# ============================================================
# Pydantic schema for attack registry metadata entries
# ============================================================

from typing import Optional
from pydantic import BaseModel


class AttackMetadata(BaseModel):
    """Metadata for a registered attack — returned by GET /attacks."""
    id: str
    name: str
    category: str
    subcategory: str
    description: str
    tool: str
    cvss_score: float
    cvss_vector: str
    mitre_id: str
    mitre_name: str
    expected_status: str           # BLOCKED | PARTIAL | PENETRATED
    target_component: str
    estimated_duration_seconds: int
    requires_auth: bool = False
    dangerous: bool = False        # True = could disrupt service
    enabled: bool = True
