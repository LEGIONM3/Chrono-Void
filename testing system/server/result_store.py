# testing-system/server/result_store.py
# ============================================================
# Saves and loads AttackResult objects as JSON files
# Provides aggregated summary statistics
# ============================================================

import json
import logging
import os
import time
from pathlib import Path
from typing import Dict, List, Optional

from schemas.attack_result import AttackResult, AttackSummary
from schemas.live_status import LiveStatus

logger = logging.getLogger("chrono.result_store")

_default_results_dir = Path(__file__).parent.parent / "results"
RESULTS_DIR = Path(os.environ.get("RESULTS_DIR", str(_default_results_dir)))


class ResultStore:
    """
    Filesystem-backed store for AttackResult objects.
    Each result is saved as /results/<attack_id>.json.
    """

    def __init__(self, results_dir: Path = RESULTS_DIR):
        self._dir = results_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self._live_status = LiveStatus(is_running=False)
        self._run_start_time: Optional[float] = None
        logger.info(f"ResultStore initialized at {self._dir}")

    # ── Persistence ───────────────────────────────────────────

    def save(self, result: AttackResult) -> None:
        """Save an AttackResult to disk as JSON."""
        path = self._dir / f"{result.attack_id}.json"
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(result.model_dump(mode="json"), f, indent=2, default=str)
            logger.debug(f"Saved result: {result.attack_id} → {path}")
        except Exception as e:
            logger.error(f"Failed to save result {result.attack_id}: {e}")

    def load(self, attack_id: str) -> Optional[AttackResult]:
        """Load an AttackResult from disk by attack_id."""
        path = self._dir / f"{attack_id}.json"
        if not path.exists():
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return AttackResult(**data)
        except Exception as e:
            logger.error(f"Failed to load result {attack_id}: {e}")
            return None

    def load_all(self) -> List[AttackResult]:
        """Load all saved results from disk."""
        results = []
        for path in sorted(self._dir.glob("*.json")):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                results.append(AttackResult(**data))
            except Exception as e:
                logger.warning(f"Skipping corrupt result file {path}: {e}")
        return results

    def clear_all(self) -> int:
        """Delete all result JSON files. Returns count deleted."""
        count = 0
        for path in self._dir.glob("*.json"):
            try:
                path.unlink()
                count += 1
            except Exception as e:
                logger.warning(f"Failed to delete {path}: {e}")
        logger.info(f"Cleared {count} result files")
        return count

    def exists(self, attack_id: str) -> bool:
        return (self._dir / f"{attack_id}.json").exists()

    # ── Summary ───────────────────────────────────────────────

    def get_summary(self) -> dict:
        """Aggregate statistics across all completed attacks."""
        results = self.load_all()
        if not results:
            return {
                "total_attacks": 0,
                "blocked": 0,
                "partial": 0,
                "penetrated": 0,
                "error": 0,
                "security_score": 100.0,
                "critical_findings": 0,
                "high_findings": 0,
                "by_category": {},
            }

        blocked = sum(1 for r in results if r.status == "BLOCKED")
        partial = sum(1 for r in results if r.status == "PARTIAL")
        penetrated = sum(1 for r in results if r.status == "PENETRATED")
        error = sum(1 for r in results if r.status == "ERROR")
        total = len(results)

        # Security score: 100 - weighted penalties
        score = 100.0
        for r in results:
            if r.status == "PENETRATED":
                score -= r.cvss_score * 3
            elif r.status == "PARTIAL":
                score -= r.cvss_score * 1
        score = max(0.0, min(100.0, score))

        # Finding counts
        all_findings = [f for r in results for f in r.findings]
        critical = sum(1 for f in all_findings if f.severity == "CRITICAL")
        high = sum(1 for f in all_findings if f.severity == "HIGH")

        # By category
        by_category: Dict[str, dict] = {}
        for r in results:
            cat = r.category
            if cat not in by_category:
                by_category[cat] = {"blocked": 0, "partial": 0, "penetrated": 0, "error": 0}
            by_category[cat][r.status.lower()] = by_category[cat].get(r.status.lower(), 0) + 1

        return {
            "total_attacks": total,
            "blocked": blocked,
            "partial": partial,
            "penetrated": penetrated,
            "error": error,
            "security_score": round(score, 1),
            "critical_findings": critical,
            "high_findings": high,
            "by_category": by_category,
        }

    def get_summaries(self) -> List[AttackSummary]:
        """Return lightweight summaries of all results for listing."""
        results = self.load_all()
        return [
            AttackSummary(
                attack_id=r.attack_id,
                name=r.name,
                category=r.category,
                status=r.status,
                cvss_score=r.cvss_score,
                mitre_id=r.mitre_id,
                duration_ms=r.duration_ms,
                defense_triggered=r.defense_triggered,
                findings_count=len(r.findings),
            )
            for r in results
        ]

    # ── Live status ───────────────────────────────────────────

    def update_live_status(self, **kwargs) -> None:
        """Update fields of the live status object."""
        for k, v in kwargs.items():
            if hasattr(self._live_status, k):
                setattr(self._live_status, k, v)

    def get_live_status(self) -> LiveStatus:
        """Return current live status with elapsed timing."""
        if self._run_start_time and self._live_status.is_running:
            self._live_status.elapsed_seconds = round(
                time.monotonic() - self._run_start_time, 1
            )
        return self._live_status

    def start_run(self, total: int, queue: List[str]) -> None:
        self._run_start_time = time.monotonic()
        self._live_status = LiveStatus(
            is_running=True,
            attacks_total=total,
            queue=queue,
        )

    def finish_run(self) -> None:
        self._live_status.is_running = False
        self._live_status.progress_percent = 100.0
        self._live_status.queue = []


# Module-level singleton
_store: Optional[ResultStore] = None


def get_result_store() -> ResultStore:
    global _store
    if _store is None:
        _store = ResultStore()
    return _store
