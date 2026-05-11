# shared/audit_log.py
# ============================================================
# Chrono-Vault V3.0 — SHA-256 Chained Audit Log (NEW)
#
# Each log entry contains:
#   timestamp:    ISO 8601 UTC string
#   event_type:   Category string (e.g. "key_rotation", "ingest")
#   data:         Arbitrary JSON-serializable event data
#   prev_hash:    SHA-256 of the previous entry (hex)
#   current_hash: SHA-256(timestamp + event_type + json(data) + prev_hash)
#
# Chain integrity can be verified offline with verify_chain().
# Any modification to a past entry will break all subsequent hashes.
#
# Log location: /var/log/chrono-vault/audit.log (one JSON per line)
# ============================================================

import hashlib
import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger("chrono.audit")

# ── Configuration ─────────────────────────────────────────────
AUDIT_LOG_PATH = Path(
    os.environ.get("AUDIT_LOG_PATH", "/var/log/chrono-vault/audit.log")
)

# Genesis hash for the first entry (public constant)
GENESIS_HASH = "0" * 64  # 64 zeros = SHA-256 of nothing (conventional)


class AuditLog:
    """
    Thread-safe, SHA-256 chained audit logger.

    Each write appends a JSON entry to the audit log file.
    The chain allows offline tamper detection.
    """

    def __init__(self, log_path: Optional[Path] = None):
        self._path = log_path or AUDIT_LOG_PATH
        self._lock = threading.Lock()
        self._prev_hash: str = GENESIS_HASH

        # Ensure log directory exists
        self._path.parent.mkdir(parents=True, exist_ok=True)

        # Resume chain from last entry if log exists
        if self._path.exists():
            self._prev_hash = self._load_last_hash()
            logger.info(
                f"AuditLog resumed: path={self._path} last_hash={self._prev_hash[:16]}..."
            )
        else:
            logger.info(f"AuditLog created: path={self._path}")

    def _load_last_hash(self) -> str:
        """Read the last line of the log and return its current_hash."""
        try:
            with open(self._path, "rb") as f:
                # Efficiently seek to last non-empty line
                f.seek(0, 2)  # Seek to end
                size = f.tell()
                if size == 0:
                    return GENESIS_HASH

                # Read last 4096 bytes to find last line
                chunk_size = min(4096, size)
                f.seek(-chunk_size, 2)
                chunk = f.read()
                lines = [l.strip() for l in chunk.split(b"\n") if l.strip()]
                if not lines:
                    return GENESIS_HASH

                last_entry = json.loads(lines[-1].decode("utf-8"))
                return last_entry.get("current_hash", GENESIS_HASH)
        except Exception as e:
            logger.error(f"Failed to load last audit hash: {e}")
            return GENESIS_HASH

    def _compute_hash(
        self,
        timestamp: str,
        event_type: str,
        data_json: str,
        prev_hash: str,
    ) -> str:
        """
        Compute SHA-256 of the concatenated entry fields.
        The hash binds all fields together, making any modification detectable.
        """
        content = f"{timestamp}|{event_type}|{data_json}|{prev_hash}"
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def log(self, event_type: str, data: Dict[str, Any]) -> str:
        """
        Append a chained audit entry to the log.

        Args:
            event_type: Category string (e.g. "key_rotation", "ingest", "search")
            data:       Arbitrary JSON-serializable event data

        Returns:
            current_hash of the written entry
        """
        with self._lock:
            timestamp = datetime.now(timezone.utc).isoformat()
            data_json = json.dumps(data, separators=(",", ":"), sort_keys=True)

            current_hash = self._compute_hash(
                timestamp, event_type, data_json, self._prev_hash
            )

            entry = {
                "timestamp": timestamp,
                "event_type": event_type,
                "data": data,
                "prev_hash": self._prev_hash,
                "current_hash": current_hash,
            }

            # Atomic append (one line per entry, JSONL format)
            with open(self._path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())  # Force kernel buffer to disk

            self._prev_hash = current_hash

            logger.debug(
                f"Audit: event_type={event_type} hash={current_hash[:16]}..."
            )
            return current_hash

    def verify_chain(self) -> bool:
        """
        Verify the integrity of the entire audit log chain.

        Returns True if all hashes are consistent, False if any tampering detected.
        Logs the first broken link found.
        """
        if not self._path.exists():
            return True

        prev_hash = GENESIS_HASH
        line_number = 0

        try:
            with open(self._path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue

                    line_number += 1
                    entry = json.loads(line)

                    # Recompute hash
                    data_json = json.dumps(
                        entry["data"], separators=(",", ":"), sort_keys=True
                    )
                    expected_hash = self._compute_hash(
                        entry["timestamp"],
                        entry["event_type"],
                        data_json,
                        entry["prev_hash"],
                    )

                    if entry["current_hash"] != expected_hash:
                        logger.error(
                            f"Audit chain BROKEN at line {line_number}: "
                            f"expected={expected_hash[:16]}... "
                            f"got={entry['current_hash'][:16]}..."
                        )
                        return False

                    if entry["prev_hash"] != prev_hash:
                        logger.error(
                            f"Audit chain prev_hash MISMATCH at line {line_number}: "
                            f"expected={prev_hash[:16]}... "
                            f"got={entry['prev_hash'][:16]}..."
                        )
                        return False

                    prev_hash = entry["current_hash"]

            logger.info(f"Audit chain verified: {line_number} entries, all intact")
            return True

        except Exception as e:
            logger.error(f"Audit chain verification failed with exception: {e}")
            return False


# ── Module-level singleton ────────────────────────────────────
_audit_log: Optional[AuditLog] = None


def get_audit_log() -> AuditLog:
    """Return the module-level AuditLog singleton."""
    global _audit_log
    if _audit_log is None:
        _audit_log = AuditLog()
    return _audit_log


def log_event(event_type: str, data: Dict[str, Any]) -> str:
    """Convenience function: log an event to the singleton audit log."""
    return get_audit_log().log(event_type, data)
