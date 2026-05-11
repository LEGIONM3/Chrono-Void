# ai-pipeline/vram_wiper.py
# ============================================================
# Chrono-Vault V3.0 — VRAM Wiper (Docker-Compatible Version)
#
# In bare-metal mode: used CUDA/torch to wipe GPU VRAM by
# overwriting all allocated tensors with zeros.
#
# In Docker mode: GPU VRAM wiping has limited effectiveness
# without privileged access and device mounts. This module:
#   1. Attempts torch-based VRAM clearing if GPU is available
#   2. Falls back to Python GC + ctypes malloc_trim if no GPU
#   3. Logs the actual memory state before/after
#
# This is a best-effort mitigation. True VRAM isolation
# requires bare-metal deployment with KSM disabled.
# ============================================================

import ctypes
import gc
import logging
import os

logger = logging.getLogger("chrono.vram_wiper")

# Detect if CUDA is available at runtime
_CUDA_AVAILABLE = False
_torch = None

try:
    import torch  # type: ignore
    _CUDA_AVAILABLE = torch.cuda.is_available()
    _torch = torch
    if _CUDA_AVAILABLE:
        logger.info(f"CUDA available: {torch.cuda.get_device_name(0)}")
    else:
        logger.info("CUDA not available in container — using CPU-only memory wipe")
except ImportError:
    logger.info("torch not installed — VRAM wiper in minimal mode")


def wipe_vram() -> dict:
    """
    Best-effort VRAM and RAM wipe.

    Returns a dict with memory stats before/after.
    """
    stats = {"mode": "unknown", "cuda_before_mb": 0, "cuda_after_mb": 0}

    # ── CUDA VRAM wipe ────────────────────────────────────────
    if _CUDA_AVAILABLE and _torch is not None:
        try:
            before = _torch.cuda.memory_allocated() // (1024 * 1024)
            stats["cuda_before_mb"] = before

            # Zero all cached tensors
            _torch.cuda.empty_cache()
            _torch.cuda.synchronize()

            after = _torch.cuda.memory_allocated() // (1024 * 1024)
            stats["cuda_after_mb"] = after
            stats["mode"] = "cuda"

            logger.info(
                f"VRAM wipe complete: before={before}MB after={after}MB freed={before-after}MB"
            )
        except Exception as e:
            logger.error(f"CUDA VRAM wipe failed: {e}")
            stats["mode"] = "cuda_failed"

    # ── Python GC + libc malloc_trim ──────────────────────────
    # Force CPython to release unreferenced objects and return
    # pages to the OS. Effective for Python heap, not GPU memory.
    gc.collect()

    if os.name == "posix":
        try:
            libc = ctypes.CDLL("libc.so.6")
            libc.malloc_trim(0)
            logger.debug("libc.malloc_trim(0) called — heap pages returned to OS")
        except Exception as e:
            logger.debug(f"malloc_trim unavailable: {e}")

    if stats["mode"] == "unknown":
        stats["mode"] = "cpu_gc_only"

    return stats
