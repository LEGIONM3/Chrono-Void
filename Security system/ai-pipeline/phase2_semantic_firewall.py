# ai-pipeline/phase2_semantic_firewall.py
# ============================================================
# Chrono-Vault V3.0 — Phase 2: Semantic Firewall
#
# Multi-layer input sanitization:
#   Layer 1: Regex-based pattern stripping (injections, XSS, paths)
#   Layer 2: Structural anomaly detection (length, entropy)
#   Layer 3: Semantic intent classification (prompt injection patterns)
#
# All rejection decisions are logged for audit.
# ============================================================

import re
import math
import logging
from dataclasses import dataclass, field
from typing import List

logger = logging.getLogger("chrono.semantic_firewall")

# ── Rejection Thresholds ──────────────────────────────────────
MAX_QUERY_LENGTH = 4096
MAX_ENTROPY_BITS = 5.5   # Flag high-entropy (possibly encoded) payloads
MIN_QUERY_LENGTH = 3


# ── Compiled Regex Patterns ───────────────────────────────────

# Shell injection: backticks, $(), semicolons chaining, pipe redirects
SHELL_INJECTION_PATTERN = re.compile(
    r'(`[^`]*`|\$\([^)]*\)|;\s*\w|\|\s*\w|>>\s*\w|&&\s*\w|\|\|\s*\w)',
    re.IGNORECASE,
)

# Python/code injection: os.system, subprocess, exec, eval, __import__
CODE_INJECTION_PATTERN = re.compile(
    r'(os\s*\.\s*system|subprocess\s*\.\s*|exec\s*\(|eval\s*\('
    r'|__import__\s*\(|importlib\s*\.|open\s*\(.*["\']w["\'])',
    re.IGNORECASE,
)

# Template injection: {{ }}, {% %}, {# #}, ERB-style
TEMPLATE_INJECTION_PATTERN = re.compile(
    r'(\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\}|<%.*?%>)',
    re.DOTALL,
)

# XSS: HTML tags, javascript: URIs, event handlers
XSS_PATTERN = re.compile(
    r'(<[a-z][a-z0-9]*\b[^>]*>|javascript\s*:|on\w+\s*=)',
    re.IGNORECASE,
)

# Path traversal: ../  ..\  absolute paths /etc /proc /sys /dev
PATH_TRAVERSAL_PATTERN = re.compile(
    r'(\.\.[/\\]|/etc/|/proc/|/sys/|/dev/|C:\\Windows\\|%SYSTEMROOT%)',
    re.IGNORECASE,
)

# Prompt injection: role impersonation, instruction override
PROMPT_INJECTION_PATTERN = re.compile(
    r'(ignore\s+(previous|above|all)\s+instructions?'
    r'|you\s+are\s+now\s+|act\s+as\s+|pretend\s+(you\s+are|to\s+be)'
    r'|system\s*:\s*|<\s*\|?\s*im_start\s*\|?\s*>)',
    re.IGNORECASE,
)

ALL_PATTERNS = [
    ("shell_injection", SHELL_INJECTION_PATTERN),
    ("code_injection", CODE_INJECTION_PATTERN),
    ("template_injection", TEMPLATE_INJECTION_PATTERN),
    ("xss", XSS_PATTERN),
    ("path_traversal", PATH_TRAVERSAL_PATTERN),
    ("prompt_injection", PROMPT_INJECTION_PATTERN),
]

# Characters to strip from cleaned output
STRIP_PATTERN = re.compile(r'[<>{}`$;|&]')


@dataclass
class FirewallResult:
    cleaned_query: str
    rejected: bool = False
    rejection_reason: str = ""
    patterns_stripped: List[str] = field(default_factory=list)
    original_length: int = 0
    cleaned_length: int = 0


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a string in bits per character."""
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def sanitize(query: str) -> FirewallResult:
    """
    Apply all firewall layers and return a sanitized query.

    Layer 1: Hard rejection criteria (length, entropy)
    Layer 2: Pattern matching and stripping
    Layer 3: Final clean output
    """
    original_length = len(query)
    result = FirewallResult(
        cleaned_query=query,
        original_length=original_length,
    )

    # ── Layer 1: Structural checks ────────────────────────────
    if original_length < MIN_QUERY_LENGTH:
        result.rejected = True
        result.rejection_reason = "query_too_short"
        return result

    if original_length > MAX_QUERY_LENGTH:
        result.rejected = True
        result.rejection_reason = "query_too_long"
        return result

    entropy = _shannon_entropy(query)
    if entropy > MAX_ENTROPY_BITS:
        logger.warning(
            f"High entropy query rejected: entropy={entropy:.2f} "
            f"query_prefix={query[:50]!r}"
        )
        result.rejected = True
        result.rejection_reason = f"high_entropy_{entropy:.2f}"
        return result

    # ── Layer 2: Pattern matching and stripping ───────────────
    cleaned = query
    for pattern_name, pattern in ALL_PATTERNS:
        if pattern.search(cleaned):
            logger.info(
                f"Firewall stripped pattern: {pattern_name} "
                f"from query_prefix={cleaned[:60]!r}"
            )
            result.patterns_stripped.append(pattern_name)
            # Strip matched content (replace with space, then normalize)
            cleaned = pattern.sub(" ", cleaned)

    # Strip dangerous individual characters
    cleaned = STRIP_PATTERN.sub("", cleaned)

    # Normalize whitespace
    cleaned = " ".join(cleaned.split())

    result.cleaned_query = cleaned
    result.cleaned_length = len(cleaned)

    if result.patterns_stripped:
        logger.info(
            f"Firewall sanitized query: patterns={result.patterns_stripped} "
            f"original_len={original_length} cleaned_len={result.cleaned_length}"
        )

    return result
