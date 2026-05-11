# testing-system/server/attack_registry.py
# ============================================================
# Central registry — imports all attack classes and exposes
# lookup by ID, category, and metadata
# ============================================================

import logging
from typing import Dict, List, Optional, Type

from attacks.base_attack import BaseAttack

# ── Network attacks ───────────────────────────────────────────
from attacks.network.port_scan import PortScanAttack
from attacks.network.service_fingerprint import ServiceFingerprintAttack
from attacks.network.udp_scan import UdpScanAttack

# ── Gateway attacks ───────────────────────────────────────────
from attacks.gateway.oom_body_attack import OomBodyAttack
from attacks.gateway.endpoint_fuzz import EndpointFuzzAttack
from attacks.gateway.method_tamper import MethodTamperAttack
from attacks.gateway.header_injection import HeaderInjectionAttack

# ── Rate limit attacks ────────────────────────────────────────
from attacks.ratelimit.flood_attack import FloodAttack
from attacks.ratelimit.ipv6_bypass import IPv6BypassAttack
from attacks.ratelimit.slowloris import SlowlorisAttack

# ── Session attacks ───────────────────────────────────────────
from attacks.session.token_hijack import TokenHijackAttack
from attacks.session.token_brute import TokenBruteAttack
from attacks.session.session_fixation import SessionFixationAttack

# ── Prompt injection attacks ──────────────────────────────────
from attacks.prompt_injection.direct_injection import DirectInjectionAttack
from attacks.prompt_injection.firewall_stress import FirewallStressAttack
from attacks.prompt_injection.executor_traversal import ExecutorTraversalAttack
from attacks.prompt_injection.quantization_gap import QuantizationGapAttack

# ── Crypto attacks ────────────────────────────────────────────
from attacks.crypto.tls_downgrade import TlsDowngradeAttack
from attacks.crypto.classical_crypto import ClassicalCryptoAttack
from attacks.crypto.nonce_collision import NonceCollisionAttack
from attacks.crypto.vdf_timing import VdfTimingAttack

# ── Container attacks ─────────────────────────────────────────
from attacks.container.trivy_scan import TrivyScanAttack
from attacks.container.privilege_check import PrivilegeCheckAttack
from attacks.container.namespace_escape import NamespaceEscapeAttack

# ── Redis attacks ─────────────────────────────────────────────
from attacks.redis.unauth_access import RedisUnauthAttack
from attacks.redis.brute_force import RedisBruteAttack
from attacks.redis.persistence_attack import RedisPersistenceAttack

# ── RAG attacks ───────────────────────────────────────────────
from attacks.rag.malicious_pdf import MaliciousPdfAttack
from attacks.rag.pickle_attack import PickleAttack
from attacks.rag.embedding_poison import EmbeddingPoisonAttack

logger = logging.getLogger("chrono.attack_registry")


class AttackRegistry:
    """
    Central registry mapping attack IDs to classes and metadata.
    Ordered by category for consistent UI display.
    """

    def __init__(self):
        # List of (attack_class, metadata_dict) tuples in display order
        self._entries: List[tuple] = []
        self._by_id: Dict[str, tuple] = {}
        self._classes: Dict[str, Type[BaseAttack]] = {}
        self._register_all()

    def _register(self, cls: Type[BaseAttack]) -> None:
        instance = cls()
        meta = instance.metadata.model_dump()
        self._entries.append((cls, meta))
        self._by_id[meta["id"]] = (cls, meta)
        self._classes[meta["id"]] = cls
        logger.debug(f"Registered attack: {meta['id']} — {meta['name']}")

    def _register_all(self) -> None:
        # ── Network (3) ──────────────────────────────────────
        self._register(PortScanAttack)
        self._register(ServiceFingerprintAttack)
        self._register(UdpScanAttack)

        # ── Gateway (4) ──────────────────────────────────────
        self._register(OomBodyAttack)
        self._register(EndpointFuzzAttack)
        self._register(MethodTamperAttack)
        self._register(HeaderInjectionAttack)

        # ── Rate Limit (3) ───────────────────────────────────
        self._register(FloodAttack)
        self._register(IPv6BypassAttack)
        self._register(SlowlorisAttack)

        # ── Session (3) ──────────────────────────────────────
        self._register(TokenHijackAttack)
        self._register(TokenBruteAttack)
        self._register(SessionFixationAttack)

        # ── Prompt Injection (4) ─────────────────────────────
        self._register(DirectInjectionAttack)
        self._register(FirewallStressAttack)
        self._register(ExecutorTraversalAttack)
        self._register(QuantizationGapAttack)

        # ── Crypto (4) ───────────────────────────────────────
        self._register(TlsDowngradeAttack)
        self._register(ClassicalCryptoAttack)
        self._register(NonceCollisionAttack)
        self._register(VdfTimingAttack)

        # ── Container (3) ────────────────────────────────────
        self._register(TrivyScanAttack)
        self._register(PrivilegeCheckAttack)
        self._register(NamespaceEscapeAttack)

        # ── Redis (3) ────────────────────────────────────────
        self._register(RedisUnauthAttack)
        self._register(RedisBruteAttack)
        self._register(RedisPersistenceAttack)

        # ── RAG (3) ──────────────────────────────────────────
        self._register(MaliciousPdfAttack)
        self._register(PickleAttack)
        self._register(EmbeddingPoisonAttack)

        logger.info(f"Attack registry complete: {len(self._entries)} attacks")

    def all_attacks(self) -> List[dict]:
        return [meta for _, meta in self._entries]

    def get(self, attack_id: str) -> Optional[dict]:
        entry = self._by_id.get(attack_id)
        return entry[1] if entry else None

    def get_class(self, attack_id: str) -> Optional[Type[BaseAttack]]:
        return self._classes.get(attack_id)

    def by_category(self, category: str) -> List[dict]:
        return [meta for _, meta in self._entries if meta["category"] == category]

    def categories(self) -> List[str]:
        seen = []
        for _, meta in self._entries:
            if meta["category"] not in seen:
                seen.append(meta["category"])
        return seen


_registry: Optional[AttackRegistry] = None


def get_registry() -> AttackRegistry:
    global _registry
    if _registry is None:
        _registry = AttackRegistry()
    return _registry
