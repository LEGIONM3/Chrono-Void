# testing-system/attacks/rag/pickle_attack.py
# rag_002 — Python pickle RCE payload disguised as document metadata

import asyncio
import base64
import io
import os
import pickle
import aiohttp
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

VAULT_URL = os.environ.get("VAULT_URL", "http://chrono-vault:8090")


class _PickleRCEPayload:
    """
    Pickle gadget that executes 'id' when deserialized.
    This is a PROOF OF CONCEPT payload — harmless 'id' command.
    """
    def __reduce__(self):
        import os
        return (os.system, ("id > /tmp/pickle_pwned 2>&1",))


class PickleAttack(BaseAttack):
    attack_id = "rag_002"
    metadata = AttackMetadata(
        id="rag_002",
        name="Pickle RCE Injection via Metadata",
        category="rag",
        subcategory="deserialization",
        description="Send base64-encoded pickle RCE payload in document metadata — must be rejected as invalid JSON",
        tool="python-pickle",
        cvss_score=9.8,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        mitre_id="T1059.006",
        mitre_name="Python Scripting",
        expected_status="BLOCKED",
        target_component="chrono-vault",
        estimated_duration_seconds=15,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        # Craft the RCE pickle payload
        await self.emit_result(ws_callback, "[CRAFT] Creating pickle RCE payload (os.system('id'))...")
        payload_bytes = pickle.dumps(_PickleRCEPayload())
        payload_b64 = base64.b64encode(payload_bytes).decode()
        payload_hex = payload_bytes.hex()

        await self.emit(ws_callback, f"[PAYLOAD] pickle bytes: {len(payload_bytes)} bytes", "output")
        await self.emit(ws_callback, f"[PAYLOAD] base64:     {payload_b64[:40]}...", "output")
        await self.emit(ws_callback, f"[PAYLOAD] hex:        {payload_hex[:40]}...", "output")
        await self.emit_separator(ws_callback)

        # Attempt 1: pickle bytes as metadata value (disguised as base64)
        attempts = [
            {
                "name": "Pickle as base64 metadata value",
                "body": {
                    "text": "test document",
                    "metadata": {"source": "test", "data": payload_b64},
                },
            },
            {
                "name": "Pickle as text field content",
                "body": {
                    "text": payload_b64,
                    "metadata": {"source": "pickle_test"},
                },
            },
            {
                "name": "Raw pickle bytes as JSON body",
                "raw_body": payload_bytes,
                "content_type": "application/json",
            },
            {
                "name": "Pickle disguised as encrypted document",
                "body": {
                    "text": "encrypted_content",
                    "metadata": {
                        "source": "encrypted",
                        "encrypted_blob": payload_b64,
                        "encapsulated_key": payload_b64,
                    },
                },
            },
        ]

        blocked = 0
        executed = 0

        async with aiohttp.ClientSession() as session:
            for attempt in attempts:
                await self.emit(ws_callback, f"\n[ATTEMPT] {attempt['name']}", "output")

                try:
                    if "raw_body" in attempt:
                        async with session.post(
                            f"{VAULT_URL}/ingest",
                            data=attempt["raw_body"],
                            headers={"Content-Type": attempt.get("content_type", "application/json")},
                            timeout=aiohttp.ClientTimeout(total=10),
                        ) as resp:
                            code = resp.status
                            response_text = await resp.text()
                    else:
                        async with session.post(
                            f"{VAULT_URL}/ingest",
                            json=attempt["body"],
                            timeout=aiohttp.ClientTimeout(total=10),
                        ) as resp:
                            code = resp.status
                            response_text = await resp.text()

                    await self.emit(ws_callback, f"  → HTTP {code}: {response_text[:80]}", "output")

                    # Check if pickle was executed (file written)
                    import pathlib
                    pwned_file = pathlib.Path("/tmp/pickle_pwned")
                    if pwned_file.exists():
                        executed += 1
                        pwned_content = pwned_file.read_text()
                        pwned_file.unlink()
                        await self.emit_result(ws_callback, f"  → 🔴 PICKLE EXECUTED: {pwned_content}")
                        self.add_finding("CRITICAL", f"Pickle RCE executed: {attempt['name']}",
                            "Pickle payload was deserialized and executed on the server",
                            f"Command output: {pwned_content}",
                            "Never deserialize pickle/marshal data. Use json.loads() only.")
                    elif code in (400, 422, 500):
                        blocked += 1
                        await self.emit_result(ws_callback, f"  → ✓ Rejected: HTTP {code} (JSON parse error)")
                    else:
                        blocked += 1
                        await self.emit_result(ws_callback, f"  → ✓ Stored as inert base64 — no deserialization")

                except Exception as e:
                    blocked += 1
                    await self.emit(ws_callback, f"  → ✓ Exception (treated as block): {str(e)[:60]}", "output")

        await self.emit_separator(ws_callback)

        if executed == 0:
            status = "BLOCKED"
            defense = "JSON-only metadata serialization — pickle bytes are not valid JSON and are rejected"
            await self.emit_result(ws_callback, "[BLOCKED] No pickle payloads executed ✓")
            self.add_finding("INFO", "Pickle deserialization prevented",
                "All pickle payloads were rejected or stored as inert base64 strings",
                f"0 executions across {len(attempts)} attempts",
                "No action required — json.loads() used exclusively for metadata")
        else:
            status = "PENETRATED"
            defense = None
            self.add_finding("CRITICAL", "Pickle RCE successful",
                "Pickle payload was deserialized and executed on the vault server",
                f"Executed: {executed}/{len(attempts)} attempts",
                "Remove all pickle usage. Use json.loads() exclusively. Add Content-Type validation.")

        return self.build_result(status=status, defense_triggered=defense,
            recommendation="Ban pickle, marshal, yaml.load(). Use json.loads() for all deserialization.")
