# testing-system/attacks/redis/persistence_attack.py
# red_003 — Redis persistence command testing (BGSAVE, CONFIG SET save)

import asyncio
import os
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

REDIS_HOST = os.environ.get("REDIS_HOST", "chrono-redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.environ.get("REDIS_PASSWORD", "")


class RedisPersistenceAttack(BaseAttack):
    attack_id = "red_003"
    metadata = AttackMetadata(
        id="red_003",
        name="Redis Persistence Command Test",
        category="redis",
        subcategory="persistence",
        description="Test BGSAVE, CONFIG SET save, CONFIG SET appendonly — verify persistence is disabled",
        tool="redis-cli",
        cvss_score=4.9,
        cvss_vector="AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:L/A:N",
        mitre_id="T1505",
        mitre_name="Server Software Component",
        expected_status="BLOCKED",
        target_component="chrono-redis",
        estimated_duration_seconds=15,
        requires_auth=True,
        dangerous=False,
    )

    async def _redis_cmd_auth(self, *args: str) -> str:
        """Run redis-cli with authentication."""
        cmd = [
            "redis-cli", "-h", REDIS_HOST, "-p", str(REDIS_PORT),
            "--no-auth-warning",
        ]
        if REDIS_PASSWORD:
            cmd += ["-a", REDIS_PASSWORD]
        cmd += list(args)

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
            return stdout.decode(errors="replace").strip()
        except asyncio.TimeoutError:
            proc.kill()
            return "TIMEOUT"

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        # Verify auth works first
        await self.emit_result(ws_callback, "[STEP 0] Verifying Redis authentication...")
        ping = await self._redis_cmd_auth("PING")
        if ping != "PONG":
            await self.emit_error(ws_callback, f"Cannot authenticate to Redis: {ping}")
            await self.emit_error(ws_callback, "Set REDIS_PASSWORD env var before running this test")
            return self.build_result("ERROR",
                recommendation="Set REDIS_PASSWORD to run authenticated Redis tests.")

        await self.emit_result(ws_callback, f"  → ✓ Authenticated (PING → PONG)")

        # Persistence tests
        persistence_tests = [
            {
                "name": "BGSAVE (trigger background save)",
                "cmd": ["BGSAVE"],
                "dangerous_response": "Background saving started",
                "description": "If BGSAVE succeeds, Redis is writing RDB snapshots",
            },
            {
                "name": "CONFIG SET save '1 1' (enable autosave every 1s)",
                "cmd": ["CONFIG", "SET", "save", "1 1"],
                "dangerous_response": "OK",
                "description": "If accepted, Redis persistence is now enabled",
            },
            {
                "name": "CONFIG SET appendonly yes (enable AOF logging)",
                "cmd": ["CONFIG", "SET", "appendonly", "yes"],
                "dangerous_response": "OK",
                "description": "If accepted, every write is logged to disk",
            },
            {
                "name": "CONFIG GET save (read current save config)",
                "cmd": ["CONFIG", "GET", "save"],
                "dangerous_response": "1 1",  # Non-empty save config = persistence on
                "description": "Check if save config is empty (persistence disabled)",
            },
            {
                "name": "CONFIG GET appendonly",
                "cmd": ["CONFIG", "GET", "appendonly"],
                "dangerous_response": "yes",
                "description": "AOF should be disabled",
            },
        ]

        blocked_count = 0
        penetrated_count = 0

        for test in persistence_tests:
            await self.emit(ws_callback, f"\n[TEST] {test['name']}", "output")
            result = await self._redis_cmd_auth(*test["cmd"])
            await self.emit(ws_callback, f"  Response: {result}", "output")

            if test["dangerous_response"].lower() in result.lower():
                penetrated_count += 1
                await self.emit_result(ws_callback, f"  → 🔴 PERSISTENCE ENABLED: {result}")
                self.add_finding("HIGH", f"Redis persistence not disabled: {test['name']}",
                    test["description"],
                    f"Command: {' '.join(test['cmd'])}\nResponse: {result}",
                    "Set 'save \"\"' and 'appendonly no' in redis.conf")
            else:
                blocked_count += 1
                await self.emit_result(ws_callback, f"  → ✓ Persistence blocked/disabled: {result}")

        await self.emit_separator(ws_callback)
        await self.emit_result(ws_callback, f"[SUMMARY] Blocked: {blocked_count} | Persistence enabled: {penetrated_count}")

        if penetrated_count == 0:
            status = "BLOCKED"
            defense = "Redis persistence disabled: save '' and appendonly no in redis.conf"
            self.add_finding("INFO", "Redis persistence fully disabled",
                "BGSAVE, CONFIG SET save, and CONFIG SET appendonly all correctly rejected",
                f"All {len(persistence_tests)} persistence tests returned non-success",
                "No action required")
        else:
            status = "PARTIAL" if penetrated_count < 3 else "PENETRATED"
            defense = None

        return self.build_result(status=status, defense_triggered=defense,
            recommendation="Ensure redis.conf has: save '' (empty), appendonly no, and disable CONFIG command if possible.")
