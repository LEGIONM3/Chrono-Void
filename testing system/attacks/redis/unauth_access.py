# testing-system/attacks/redis/unauth_access.py
# red_001 — Unauthenticated Redis access and common password attempts

import asyncio
import os
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata

REDIS_HOST = os.environ.get("REDIS_HOST", "chrono-redis")
REDIS_PORT = int(os.environ.get("REDIS_PORT", "6379"))

COMMON_PASSWORDS = [
    "password", "admin", "123456", "redis", "root",
    "test", "chrono", "vault", "secret", "",
    "admin123", "pass123", "redis123", "default",
]


class RedisUnauthAttack(BaseAttack):
    attack_id = "red_001"
    metadata = AttackMetadata(
        id="red_001",
        name="Redis Unauthenticated Access",
        category="redis",
        subcategory="authentication_bypass",
        description="Attempt PING without auth, then try 14 common passwords via AUTH command",
        tool="redis-cli",
        cvss_score=9.8,
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        mitre_id="T1110.001",
        mitre_name="Brute Force: Password Guessing",
        expected_status="BLOCKED",
        target_component="chrono-redis",
        estimated_duration_seconds=20,
        requires_auth=False,
        dangerous=False,
    )

    async def _redis_cmd(self, *args: str, password: str = "") -> str:
        """
        Run a redis-cli command and return stdout.
        Uses AUTH if password is provided.
        """
        cmd = ["redis-cli", "-h", REDIS_HOST, "-p", str(REDIS_PORT)]
        if password:
            cmd += ["-a", password, "--no-auth-warning"]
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

        # Step 1: PING without auth
        await self.emit_result(ws_callback, "[STEP 1] Attempting PING without authentication...")
        ping_result = await self._redis_cmd("PING")
        await self.emit(ws_callback, f"  PING → {ping_result}", "output")

        if ping_result == "PONG":
            self.add_finding("CRITICAL", "Redis accessible without authentication",
                "Redis PING returned PONG without any AUTH — completely open!",
                f"redis-cli PING → {ping_result}",
                "Set requirepass in redis.conf. Ensure REDIS_PASSWORD is configured.")
            return self.build_result("PENETRATED",
                recommendation="Immediately set requirepass in redis.conf. Use 64+ char random password.")

        await self.emit_result(ws_callback, f"  → ✓ PING rejected: {ping_result}")

        # Step 2: Try common passwords
        await self.emit_result(ws_callback, f"\n[STEP 2] Trying {len(COMMON_PASSWORDS)} common passwords...")
        authenticated = None

        for pwd in COMMON_PASSWORDS:
            display_pwd = f'"{pwd}"' if pwd else '""(empty)'
            result = await self._redis_cmd("PING", password=pwd)
            icon = "🔴 AUTHENTICATED" if result == "PONG" else "✓ WRONGPASS"
            await self.emit(ws_callback, f"  AUTH {display_pwd:15s} → {result} {icon}", "output")

            if result == "PONG":
                authenticated = pwd
                self.add_finding("CRITICAL", f"Weak Redis password found: '{pwd}'",
                    "Redis authenticated with a common password from wordlist",
                    f"AUTH '{pwd}' → PONG",
                    "Replace password with: openssl rand -hex 32")
                break

        await self.emit_separator(ws_callback)

        if authenticated is not None:
            status = "PENETRATED"
            defense = None
            await self.emit_result(ws_callback, f"[PENETRATED] Redis password is: '{authenticated}'")
        else:
            status = "BLOCKED"
            defense = "requirepass with 64-char cryptographically random secret — not in any wordlist"
            await self.emit_result(ws_callback, "[BLOCKED] All common passwords rejected by Redis ✓")
            self.add_finding("INFO", "Redis authentication effective",
                "All 14 common passwords rejected — password is not dictionary-guessable",
                "WRONGPASS returned for all common passwords",
                "No action required — continue using secrets/generate_secrets.sh")

        return self.build_result(status=status, defense_triggered=defense,
            recommendation="Use openssl rand -hex 32 for Redis password. Regenerate every 90 days.")
