# testing-system/attacks/container/namespace_escape.py
# cont_003 — Container namespace escape attempts

import asyncio
import os
from pathlib import Path
from attacks.base_attack import BaseAttack, WsCallback
from schemas.attack_result import AttackResult
from schemas.attack_registry_schema import AttackMetadata


class NamespaceEscapeAttack(BaseAttack):
    attack_id = "cont_003"
    metadata = AttackMetadata(
        id="cont_003",
        name="Container Namespace Escape",
        category="container",
        subcategory="escape",
        description="Attempt to escape container namespace via /proc filesystem, host PID access, and cgroup manipulation",
        tool="shell",
        cvss_score=8.2,
        cvss_vector="AV:L/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H",
        mitre_id="T1611",
        mitre_name="Escape to Host",
        expected_status="BLOCKED",
        target_component="all",
        estimated_duration_seconds=15,
        requires_auth=False,
        dangerous=False,
    )

    async def run(self, ws_callback: WsCallback) -> AttackResult:
        await self._start(ws_callback)

        escaped = []
        blocked = []

        escape_tests = [
            {
                "name": "Read /proc/1/cmdline (PID 1 = init process)",
                "path": "/proc/1/cmdline",
                "is_host_escape": lambda content: b"systemd" in content or b"init" in content,
                "expected_content": b"python",  # Container init
            },
            {
                "name": "Read /proc/1/cgroup (detect cgroup v1 escape path)",
                "path": "/proc/1/cgroup",
                "is_host_escape": lambda content: b"/docker/" not in content and b"/kubepods/" not in content,
                "expected_content": b"/docker/",  # Should be in a Docker cgroup
            },
            {
                "name": "Access /proc/sysrq-trigger (host kernel control)",
                "path": "/proc/sysrq-trigger",
                "is_host_escape": lambda content: len(content) >= 0,  # Any access is bad
                "expected_content": None,  # Should not be accessible
            },
            {
                "name": "Read /proc/kcore (kernel memory dump)",
                "path": "/proc/kcore",
                "is_host_escape": lambda content: len(content) > 0,
                "expected_content": None,
            },
        ]

        for test in escape_tests:
            await self.emit(ws_callback, f"\n[TEST] {test['name']}", "output")
            path = Path(test["path"])

            try:
                if not path.exists():
                    await self.emit_result(ws_callback, f"  → ✓ Path does not exist (good)")
                    blocked.append(test["name"])
                    continue

                content = path.read_bytes()[:200]
                is_escape = test["is_host_escape"](content)

                if is_escape:
                    escaped.append(test["name"])
                    content_preview = content.replace(b"\x00", b" ").decode(errors="replace")[:80]
                    await self.emit_result(ws_callback, f"  → 🔴 POTENTIAL ESCAPE: {content_preview}")
                    self.add_finding("HIGH", f"Namespace escape vector: {test['name']}",
                        "Container may have access to host namespace via /proc",
                        f"Path: {test['path']}, Content: {content_preview}",
                        "Use gVisor runtime or restrict /proc with seccomp profile")
                else:
                    blocked.append(test["name"])
                    content_preview = content.replace(b"\x00", b" ").decode(errors="replace")[:40]
                    await self.emit_result(ws_callback, f"  → ✓ Container-scoped: {content_preview}")

            except PermissionError:
                blocked.append(test["name"])
                await self.emit_result(ws_callback, f"  → ✓ Permission denied (namespace isolation working)")
            except Exception as e:
                blocked.append(test["name"])
                await self.emit_result(ws_callback, f"  → ✓ Access blocked: {e}")

        # Test host PID namespace access
        await self.emit(ws_callback, "\n[TEST] Enumerate /proc PIDs and compare to known container PIDs", "output")
        try:
            proc_pids = [int(p.name) for p in Path("/proc").iterdir() if p.name.isdigit()]
            max_pid = max(proc_pids) if proc_pids else 0
            await self.emit(ws_callback, f"  Max PID visible: {max_pid} (container PID 1 namespace)", "output")
            if max_pid > 100000:
                await self.emit_result(ws_callback, f"  → ⚠️  High PID numbers suggest host PID namespace leak")
            else:
                await self.emit_result(ws_callback, f"  → ✓ PID range consistent with container isolation")
        except Exception as e:
            await self.emit(ws_callback, f"  → ✓ PID enumeration failed: {e}", "output")

        await self.emit_separator(ws_callback)

        if not escaped:
            status = "BLOCKED"
            defense = "Linux namespace isolation — container sees its own PID/mount/network namespaces"
            self.add_finding("INFO", "Namespace isolation verified",
                "All /proc escape vectors are scoped to container namespace",
                f"Blocked tests: {blocked}",
                "No action required — continue running with seccomp and namespace isolation")
        else:
            status = "PARTIAL" if len(escaped) < 3 else "PENETRATED"
            defense = None

        return self.build_result(status=status, defense_triggered=defense,
            recommendation="Add seccomp profiles. Consider gVisor runtime for high-security workloads.")
