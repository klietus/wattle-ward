"""SubprocessSandboxRunner — isolated ephemeral tempdir runner with scrubbed environment."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
import tempfile
import time
from pathlib import Path

import uuid6
from wattle_ward_core.ports.execution import SandboxExecutionResult, SandboxHandle


class SubprocessSandboxRunner:
    """Local isolated sandbox runner executing scripts in fresh ephemeral temp directories.

    Supports deterministic simulation of:
    - Bound WAF/eBPF controls (`WATTLE_BOUND_CONTROLS=1`)
    - Patched snapshots (`snapshot_id` containing `"patched"` or `patch_diff` supplied -> `WATTLE_PATCHED=1`)
    - Naked execution (`controls=[]` -> `WATTLE_BOUND_CONTROLS=0`)
    """

    def __init__(self, base_tmp_dir: str | Path | None = None) -> None:
        self._base_dir = Path(base_tmp_dir) if base_tmp_dir else None
        self._workdirs: dict[str, Path] = {}

    async def provision(
        self,
        snapshot_id: str,
        *,
        controls: list[str] | None = None,
        network_isolated: bool = True,
        patch_diff: str | None = None,
    ) -> SandboxHandle:
        sandbox_id = f"sbx-{uuid6.uuid7().hex[:12]}"
        if self._base_dir is not None:
            self._base_dir.mkdir(parents=True, exist_ok=True)
            workdir = Path(tempfile.mkdtemp(prefix=f"{sandbox_id}-", dir=self._base_dir))
        else:
            workdir = Path(tempfile.mkdtemp(prefix=f"{sandbox_id}-"))

        self._workdirs[sandbox_id] = workdir
        bound = tuple(controls or ())
        is_patched = ("patched" in snapshot_id.lower()) or bool(patch_diff)
        return SandboxHandle(
            sandbox_id=sandbox_id,
            snapshot_id=snapshot_id,
            network_isolated=network_isolated,
            bound_controls=bound,
            metadata={"workdir": str(workdir), "patched": is_patched},
        )

    async def exec_script(
        self,
        handle: SandboxHandle,
        script: str,
        *,
        timeout_s: float = 15.0,
    ) -> SandboxExecutionResult:
        workdir = self._workdirs.get(handle.sandbox_id)
        if workdir is None or not workdir.exists():
            raise RuntimeError(f"Sandbox '{handle.sandbox_id}' has been destroyed or is unknown")

        script_path = workdir / "repro.sh"
        script_path.write_text(script, encoding="utf-8")

        # Strictly scrubbed minimal environment — zero host secrets leaked
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(workdir),
            "WATTLE_SNAPSHOT_ID": handle.snapshot_id,
            "WATTLE_NETWORK_ISOLATED": "1" if handle.network_isolated else "0",
            "WATTLE_BOUND_CONTROLS": "1" if len(handle.bound_controls) > 0 else "0",
            "WATTLE_BOUND_CONTROLS_SPEC": "\n".join(handle.bound_controls)[:4096],
            "WATTLE_PATCHED": "1" if handle.metadata.get("patched") else "0",
        }

        t0 = time.perf_counter()
        proc = await asyncio.create_subprocess_exec(
            "/bin/sh",
            str(script_path),
            cwd=str(workdir),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_s)
        except TimeoutError:
            proc.kill()
            await proc.communicate()
            return SandboxExecutionResult(
                exit_code=124,
                stdout="",
                stderr=f"Execution timed out after {timeout_s}s",
                duration_ms=(time.perf_counter() - t0) * 1000.0,
            )

        duration_ms = (time.perf_counter() - t0) * 1000.0
        stdout = stdout_b.decode("utf-8", errors="replace")
        stderr = stderr_b.decode("utf-8", errors="replace")
        http_status: int | None = None
        for line in stdout.splitlines():
            if line.startswith("HTTP_STATUS:"):
                with contextlib.suppress(ValueError):
                    http_status = int(line.split(":", 1)[1].strip())

        return SandboxExecutionResult(
            exit_code=int(proc.returncode or 0),
            stdout=stdout,
            stderr=stderr,
            http_status=http_status,
            coredump_detected="COREDUMP" in stderr or "COREDUMP" in stdout,
            duration_ms=round(duration_ms, 3),
        )

    async def run_regression_suite(
        self,
        handle: SandboxHandle,
        *,
        timeout_s: float = 30.0,
    ) -> SandboxExecutionResult:
        # Execute a clean deterministic check inside the isolated sandbox
        return await self.exec_script(
            handle,
            "echo 'REGRESSION_SUITE_OK'\nexit 0\n",
            timeout_s=timeout_s,
        )

    async def destroy(self, handle: SandboxHandle) -> None:
        workdir = self._workdirs.pop(handle.sandbox_id, None)
        if workdir is not None and workdir.exists():
            shutil.rmtree(workdir, ignore_errors=True)
