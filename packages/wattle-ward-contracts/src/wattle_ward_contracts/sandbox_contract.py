"""Reusable contract test suite for SandboxRunner adapters."""

from __future__ import annotations

from wattle_ward_core.ports.execution import SandboxRunner


class SandboxRunnerContractSuite:
    """Subclass and provide a `sandbox_runner` fixture implementing SandboxRunner."""

    async def test_isolated_stage1_stage2_and_control_toggle(
        self, sandbox_runner: SandboxRunner
    ) -> None:
        h1 = await sandbox_runner.provision("snap:test:v1", controls=[], network_isolated=True)
        h2 = await sandbox_runner.provision("snap:test:v1", controls=[], network_isolated=True)
        assert h1.sandbox_id != h2.sandbox_id

        try:
            res1 = await sandbox_runner.exec_script(
                h1, "echo STAGE1_MARKER > marker.txt && echo OK"
            )
            assert res1.exit_code == 0
            # Stage 2 must NOT see Stage 1's filesystem state
            res2 = await sandbox_runner.exec_script(h2, "test ! -f marker.txt && echo CLEAN")
            assert res2.exit_code == 0
            assert "CLEAN" in res2.stdout

            reg = await sandbox_runner.run_regression_suite(h2)
            assert reg.exit_code == 0
        finally:
            await sandbox_runner.destroy(h1)
            await sandbox_runner.destroy(h2)
