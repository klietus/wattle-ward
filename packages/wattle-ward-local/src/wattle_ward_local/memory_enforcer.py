"""InMemoryEdgeEnforcer — fast local EdgeEnforcer tracking shadow, enforced, and rolled_back rules."""

from __future__ import annotations

import time

from wattle_ward_core.domain.governance import HITLAttestationToken
from wattle_ward_core.ports.security import EnforcementReceipt


class InMemoryEdgeEnforcer:
    """Simulated edge WAF/Envoy/eBPF enforcer with sub-millisecond atomic rollback."""

    def __init__(self) -> None:
        self._modes: dict[str, str] = {}
        self._artifacts: dict[str, str] = {}
        self._history: list[EnforcementReceipt] = []

    async def deploy_shadow(self, control_id: str, mitigation_artifact: str) -> EnforcementReceipt:
        t0 = time.perf_counter()
        self._modes[control_id] = "shadow"
        self._artifacts[control_id] = mitigation_artifact
        receipt = EnforcementReceipt(
            control_id=control_id,
            mode="shadow",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 4),
            edge_target="local-memory-edge",
        )
        self._history.append(receipt)
        return receipt

    async def enforce(
        self,
        control_id: str,
        mitigation_artifact: str,
        attestation_token: HITLAttestationToken,
    ) -> EnforcementReceipt:
        t0 = time.perf_counter()
        self._modes[control_id] = "enforced"
        self._artifacts[control_id] = mitigation_artifact
        receipt = EnforcementReceipt(
            control_id=control_id,
            mode="enforced",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 4),
            edge_target="local-memory-edge",
        )
        self._history.append(receipt)
        return receipt

    async def rollback(self, control_id: str, rollback_spec: str) -> EnforcementReceipt:
        t0 = time.perf_counter()
        self._modes[control_id] = "rolled_back"
        self._artifacts.pop(control_id, None)
        receipt = EnforcementReceipt(
            control_id=control_id,
            mode="rolled_back",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 4),
            edge_target="local-memory-edge",
        )
        self._history.append(receipt)
        return receipt

    async def get_active_mode(self, control_id: str) -> str | None:
        return self._modes.get(control_id)

    @property
    def history(self) -> list[EnforcementReceipt]:
        return list(self._history)
