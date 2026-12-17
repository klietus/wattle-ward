"""Amazon EventBridge/MSK EventBus, Firecracker Sandbox, AWS KMS & AWS WAF/Envoy stubs."""

from __future__ import annotations

from wattle_ward_core.domain.errors import AdapterNotConfiguredError
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.governance import HITLAttestationToken
from wattle_ward_core.ports.bus import DeadLetterRecord, WorkflowSubscription
from wattle_ward_core.ports.execution import SandboxExecutionResult, SandboxHandle
from wattle_ward_core.ports.security import AuthorizedKey, EnforcementReceipt

from wattle_ward_aws.config import AWSAdapterConfig


class EventBridgeMSKEventBus:
    """Protocol-compliant AWS EventBridge / MSK EventBus stub."""

    def __init__(self, config: AWSAdapterConfig) -> None:
        self._config = config
        self._subscriptions: list[WorkflowSubscription] = []

    def subscribe(self, subscription: WorkflowSubscription) -> None:
        self._subscriptions.append(subscription)

    async def publish(self, event: StateChangeEvent) -> int:
        raise AdapterNotConfiguredError(
            f"EventBridgeMSKEventBus.publish requires AWS SDK wiring for bus '{self._config.eventbridge_bus_name}'."
        )

    def dead_letters(self) -> list[DeadLetterRecord]:
        return []


class FirecrackerEC2SandboxRunner:
    """Protocol-compliant AWS Firecracker bare-metal EC2 SandboxRunner stub."""

    def __init__(self, config: AWSAdapterConfig) -> None:
        self._config = config

    def _err(self, op: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"FirecrackerEC2SandboxRunner.{op} requires bare-metal ASG '{self._config.firecracker_asg_name}'."
        )

    async def provision(
        self,
        snapshot_id: str,
        *,
        controls: list[str] | None = None,
        network_isolated: bool = True,
        patch_diff: str | None = None,
    ) -> SandboxHandle:
        raise self._err("provision")

    async def exec_script(
        self, handle: SandboxHandle, script: str, *, timeout_s: float = 15.0
    ) -> SandboxExecutionResult:
        raise self._err("exec_script")

    async def run_regression_suite(
        self, handle: SandboxHandle, *, timeout_s: float = 30.0
    ) -> SandboxExecutionResult:
        raise self._err("run_regression_suite")

    async def destroy(self, handle: SandboxHandle) -> None:
        raise self._err("destroy")


class AWSKMSKeyVerifier:
    """Protocol-compliant AWS KMS Ed25519 KeyVerifier stub."""

    def __init__(self, config: AWSAdapterConfig) -> None:
        self._config = config

    def register_key(self, key: AuthorizedKey) -> None:
        raise AdapterNotConfiguredError(
            f"AWSKMSKeyVerifier.register_key requires AWS KMS wiring for '{self._config.kms_key_id}'."
        )

    def revoke_key(self, signer_identity: str, key_id: str) -> None:
        raise AdapterNotConfiguredError("AWSKMSKeyVerifier.revoke_key requires AWS KMS wiring.")

    def verify_signature(
        self, *, signer_identity: str, key_id: str, message: bytes, signature_hex: str
    ) -> bool:
        raise AdapterNotConfiguredError(
            "AWSKMSKeyVerifier.verify_signature requires AWS KMS wiring."
        )


class AWSWAFEnvoyEnforcer:
    """Protocol-compliant AWS WAF / Envoy WASM / Cilium eBPF EdgeEnforcer stub."""

    def __init__(self, config: AWSAdapterConfig) -> None:
        self._config = config

    def _err(self, op: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"AWSWAFEnvoyEnforcer.{op} requires AWS WAF/EKS control plane wiring."
        )

    async def deploy_shadow(self, control_id: str, mitigation_artifact: str) -> EnforcementReceipt:
        raise self._err("deploy_shadow")

    async def enforce(
        self, control_id: str, mitigation_artifact: str, attestation_token: HITLAttestationToken
    ) -> EnforcementReceipt:
        raise self._err("enforce")

    async def rollback(self, control_id: str, rollback_spec: str) -> EnforcementReceipt:
        raise self._err("rollback")

    async def get_active_mode(self, control_id: str) -> str | None:
        raise self._err("get_active_mode")
