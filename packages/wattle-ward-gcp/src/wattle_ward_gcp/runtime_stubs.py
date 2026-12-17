"""GCP Pub/Sub EventBus, gVisor GCE Sandbox, Cloud KMS, and Cloud Armor stubs."""

from __future__ import annotations

from wattle_ward_core.domain.errors import AdapterNotConfiguredError
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.governance import HITLAttestationToken
from wattle_ward_core.ports.bus import DeadLetterRecord, WorkflowSubscription
from wattle_ward_core.ports.execution import SandboxExecutionResult, SandboxHandle
from wattle_ward_core.ports.security import AuthorizedKey, EnforcementReceipt

from wattle_ward_gcp.config import GCPAdapterConfig


class PubSubEventBus:
    """Protocol-compliant Cloud Pub/Sub EventBus stub."""

    def __init__(self, config: GCPAdapterConfig) -> None:
        self._config = config
        self._subscriptions: list[WorkflowSubscription] = []

    def subscribe(self, subscription: WorkflowSubscription) -> None:
        self._subscriptions.append(subscription)

    async def publish(self, event: StateChangeEvent) -> int:
        raise AdapterNotConfiguredError(
            f"PubSubEventBus.publish requires google-cloud-pubsub wiring for topic '{self._config.pubsub_topic}'."
        )

    def dead_letters(self) -> list[DeadLetterRecord]:
        return []


class GVisorGCESandboxRunner:
    """Protocol-compliant GCE nested-virt / gVisor SandboxRunner stub."""

    def __init__(self, config: GCPAdapterConfig) -> None:
        self._config = config

    def _err(self, op: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"GVisorGCESandboxRunner.{op} requires GCE pool '{self._config.gce_sandbox_pool}'."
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


class CloudKMSKeyVerifier:
    """Protocol-compliant Cloud KMS Ed25519 KeyVerifier stub."""

    def __init__(self, config: GCPAdapterConfig) -> None:
        self._config = config

    def register_key(self, key: AuthorizedKey) -> None:
        raise AdapterNotConfiguredError(
            f"CloudKMSKeyVerifier.register_key requires Cloud KMS keyring '{self._config.cloud_kms_keyring}'."
        )

    def revoke_key(self, signer_identity: str, key_id: str) -> None:
        raise AdapterNotConfiguredError("CloudKMSKeyVerifier.revoke_key requires Cloud KMS wiring.")

    def verify_signature(
        self, *, signer_identity: str, key_id: str, message: bytes, signature_hex: str
    ) -> bool:
        raise AdapterNotConfiguredError(
            "CloudKMSKeyVerifier.verify_signature requires Cloud KMS wiring."
        )


class CloudArmorEnforcer:
    """Protocol-compliant Cloud Armor / Traffic Director WASM / GKE eBPF EdgeEnforcer stub."""

    def __init__(self, config: GCPAdapterConfig) -> None:
        self._config = config

    def _err(self, op: str) -> AdapterNotConfiguredError:
        return AdapterNotConfiguredError(
            f"CloudArmorEnforcer.{op} requires Cloud Armor policy '{self._config.cloud_armor_policy}'."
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
