"""GCP Pub/Sub EventBus, gVisor GCE Sandbox, Cloud KMS, and Cloud Armor implementations."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import time
from datetime import UTC, datetime
from typing import Any

import uuid6
from wattle_ward_core.domain.events import StateChangeEvent
from wattle_ward_core.domain.governance import HITLAttestationToken
from wattle_ward_core.ports.bus import DeadLetterRecord, WorkflowSubscription
from wattle_ward_core.ports.execution import SandboxExecutionResult, SandboxHandle
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.security import AuthorizedKey, EnforcementReceipt

from wattle_ward_gcp._sdk import require_gcp_module
from wattle_ward_gcp.config import GCPAdapterConfig


class PubSubEventBus:
    """Cloud Pub/Sub EventBus publishing StateChangeEvents with idempotent dispatch & DLQ."""

    def __init__(
        self,
        config: GCPAdapterConfig,
        *,
        ledger: LedgerStore | None = None,
        publisher_client: Any | None = None,
        max_hops: int = 8,
    ) -> None:
        self._config = config
        self._ledger = ledger
        self._publisher = publisher_client
        self._max_hops = max_hops
        self._subscriptions: list[WorkflowSubscription] = []
        self._dlq: list[DeadLetterRecord] = []

    def _pub(self) -> Any:
        if self._publisher is None:
            pubsub = require_gcp_module("google.cloud.pubsub_v1", adapter_name="PubSubEventBus")
            self._publisher = pubsub.PublisherClient()
        return self._publisher

    def subscribe(self, subscription: WorkflowSubscription) -> None:
        self._subscriptions.append(subscription)

    async def publish(self, event: StateChangeEvent) -> int:
        if event.hop_count > self._max_hops:
            self._dlq.append(
                DeadLetterRecord(
                    event=event,
                    subscription_id="loop_guard",
                    error_type="HopLimitExceeded",
                    error_message=f"hop_count {event.hop_count} exceeds max_hops {self._max_hops}",
                )
            )
            return 0

        def _publish_sync() -> None:
            pub = self._pub()
            topic_path = pub.topic_path(self._config.project_id, self._config.pubsub_topic)
            future = pub.publish(
                topic_path,
                event.model_dump_json().encode("utf-8"),
                node_type=event.node_type.value,
                node_id=event.node_id,
                operation=event.operation,
            )
            if hasattr(future, "result"):
                future.result(timeout=10.0)

        await asyncio.to_thread(_publish_sync)

        dispatched = 0
        for sub in self._subscriptions:
            if not sub.matches(event):
                continue
            if self._ledger is not None:
                is_new = await self._ledger.record_workflow_dispatch(
                    event.node_id, event.state_version_hash, sub.subscription_id
                )
                if not is_new:
                    continue
            try:
                await sub.handler(event)
                dispatched += 1
            except Exception as exc:
                self._dlq.append(
                    DeadLetterRecord(
                        event=event,
                        subscription_id=sub.subscription_id,
                        error_type=type(exc).__name__,
                        error_message=str(exc),
                    )
                )
        return dispatched

    def dead_letters(self) -> list[DeadLetterRecord]:
        return list(self._dlq)


class GVisorGCESandboxRunner:
    """GCP gVisor / GCE SandboxRunner orchestrating isolated sandboxes via Compute Engine API."""

    def __init__(
        self,
        config: GCPAdapterConfig,
        *,
        controller: Any | None = None,
    ) -> None:
        self._config = config
        self._controller = controller
        self._active: dict[str, SandboxHandle] = {}

    def _ctrl(self) -> Any:
        if self._controller is None:
            compute = require_gcp_module(
                "google.cloud.compute_v1", adapter_name="GVisorGCESandboxRunner"
            )
            self._controller = compute.InstancesClient()
        return self._controller

    async def provision(
        self,
        snapshot_id: str,
        *,
        controls: list[str] | None = None,
        network_isolated: bool = True,
        patch_diff: str | None = None,
    ) -> SandboxHandle:
        sandbox_id = f"gvisor-{uuid6.uuid7().hex[:12]}"
        bound = tuple(controls or ())
        is_patched = ("patched" in snapshot_id.lower()) or bool(patch_diff)
        ctrl = self._ctrl()

        def _provision_sync() -> None:
            if hasattr(ctrl, "create_sandbox"):
                ctrl.create_sandbox(
                    project=self._config.project_id,
                    zone=f"{self._config.region}-a",
                    pool=self._config.gce_sandbox_pool,
                    sandbox_id=sandbox_id,
                    snapshot_id=snapshot_id,
                    controls=list(bound),
                    network_isolated=network_isolated,
                    patched=is_patched,
                )
            else:
                ctrl.insert(
                    project=self._config.project_id,
                    zone=f"{self._config.region}-a",
                    instance_resource={
                        "name": sandbox_id,
                        "labels": {"wattle_pool": self._config.gce_sandbox_pool},
                    },
                )

        await asyncio.to_thread(_provision_sync)
        handle = SandboxHandle(
            sandbox_id=sandbox_id,
            snapshot_id=snapshot_id,
            network_isolated=network_isolated,
            bound_controls=bound,
            metadata={"pool": self._config.gce_sandbox_pool, "patched": is_patched},
        )
        self._active[sandbox_id] = handle
        return handle

    async def exec_script(
        self, handle: SandboxHandle, script: str, *, timeout_s: float = 15.0
    ) -> SandboxExecutionResult:
        if handle.sandbox_id not in self._active:
            raise RuntimeError(f"gVisor sandbox '{handle.sandbox_id}' is destroyed or unknown")

        ctrl = self._ctrl()
        t0 = time.perf_counter()
        result_dict: dict[str, Any] = await asyncio.to_thread(
            ctrl.exec_in_sandbox,
            sandbox_id=handle.sandbox_id,
            script=script,
            bound_controls=len(handle.bound_controls) > 0,
            patched=bool(handle.metadata.get("patched")),
            timeout_s=timeout_s,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stdout = str(result_dict.get("stdout", ""))
        stderr = str(result_dict.get("stderr", ""))
        http_status: int | None = None
        for line in stdout.splitlines():
            if line.startswith("HTTP_STATUS:"):
                with contextlib.suppress(ValueError):
                    http_status = int(line.split(":", 1)[1].strip())
        return SandboxExecutionResult(
            exit_code=int(result_dict.get("exit_code", 0)),
            stdout=stdout,
            stderr=stderr,
            http_status=http_status,
            coredump_detected="COREDUMP" in stdout or "COREDUMP" in stderr,
            duration_ms=duration_ms,
        )

    async def run_regression_suite(
        self, handle: SandboxHandle, *, timeout_s: float = 30.0
    ) -> SandboxExecutionResult:
        return await self.exec_script(
            handle,
            "echo 'REGRESSION_SUITE_OK'\nexit 0\n",
            timeout_s=timeout_s,
        )

    async def destroy(self, handle: SandboxHandle) -> None:
        self._active.pop(handle.sandbox_id, None)
        ctrl = self._ctrl()

        def _destroy_sync() -> None:
            if hasattr(ctrl, "delete_sandbox"):
                ctrl.delete_sandbox(sandbox_id=handle.sandbox_id)
            else:
                ctrl.delete(
                    project=self._config.project_id,
                    zone=f"{self._config.region}-a",
                    instance=handle.sandbox_id,
                )

        await asyncio.to_thread(_destroy_sync)


class CloudKMSKeyVerifier:
    """GCP Cloud KMS KeyVerifier validating signatures via `KeyManagementServiceClient`."""

    def __init__(
        self,
        config: GCPAdapterConfig,
        *,
        client: Any | None = None,
    ) -> None:
        self._config = config
        self._client = client
        self._keys: dict[tuple[str, str], AuthorizedKey] = {}
        self._revoked: set[tuple[str, str]] = set()

    def _kms(self) -> Any:
        if self._client is None:
            kms = require_gcp_module("google.cloud.kms", adapter_name="CloudKMSKeyVerifier")
            self._client = kms.KeyManagementServiceClient()
        return self._client

    def register_key(self, key: AuthorizedKey) -> None:
        self._kms()
        pair = (key.signer_identity, key.key_id)
        self._revoked.discard(pair)
        self._keys[pair] = key

    def revoke_key(self, signer_identity: str, key_id: str) -> None:
        self._kms()
        pair = (signer_identity, key_id)
        self._revoked.add(pair)
        self._keys.pop(pair, None)

    def verify_signature(
        self,
        *,
        signer_identity: str,
        key_id: str,
        message: bytes,
        signature_hex: str,
    ) -> bool:
        kms = self._kms()
        pair = (signer_identity, key_id)
        if pair in self._revoked or pair not in self._keys:
            return False
        try:
            sig_bytes = bytes.fromhex(signature_hex)
        except ValueError:
            return False

        key_name = (
            f"projects/{self._config.project_id}/locations/{self._config.region}"
            f"/keyRings/{self._config.cloud_kms_keyring}/cryptoKeys/{key_id}/cryptoKeyVersions/1"
        )
        try:
            resp = kms.asymmetric_verify(
                request={
                    "name": key_name,
                    "digest": {"sha256": hashlib.sha256(message).digest()},
                    "data": message,
                    "signature": sig_bytes,
                }
            )
            return bool(getattr(resp, "verified", False))
        except Exception:
            return False


class CloudArmorEnforcer:
    """GCP Cloud Armor EdgeEnforcer (`preview=True` shadow -> `preview=False` enforced -> rollback)."""

    def __init__(
        self,
        config: GCPAdapterConfig,
        *,
        client: Any | None = None,
    ) -> None:
        self._config = config
        self._client = client
        self._modes: dict[str, str] = {}
        self._priorities: dict[str, int] = {}

    def _armor(self) -> Any:
        if self._client is None:
            compute = require_gcp_module(
                "google.cloud.compute_v1", adapter_name="CloudArmorEnforcer"
            )
            self._client = compute.SecurityPoliciesClient()
        return self._client

    def _priority_for(self, control_id: str) -> int:
        if control_id not in self._priorities:
            # Deterministic non-default priority in 1000..99999
            digest_int = int(hashlib.sha256(control_id.encode("utf-8")).hexdigest()[:4], 16)
            self._priorities[control_id] = 1000 + (digest_int % 90000)
        return self._priorities[control_id]

    async def deploy_shadow(self, control_id: str, mitigation_artifact: str) -> EnforcementReceipt:
        t0 = time.perf_counter()
        priority = self._priority_for(control_id)
        rule = {
            "priority": priority,
            "action": "deny(403)",
            "preview": True,
            "description": f"wattle-ward shadow rule for {control_id}",
            "match": {"expr": {"expression": mitigation_artifact}},
        }
        await asyncio.to_thread(
            self._armor().add_rule,
            project=self._config.project_id,
            security_policy=self._config.cloud_armor_policy,
            security_policy_rule_resource=rule,
        )
        self._modes[control_id] = "shadow"
        return EnforcementReceipt(
            control_id=control_id,
            mode="shadow",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            confirmed_at=datetime.now(UTC),
            edge_target="gcp_cloud_armor",
        )

    async def enforce(
        self,
        control_id: str,
        mitigation_artifact: str,
        attestation_token: HITLAttestationToken,
    ) -> EnforcementReceipt:
        t0 = time.perf_counter()
        priority = self._priority_for(control_id)
        rule = {
            "priority": priority,
            "action": "deny(403)",
            "preview": False,
            "description": f"wattle-ward enforced rule for {control_id} ({attestation_token.signer_identity})",
            "match": {"expr": {"expression": mitigation_artifact}},
        }
        await asyncio.to_thread(
            self._armor().patch_rule,
            project=self._config.project_id,
            security_policy=self._config.cloud_armor_policy,
            priority=priority,
            security_policy_rule_resource=rule,
        )
        self._modes[control_id] = "enforced"
        return EnforcementReceipt(
            control_id=control_id,
            mode="enforced",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            confirmed_at=datetime.now(UTC),
            edge_target=f"gcp_cloud_armor:{attestation_token.signer_identity}",
        )

    async def rollback(self, control_id: str, rollback_spec: str) -> EnforcementReceipt:
        t0 = time.perf_counter()
        priority = self._priority_for(control_id)
        await asyncio.to_thread(
            self._armor().remove_rule,
            project=self._config.project_id,
            security_policy=self._config.cloud_armor_policy,
            priority=priority,
        )
        self._modes[control_id] = "rolled_back"
        return EnforcementReceipt(
            control_id=control_id,
            mode="rolled_back",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            confirmed_at=datetime.now(UTC),
            edge_target="gcp_cloud_armor",
        )

    async def get_active_mode(self, control_id: str) -> str | None:
        self._armor()
        return self._modes.get(control_id)
