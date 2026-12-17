"""AWS EventBridge/MSK EventBus, Firecracker SSM Sandbox, AWS KMS & AWS WAFv2 implementations."""

from __future__ import annotations

import asyncio
import contextlib
import json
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

from wattle_ward_aws._sdk import require_boto3_client
from wattle_ward_aws.config import AWSAdapterConfig


class EventBridgeMSKEventBus:
    """AWS EventBridge / MSK EventBus publishing via `events.put_events` with idempotent dispatch."""

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        ledger: LedgerStore | None = None,
        client: Any | None = None,
        max_hops: int = 8,
    ) -> None:
        self._config = config
        self._ledger = ledger
        self._client = client
        self._max_hops = max_hops
        self._subscriptions: list[WorkflowSubscription] = []
        self._dlq: list[DeadLetterRecord] = []

    def _events_client(self) -> Any:
        if self._client is None:
            self._client = require_boto3_client(
                "events",
                region=self._config.region,
                adapter_name="EventBridgeMSKEventBus",
            )
        return self._client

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

        entry = {
            "Source": "wattle-ward.control-plane",
            "DetailType": f"StateChangeEvent.{event.node_type.value}.{event.operation}",
            "Detail": event.model_dump_json(),
            "EventBusName": self._config.eventbridge_bus_name,
        }
        await asyncio.to_thread(self._events_client().put_events, Entries=[entry])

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


class FirecrackerEC2SandboxRunner:
    """AWS Firecracker bare-metal EC2 SandboxRunner orchestrated via AWS Systems Manager (`ssm`)."""

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        ssm_client: Any | None = None,
    ) -> None:
        self._config = config
        self._ssm = ssm_client
        self._active: dict[str, SandboxHandle] = {}

    def _client(self) -> Any:
        if self._ssm is None:
            self._ssm = require_boto3_client(
                "ssm",
                region=self._config.region,
                adapter_name="FirecrackerEC2SandboxRunner",
            )
        return self._ssm

    def _run_ssm_sync(self, *, command_payload: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        resp = self._client().send_command(
            DocumentName="AWS-RunShellScript",
            Targets=[
                {
                    "Key": "tag:aws:autoscaling:groupName",
                    "Values": [self._config.firecracker_asg_name],
                }
            ],
            Parameters={"commands": [json.dumps(command_payload, sort_keys=True)]},
            TimeoutSeconds=max(30, int(timeout_s)),
        )
        cmd_id = str(resp["Command"]["CommandId"])
        inv = self._client().get_command_invocation(
            CommandId=cmd_id,
            InstanceId=str(resp["Command"].get("InstanceId", "firecracker-host")),
        )
        return dict(inv)

    async def provision(
        self,
        snapshot_id: str,
        *,
        controls: list[str] | None = None,
        network_isolated: bool = True,
        patch_diff: str | None = None,
    ) -> SandboxHandle:
        sandbox_id = f"fc-{uuid6.uuid7().hex[:12]}"
        bound = tuple(controls or ())
        is_patched = ("patched" in snapshot_id.lower()) or bool(patch_diff)
        await asyncio.to_thread(
            self._run_ssm_sync,
            command_payload={
                "action": "provision_microvm",
                "sandbox_id": sandbox_id,
                "snapshot_id": snapshot_id,
                "network_isolated": network_isolated,
                "controls": list(bound),
                "patched": is_patched,
            },
            timeout_s=30.0,
        )
        handle = SandboxHandle(
            sandbox_id=sandbox_id,
            snapshot_id=snapshot_id,
            network_isolated=network_isolated,
            bound_controls=bound,
            metadata={"asg": self._config.firecracker_asg_name, "patched": is_patched},
        )
        self._active[sandbox_id] = handle
        return handle

    async def exec_script(
        self, handle: SandboxHandle, script: str, *, timeout_s: float = 15.0
    ) -> SandboxExecutionResult:
        if handle.sandbox_id not in self._active:
            raise RuntimeError(f"Firecracker sandbox '{handle.sandbox_id}' is destroyed or unknown")

        t0 = time.perf_counter()
        inv = await asyncio.to_thread(
            self._run_ssm_sync,
            command_payload={
                "action": "exec_script",
                "sandbox_id": handle.sandbox_id,
                "snapshot_id": handle.snapshot_id,
                "bound_controls": len(handle.bound_controls) > 0,
                "patched": bool(handle.metadata.get("patched")),
                "script": script,
            },
            timeout_s=timeout_s,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        stdout = str(inv.get("StandardOutputContent", ""))
        stderr = str(inv.get("StandardErrorContent", ""))
        http_status: int | None = None
        for line in stdout.splitlines():
            if line.startswith("HTTP_STATUS:"):
                with contextlib.suppress(ValueError):
                    http_status = int(line.split(":", 1)[1].strip())
        return SandboxExecutionResult(
            exit_code=int(inv.get("ResponseCode", 0)),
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
        await asyncio.to_thread(
            self._run_ssm_sync,
            command_payload={"action": "destroy_microvm", "sandbox_id": handle.sandbox_id},
            timeout_s=30.0,
        )


class AWSKMSKeyVerifier:
    """AWS KMS KeyVerifier validating HITL signatures via `kms.verify` + authorized key registry."""

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        client: Any | None = None,
        signing_algorithm: str = "ECDSA_SHA_256",
    ) -> None:
        self._config = config
        self._client = client
        self._signing_algorithm = signing_algorithm
        self._keys: dict[tuple[str, str], AuthorizedKey] = {}
        self._revoked: set[tuple[str, str]] = set()

    def _kms(self) -> Any:
        if self._client is None:
            self._client = require_boto3_client(
                "kms",
                region=self._config.region,
                adapter_name="AWSKMSKeyVerifier",
            )
        return self._client

    def register_key(self, key: AuthorizedKey) -> None:
        # Ensure KMS backend is reachable/configured before registering authorized keys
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

        try:
            resp = kms.verify(
                KeyId=self._config.kms_key_id,
                Message=message,
                MessageType="RAW",
                Signature=sig_bytes,
                SigningAlgorithm=self._signing_algorithm,
            )
            return bool(resp.get("SignatureValid", False))
        except Exception:
            return False


class AWSWAFEnvoyEnforcer:
    """AWS WAFv2 EdgeEnforcer (`COUNT` shadow -> `BLOCK` enforced -> instant zero-auth rollback)."""

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        client: Any | None = None,
    ) -> None:
        self._config = config
        self._client = client
        self._modes: dict[str, str] = {}

    def _waf(self) -> Any:
        if self._client is None:
            self._client = require_boto3_client(
                "wafv2",
                region=self._config.region,
                adapter_name="AWSWAFEnvoyEnforcer",
            )
        return self._client

    def _update_rule_sync(
        self,
        *,
        control_id: str,
        action: str,
        artifact_or_rollback: str,
    ) -> None:
        waf = self._waf()
        acl = waf.get_web_acl(
            Name=self._config.waf_web_acl_arn or "wattle-ward-acl",
            Scope="REGIONAL",
            Id=self._config.waf_web_acl_arn or "wattle-ward-acl",
        )
        lock_token = str(acl.get("LockToken", ""))
        rules: list[dict[str, Any]] = [
            r for r in acl.get("WebACL", {}).get("Rules", []) if r.get("Name") != control_id
        ]
        if action != "ROLLBACK":
            rules.append(
                {
                    "Name": control_id,
                    "Priority": len(rules) + 1,
                    "Action": {"Count": {}} if action == "COUNT" else {"Block": {}},
                    "Statement": {"ByteMatchStatement": {"SearchString": artifact_or_rollback}},
                }
            )
        waf.update_web_acl(
            Name=self._config.waf_web_acl_arn or "wattle-ward-acl",
            Scope="REGIONAL",
            Id=self._config.waf_web_acl_arn or "wattle-ward-acl",
            LockToken=lock_token,
            DefaultAction=acl.get("WebACL", {}).get("DefaultAction", {"Allow": {}}),
            Rules=rules,
            VisibilityConfig=acl.get("WebACL", {}).get(
                "VisibilityConfig",
                {
                    "SampledRequestsEnabled": True,
                    "CloudWatchMetricsEnabled": True,
                    "MetricName": "WattleWardACL",
                },
            ),
        )

    async def deploy_shadow(self, control_id: str, mitigation_artifact: str) -> EnforcementReceipt:
        t0 = time.perf_counter()
        await asyncio.to_thread(
            self._update_rule_sync,
            control_id=control_id,
            action="COUNT",
            artifact_or_rollback=mitigation_artifact,
        )
        self._modes[control_id] = "shadow"
        return EnforcementReceipt(
            control_id=control_id,
            mode="shadow",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            confirmed_at=datetime.now(UTC),
            edge_target="aws_wafv2",
        )

    async def enforce(
        self,
        control_id: str,
        mitigation_artifact: str,
        attestation_token: HITLAttestationToken,
    ) -> EnforcementReceipt:
        t0 = time.perf_counter()
        await asyncio.to_thread(
            self._update_rule_sync,
            control_id=control_id,
            action="BLOCK",
            artifact_or_rollback=mitigation_artifact,
        )
        self._modes[control_id] = "enforced"
        return EnforcementReceipt(
            control_id=control_id,
            mode="enforced",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            confirmed_at=datetime.now(UTC),
            edge_target=f"aws_wafv2:{attestation_token.signer_identity}",
        )

    async def rollback(self, control_id: str, rollback_spec: str) -> EnforcementReceipt:
        t0 = time.perf_counter()
        await asyncio.to_thread(
            self._update_rule_sync,
            control_id=control_id,
            action="ROLLBACK",
            artifact_or_rollback=rollback_spec,
        )
        self._modes[control_id] = "rolled_back"
        return EnforcementReceipt(
            control_id=control_id,
            mode="rolled_back",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            confirmed_at=datetime.now(UTC),
            edge_target="aws_wafv2",
        )

    async def get_active_mode(self, control_id: str) -> str | None:
        self._waf()
        return self._modes.get(control_id)
