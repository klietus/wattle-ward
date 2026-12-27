"""Execute ALL reusable wattle-ward-contracts test suites against AWS Option A & GCP Option B adapters."""

from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from wattle_ward_aws.cloudwatch_metrics import CloudWatchMetricsProvider
from wattle_ward_aws.config import AWSAdapterConfig
from wattle_ward_aws.dynamodb_agent_tasks import DynamoDBAgentTaskQueue
from wattle_ward_aws.dynamodb_ledger import DynamoDBGateStateStore, DynamoDBLedgerStore
from wattle_ward_aws.dynamodb_scheduler_lease import DynamoDBSchedulerLeaseStore
from wattle_ward_aws.neptune_graph import NeptuneGraphStore
from wattle_ward_aws.runtime_stubs import (
    AWSKMSKeyVerifier,
    AWSWAFEnvoyEnforcer,
    EventBridgeMSKEventBus,
    FirecrackerEC2SandboxRunner,
)
from wattle_ward_aws.s3_cas import S3ObjectLockArtifactStore
from wattle_ward_aws.s3_rule_store import S3RuleSetProvider
from wattle_ward_aws.sqs_fact_queue import SQSFIFOFactQueue
from wattle_ward_contracts import (
    AgentTaskQueueContractSuite,
    ArtifactStoreContractSuite,
    EdgeEnforcerContractSuite,
    EventBusContractSuite,
    FactQueueContractSuite,
    GateStateStoreContractSuite,
    GraphStoreContractSuite,
    KeyVerifierContractSuite,
    LedgerStoreContractSuite,
    MetricsProviderContractSuite,
    RuleSetProviderContractSuite,
    SandboxRunnerContractSuite,
    SchedulerLeaseStoreContractSuite,
)
from wattle_ward_core.ports.agent_tasks import AgentTaskQueue
from wattle_ward_core.ports.artifacts import ArtifactStore
from wattle_ward_core.ports.bus import EventBus
from wattle_ward_core.ports.execution import SandboxRunner
from wattle_ward_core.ports.facts import FactQueue
from wattle_ward_core.ports.graph import GraphStore
from wattle_ward_core.ports.ingestion import GateStateStore
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.scheduler import SchedulerLeaseStore
from wattle_ward_core.ports.security import AuthorizedKey, EdgeEnforcer, KeyVerifier
from wattle_ward_core.ports.telemetry import MetricsProvider
from wattle_ward_gcp.cloud_monitoring_metrics import CloudMonitoringMetricsProvider
from wattle_ward_gcp.config import GCPAdapterConfig
from wattle_ward_gcp.firestore_agent_tasks import FirestoreAgentTaskQueue
from wattle_ward_gcp.firestore_ledger import FirestoreGateStateStore, FirestoreLedgerStore
from wattle_ward_gcp.firestore_scheduler_lease import FirestoreSchedulerLeaseStore
from wattle_ward_gcp.gcs_cas import GCSWormArtifactStore
from wattle_ward_gcp.gcs_rule_store import GCSRuleSetProvider
from wattle_ward_gcp.pubsub_fact_queue import PubSubOrderedFactQueue
from wattle_ward_gcp.runtime_stubs import (
    CloudArmorEnforcer,
    CloudKMSKeyVerifier,
    GVisorGCESandboxRunner,
    PubSubEventBus,
)
from wattle_ward_gcp.spanner_graph import SpannerGraphStore
from wattle_ward_local.ed25519_keys import LocalEd25519KeyVerifier, generate_ed25519_keypair

# ==============================================================================
# Faithful In-Memory AWS SDK Client Doubles (boto3 wire shapes)
# ==============================================================================


class _FakeAWSError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _FakeBody:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self) -> bytes:
        return self._data


class FakeS3Client:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.puts: list[dict[str, Any]] = []

    def head_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        if (Bucket, Key) not in self.objects:
            raise _FakeAWSError("404")
        return {"ContentLength": len(self.objects[(Bucket, Key)])}

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        self.puts.append(kwargs)
        self.objects[(kwargs["Bucket"], kwargs["Key"])] = bytes(kwargs["Body"])
        return {"ETag": "ok"}

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        if (Bucket, Key) not in self.objects:
            raise _FakeAWSError("NoSuchKey")
        return {"Body": _FakeBody(self.objects[(Bucket, Key)])}

    def list_objects_v2(self, *, Bucket: str, Prefix: str = "") -> dict[str, Any]:
        contents = [
            {"Key": key}
            for (bkt, key) in sorted(self.objects.keys())
            if bkt == Bucket and key.startswith(Prefix)
        ]
        return {"Contents": contents}


class FakeSQSFIFOClient:
    """Faithful in-memory SQS FIFO double enforcing MessageGroupId exclusivity & deduplication."""

    def __init__(self) -> None:
        self._seq = 0
        self._dedup: dict[str, tuple[int, str]] = {}
        self._queue: list[dict[str, Any]] = []
        self._in_flight: dict[str, dict[str, Any]] = {}

    def send_message(
        self,
        *,
        QueueUrl: str,
        MessageBody: str,
        MessageGroupId: str,
        MessageDeduplicationId: str,
    ) -> dict[str, Any]:
        del QueueUrl
        if MessageDeduplicationId in self._dedup:
            seq, fact_id = self._dedup[MessageDeduplicationId]
            return {"SequenceNumber": str(seq), "Deduplicated": True, "FactId": fact_id}
        self._seq += 1
        body_obj = json.loads(MessageBody)
        fact_id = str(body_obj.get("fact_id", ""))
        self._dedup[MessageDeduplicationId] = (self._seq, fact_id)
        self._queue.append(
            {
                "seq": self._seq,
                "group": MessageGroupId,
                "body": MessageBody,
                "attempts": 0,
            }
        )
        return {"SequenceNumber": str(self._seq), "Deduplicated": False, "FactId": fact_id}

    def receive_message(
        self,
        *,
        QueueUrl: str,
        MaxNumberOfMessages: int = 10,
        VisibilityTimeout: int = 30,
        AttributeNames: list[str] | None = None,
    ) -> dict[str, Any]:
        del QueueUrl, VisibilityTimeout, AttributeNames
        busy_groups = {m["group"] for m in self._in_flight.values()}
        messages: list[dict[str, Any]] = []
        remaining: list[dict[str, Any]] = []
        for item in self._queue:
            if len(messages) < MaxNumberOfMessages and item["group"] not in busy_groups:
                item["attempts"] += 1
                receipt = f"rcpt-{item['seq']}-{item['attempts']}"
                busy_groups.add(item["group"])
                self._in_flight[receipt] = item
                messages.append(
                    {
                        "ReceiptHandle": receipt,
                        "Body": item["body"],
                        "Attributes": {
                            "SequenceNumber": str(item["seq"]),
                            "ApproximateReceiveCount": str(item["attempts"]),
                        },
                    }
                )
            else:
                remaining.append(item)
        self._queue = remaining
        return {"Messages": messages}

    def delete_message(self, *, QueueUrl: str, ReceiptHandle: str) -> dict[str, Any]:
        del QueueUrl
        self._in_flight.pop(ReceiptHandle, None)
        return {}

    def change_message_visibility(
        self, *, QueueUrl: str, ReceiptHandle: str, VisibilityTimeout: int
    ) -> dict[str, Any]:
        del QueueUrl, VisibilityTimeout
        item = self._in_flight.pop(ReceiptHandle, None)
        if item is not None:
            self._queue.insert(0, item)
            self._queue.sort(key=lambda x: int(x["seq"]))
        return {}

    def get_queue_attributes(self, *, QueueUrl: str, AttributeNames: list[str]) -> dict[str, Any]:
        del QueueUrl, AttributeNames
        return {
            "Attributes": {
                "ApproximateNumberOfMessages": str(len(self._queue)),
                "ApproximateNumberOfMessagesNotVisible": str(len(self._in_flight)),
            }
        }


class FakeNeptuneClient:
    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, dict[str, Any]] = {}

    def execute_open_cypher_query(
        self, *, openCypherQuery: str, parameters: str | None = None
    ) -> dict[str, Any]:
        params: dict[str, Any] = json.loads(parameters) if parameters else {}
        q = openCypherQuery.strip()
        if q.startswith("RETURN 1"):
            return {"results": [{"ok": 1}]}
        if q.startswith("MERGE (n:WattleNode"):
            self.nodes[params["node_id"]] = {
                "node_id": params["node_id"],
                "node_type": params["node_type"],
                "payload_json": params["payload_json"],
            }
            return {"results": [{"payload_json": params["payload_json"]}]}
        if "MATCH (n:WattleNode {node_id:" in q:
            row = self.nodes.get(params["node_id"])
            return {"results": [{"payload_json": row["payload_json"]}] if row else []}
        if "MATCH (n:WattleNode {node_type:" in q:
            return {
                "results": [
                    {"payload_json": n["payload_json"]}
                    for n in self.nodes.values()
                    if n["node_type"] == params["node_type"]
                ]
            }
        if q == "MATCH (n:WattleNode) RETURN n.payload_json AS payload_json":
            return {"results": [{"payload_json": n["payload_json"]} for n in self.nodes.values()]}
        if "MERGE (s)-[r:WATTLE_EDGE" in q:
            self.edges[params["edge_id"]] = {
                "edge_id": params["edge_id"],
                "source_id": params["source_id"],
                "target_id": params["target_id"],
                "edge_type": params["edge_type"],
                "payload_json": params["payload_json"],
            }
            return {"results": [{"edge_id": params["edge_id"]}]}
        if "MATCH (s:WattleNode)-[r:WATTLE_EDGE]->(t:WattleNode)" in q:
            matched = []
            for e in self.edges.values():
                if "source_id" in params and e["source_id"] != params["source_id"]:
                    continue
                if "target_id" in params and e["target_id"] != params["target_id"]:
                    continue
                if "edge_type" in params and e["edge_type"] != params["edge_type"]:
                    continue
                matched.append({"payload_json": e["payload_json"]})
            return {"results": matched}
        raise AssertionError(f"Unhandled Neptune query: {q}")


class FakeDynamoDBTable:
    table_status = "ACTIVE"

    def __init__(self) -> None:
        self.items: dict[tuple[str, str], dict[str, Any]] = {}

    def put_item(self, *, Item: dict[str, Any], ConditionExpression: str | None = None) -> None:
        key = (str(Item["pk"]), str(Item["sk"]))
        if ConditionExpression == "attribute_not_exists(pk)" and key in self.items:
            raise _FakeAWSError("ConditionalCheckFailedException")
        self.items[key] = dict(Item)

    def get_item(self, *, Key: dict[str, Any]) -> dict[str, Any]:
        key = (str(Key["pk"]), str(Key["sk"]))
        item = self.items.get(key)
        return {"Item": dict(item)} if item is not None else {}

    def delete_item(self, *, Key: dict[str, Any], ReturnValues: str = "NONE") -> dict[str, Any]:
        key = (str(Key["pk"]), str(Key["sk"]))
        old = self.items.pop(key, None)
        if ReturnValues == "ALL_OLD" and old is not None:
            return {"Attributes": dict(old)}
        return {}

    def scan(self) -> dict[str, Any]:
        return {"Items": [dict(v) for v in self.items.values()]}


class FakeDynamoDBLeaseClient:
    """Faithful boto3 DynamoDB client double supporting conditional lease writes."""

    def __init__(self) -> None:
        self.items: dict[str, dict[str, Any]] = {}

    def get_item(self, *, TableName: str, Key: dict[str, Any]) -> dict[str, Any]:
        del TableName
        job_id = str(Key["job_id"]["S"])
        item = self.items.get(job_id)
        return {"Item": dict(item)} if item is not None else {}

    def put_item(
        self,
        *,
        TableName: str,
        Item: dict[str, Any],
        ConditionExpression: str | None = None,
        ExpressionAttributeValues: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del TableName
        job_id = str(Item["job_id"]["S"])
        existing = self.items.get(job_id)
        vals = ExpressionAttributeValues or {}
        if ConditionExpression == "attribute_not_exists(job_id)" and existing is not None:
            raise _FakeAWSError("ConditionalCheckFailedException")
        if ConditionExpression == "fence_token = :expected_fence" and (
            existing is None or existing["fence_token"]["N"] != vals[":expected_fence"]["N"]
        ):
            raise _FakeAWSError("ConditionalCheckFailedException")
        self.items[job_id] = dict(Item)
        return {}

    def scan(self, *, TableName: str) -> dict[str, Any]:
        del TableName
        return {"Items": [dict(v) for v in self.items.values()]}


class FakeEventBridgeClient:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def put_events(self, *, Entries: list[dict[str, Any]]) -> dict[str, Any]:
        self.entries.extend(Entries)
        return {"FailedEntryCount": 0}


class FakeSSMFirecrackerClient:
    def __init__(self, base_dir: Path) -> None:
        self._base_dir = base_dir
        self._workdirs: dict[str, Path] = {}
        self._invocations: dict[str, dict[str, Any]] = {}
        self._counter = 0

    def send_command(self, **kwargs: Any) -> dict[str, Any]:
        self._counter += 1
        cmd_id = f"ssm-cmd-{self._counter}"
        payload = json.loads(kwargs["Parameters"]["commands"][0])
        sbx_id = str(payload["sandbox_id"])
        if payload["action"] == "provision_microvm":
            d = self._base_dir / sbx_id
            d.mkdir(parents=True, exist_ok=True)
            self._workdirs[sbx_id] = d
            self._invocations[cmd_id] = {
                "ResponseCode": 0,
                "StandardOutputContent": "ok",
                "StandardErrorContent": "",
            }
        elif payload["action"] == "exec_script":
            cwd = self._workdirs[sbx_id]
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(cwd),
                "WATTLE_BOUND_CONTROLS": "1" if payload["bound_controls"] else "0",
                "WATTLE_PATCHED": "1" if payload["patched"] else "0",
            }
            proc = subprocess.run(
                ["/bin/sh", "-c", payload["script"]],
                cwd=str(cwd),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self._invocations[cmd_id] = {
                "ResponseCode": proc.returncode,
                "StandardOutputContent": proc.stdout,
                "StandardErrorContent": proc.stderr,
            }
        else:
            d = self._workdirs.pop(sbx_id, None)
            if d is not None and d.exists():
                shutil.rmtree(d, ignore_errors=True)
            self._invocations[cmd_id] = {
                "ResponseCode": 0,
                "StandardOutputContent": "ok",
                "StandardErrorContent": "",
            }
        return {"Command": {"CommandId": cmd_id, "InstanceId": "i-firecracker-1"}}

    def get_command_invocation(self, *, CommandId: str, InstanceId: str) -> dict[str, Any]:
        return self._invocations[CommandId]


class FakeAWSKMSClient:
    def __init__(self, backing: LocalEd25519KeyVerifier, signer_identity: str, key_id: str) -> None:
        self._backing = backing
        self._signer = signer_identity
        self._key_id = key_id

    def verify(
        self,
        *,
        KeyId: str,
        Message: bytes,
        MessageType: str,
        Signature: bytes,
        SigningAlgorithm: str,
    ) -> dict[str, Any]:
        valid = self._backing.verify_signature(
            signer_identity=self._signer,
            key_id=self._key_id,
            message=Message,
            signature_hex=Signature.hex(),
        )
        return {"SignatureValid": valid}


class FakeWAFv2Client:
    def __init__(self) -> None:
        self.rules: list[dict[str, Any]] = []
        self.updates: int = 0

    def get_web_acl(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "LockToken": "lock-1",
            "WebACL": {"Rules": list(self.rules), "DefaultAction": {"Allow": {}}},
        }

    def update_web_acl(self, **kwargs: Any) -> dict[str, Any]:
        self.rules = list(kwargs["Rules"])
        self.updates += 1
        return {"NextLockToken": f"lock-{self.updates + 1}"}


class FakeCloudWatchClient:
    def __init__(self) -> None:
        self.batches: list[dict[str, Any]] = []

    def put_metric_data(self, *, Namespace: str, MetricData: list[dict[str, Any]]) -> None:
        self.batches.append({"Namespace": Namespace, "MetricData": list(MetricData)})


# ==============================================================================
# Faithful In-Memory GCP SDK Client Doubles (google-cloud-* wire shapes)
# ==============================================================================


class NotFound(Exception):
    pass


class AlreadyExists(Exception):
    pass


class _FakeGCSBlob:
    def __init__(self, store: dict[str, bytes], name: str) -> None:
        self._store = store
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    def exists(self) -> bool:
        return self._name in self._store

    def upload_from_string(
        self, data: bytes, *, content_type: str = "", if_generation_match: int | None = None
    ) -> None:
        self._store[self._name] = bytes(data)

    def download_as_bytes(self) -> bytes:
        if self._name not in self._store:
            raise NotFound(self._name)
        return self._store[self._name]


class FakeGCSBucket:
    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}

    def blob(self, name: str) -> _FakeGCSBlob:
        return _FakeGCSBlob(self.blobs, name)

    def list_blobs(self, *, prefix: str = "") -> list[_FakeGCSBlob]:
        return [
            _FakeGCSBlob(self.blobs, name)
            for name in sorted(self.blobs.keys())
            if name.startswith(prefix)
        ]


class FakePubSubOrderedBroker:
    """Faithful in-memory GCP Pub/Sub ordered delivery publisher + subscriber double."""

    def __init__(self) -> None:
        self._queue: list[dict[str, Any]] = []
        self._in_flight: dict[str, dict[str, Any]] = {}
        self._ack_seq = 0

    def publish(self, topic: str, data: bytes, **attrs: Any) -> Any:
        del topic
        self._queue.append(
            {
                "data": data,
                "ordering_key": str(attrs.get("ordering_key", "")),
                "attributes": {k: str(v) for k, v in attrs.items()},
                "attempts": 0,
            }
        )

        class _DoneFuture:
            def result(self, timeout: float | None = None) -> str:
                del timeout
                return "msg-ok"

        return _DoneFuture()

    def pull(self, *, request: dict[str, Any]) -> dict[str, Any]:
        max_messages = int(request.get("max_messages", 10))
        busy_keys = {m["ordering_key"] for m in self._in_flight.values()}
        received: list[dict[str, Any]] = []
        remaining: list[dict[str, Any]] = []
        for item in self._queue:
            if len(received) < max_messages and item["ordering_key"] not in busy_keys:
                self._ack_seq += 1
                item["attempts"] += 1
                ack_id = f"ack-{self._ack_seq}"
                busy_keys.add(item["ordering_key"])
                self._in_flight[ack_id] = item
                received.append(
                    {
                        "ack_id": ack_id,
                        "delivery_attempt": item["attempts"],
                        "message": {
                            "data": item["data"],
                            "attributes": item["attributes"],
                        },
                    }
                )
            else:
                remaining.append(item)
        self._queue = remaining
        return {"received_messages": received}

    def acknowledge(self, *, request: dict[str, Any]) -> None:
        for ack_id in request.get("ack_ids", []):
            self._in_flight.pop(str(ack_id), None)

    def modify_ack_deadline(self, *, request: dict[str, Any]) -> None:
        for ack_id in request.get("ack_ids", []):
            item = self._in_flight.pop(str(ack_id), None)
            if item is not None:
                self._queue.insert(0, item)

    def pending_count(self) -> int:
        return len(self._queue)


class _FakeSpannerRunner:
    def __init__(self, nodes: dict[str, dict[str, Any]], edges: dict[str, dict[str, Any]]) -> None:
        self._nodes = nodes
        self._edges = edges

    def execute_sql(self, sql: str, params: dict[str, Any] | None = None) -> list[tuple[Any, ...]]:
        p = params or {}
        if sql == "SELECT 1":
            return [(1,)]
        if sql.startswith("SELECT version FROM nodes"):
            row = self._nodes.get(p["node_id"])
            return [(row["version"],)] if row else []
        if sql.startswith("SELECT payload_json FROM nodes WHERE node_id"):
            row = self._nodes.get(p["node_id"])
            return [(row["payload_json"],)] if row else []
        if sql.startswith("SELECT payload_json FROM nodes WHERE node_type"):
            return [
                (r["payload_json"],)
                for r in self._nodes.values()
                if r["node_type"] == p["node_type"]
            ]
        if sql == "SELECT payload_json FROM nodes":
            return [(r["payload_json"],) for r in self._nodes.values()]
        if sql.startswith("SELECT edge_id FROM edges"):
            row = self._edges.get(p["edge_id"])
            return [(row["edge_id"],)] if row else []
        if sql.startswith("SELECT payload_json FROM edges"):
            rows = []
            for e in self._edges.values():
                if "source_id" in p and e["source_id"] != p["source_id"]:
                    continue
                if "target_id" in p and e["target_id"] != p["target_id"]:
                    continue
                if "edge_type" in p and e["edge_type"] != p["edge_type"]:
                    continue
                rows.append((e["payload_json"],))
            return rows
        raise AssertionError(f"Unhandled Spanner SQL: {sql}")

    def execute_update(self, sql: str, params: dict[str, Any]) -> int:
        if "INTO nodes" in sql or "UPDATE nodes" in sql:
            self._nodes[params["node_id"]] = dict(params)
            return 1
        if "INTO edges" in sql or "UPDATE edges" in sql:
            self._edges[params["edge_id"]] = dict(params)
            return 1
        raise AssertionError(f"Unhandled Spanner DML: {sql}")


class FakeSpannerDatabase:
    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, dict[str, Any]] = {}

    @contextlib.contextmanager
    def snapshot(self) -> Iterator[_FakeSpannerRunner]:
        yield _FakeSpannerRunner(self.nodes, self.edges)

    def run_in_transaction(self, fn: Callable[[_FakeSpannerRunner], Any]) -> Any:
        return fn(_FakeSpannerRunner(self.nodes, self.edges))


class _FakeDocSnapshot:
    def __init__(self, doc_id: str, data: dict[str, Any] | None) -> None:
        self.id = doc_id
        self._data = data
        self.exists = data is not None

    def to_dict(self) -> dict[str, Any] | None:
        return dict(self._data) if self._data is not None else None


class _FakeDocRef:
    def __init__(self, col: dict[str, dict[str, Any]], doc_id: str) -> None:
        self._col = col
        self._doc_id = doc_id

    def set(self, data: dict[str, Any]) -> None:
        self._col[self._doc_id] = dict(data)

    def create(self, data: dict[str, Any]) -> None:
        if self._doc_id in self._col:
            raise AlreadyExists(self._doc_id)
        self._col[self._doc_id] = dict(data)

    def get(self) -> _FakeDocSnapshot:
        return _FakeDocSnapshot(self._doc_id, self._col.get(self._doc_id))

    def delete(self) -> None:
        self._col.pop(self._doc_id, None)


class _FakeCollection:
    def __init__(self, store: dict[str, dict[str, Any]]) -> None:
        self._store = store

    def document(self, doc_id: str) -> _FakeDocRef:
        return _FakeDocRef(self._store, doc_id)

    def stream(self) -> list[_FakeDocSnapshot]:
        return [_FakeDocSnapshot(k, v) for k, v in list(self._store.items())]


class FakeFirestoreClient:
    def __init__(self) -> None:
        self.collections: dict[str, dict[str, dict[str, Any]]] = {}

    def collection(self, name: str) -> _FakeCollection:
        return _FakeCollection(self.collections.setdefault(name, {}))


class _FakeFuture:
    def result(self, timeout: float = 10.0) -> str:
        return "msg-1"


class FakePubSubPublisher:
    def __init__(self) -> None:
        self.published: list[tuple[str, bytes, dict[str, str]]] = []

    def topic_path(self, project: str, topic: str) -> str:
        return f"projects/{project}/topics/{topic}"

    def publish(self, topic_path: str, data: bytes, **attrs: str) -> _FakeFuture:
        self.published.append((topic_path, data, attrs))
        return _FakeFuture()


class FakeGVisorController:
    def __init__(self, base_dir: Path) -> None:
        self._base_dir = base_dir
        self.sandboxes: dict[str, Path] = {}

    def create_sandbox(self, **kwargs: Any) -> None:
        d = self._base_dir / str(kwargs["sandbox_id"])
        d.mkdir(parents=True, exist_ok=True)
        self.sandboxes[str(kwargs["sandbox_id"])] = d

    def exec_in_sandbox(
        self,
        *,
        sandbox_id: str,
        script: str,
        bound_controls: bool,
        patched: bool,
        timeout_s: float,
    ) -> dict[str, Any]:
        cwd = self.sandboxes[sandbox_id]
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(cwd),
            "WATTLE_BOUND_CONTROLS": "1" if bound_controls else "0",
            "WATTLE_PATCHED": "1" if patched else "0",
        }
        proc = subprocess.run(
            ["/bin/sh", "-c", script],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        return {"exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}

    def delete_sandbox(self, *, sandbox_id: str) -> None:
        d = self.sandboxes.pop(sandbox_id, None)
        if d is not None and d.exists():
            shutil.rmtree(d, ignore_errors=True)


@dataclass
class _FakeVerifyResp:
    verified: bool


class FakeGCPKMSClient:
    def __init__(self, backing: LocalEd25519KeyVerifier, signer_identity: str, key_id: str) -> None:
        self._backing = backing
        self._signer = signer_identity
        self._key_id = key_id

    def asymmetric_verify(self, *, request: dict[str, Any]) -> _FakeVerifyResp:
        valid = self._backing.verify_signature(
            signer_identity=self._signer,
            key_id=self._key_id,
            message=bytes(request["data"]),
            signature_hex=bytes(request["signature"]).hex(),
        )
        return _FakeVerifyResp(verified=valid)


class FakeCloudArmorClient:
    def __init__(self) -> None:
        self.rules: dict[int, dict[str, Any]] = {}

    def add_rule(self, **kwargs: Any) -> None:
        rule = dict(kwargs["security_policy_rule_resource"])
        self.rules[int(rule["priority"])] = rule

    def patch_rule(self, **kwargs: Any) -> None:
        self.rules[int(kwargs["priority"])] = dict(kwargs["security_policy_rule_resource"])

    def remove_rule(self, **kwargs: Any) -> None:
        self.rules.pop(int(kwargs["priority"]), None)


class FakeCloudMonitoringClient:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []

    def create_time_series(self, *, request: dict[str, Any]) -> None:
        self.requests.append(request)


# ==============================================================================
# AWS Option A Full Contract Test Suites (9 Port Contracts)
# ==============================================================================


class TestAWSNeptuneGraphContract(GraphStoreContractSuite):
    @pytest.fixture
    async def graph_store(self) -> AsyncIterator[GraphStore]:
        store = NeptuneGraphStore(AWSAdapterConfig(), client=FakeNeptuneClient())
        await store.initialize()
        yield store
        await store.close()


class TestAWSDynamoDBLedgerContract(LedgerStoreContractSuite):
    @pytest.fixture
    async def ledger_store(self) -> AsyncIterator[LedgerStore]:
        store = DynamoDBLedgerStore(AWSAdapterConfig(), table=FakeDynamoDBTable())
        await store.initialize()
        yield store
        await store.close()


class TestAWSS3ArtifactContract(ArtifactStoreContractSuite):
    @pytest.fixture
    def artifact_store(self) -> ArtifactStore:
        return S3ObjectLockArtifactStore(
            AWSAdapterConfig(), client=FakeS3Client(), object_lock_retention_days=30
        )


class TestAWSDynamoDBGateStateContract(GateStateStoreContractSuite):
    @pytest.fixture
    async def gate_state_store(self) -> AsyncIterator[GateStateStore]:
        store = DynamoDBGateStateStore(AWSAdapterConfig(), table=FakeDynamoDBTable())
        await store.initialize()
        yield store
        await store.close()


class TestAWSEventBridgeBusContract(EventBusContractSuite):
    @pytest.fixture
    async def event_bus(self) -> AsyncIterator[EventBus]:
        ledger = DynamoDBLedgerStore(AWSAdapterConfig(), table=FakeDynamoDBTable())
        await ledger.initialize()
        yield EventBridgeMSKEventBus(
            AWSAdapterConfig(), ledger=ledger, client=FakeEventBridgeClient()
        )
        await ledger.close()


class TestAWSFirecrackerSandboxContract(SandboxRunnerContractSuite):
    @pytest.fixture
    def sandbox_runner(self, tmp_path: Path) -> SandboxRunner:
        return FirecrackerEC2SandboxRunner(
            AWSAdapterConfig(), ssm_client=FakeSSMFirecrackerClient(tmp_path / "fc")
        )


class TestAWSKMSKeyVerifierContract(KeyVerifierContractSuite):
    @pytest.fixture
    def _kp_and_backing(self) -> tuple[Any, LocalEd25519KeyVerifier]:
        kp = generate_ed25519_keypair("aws-sec@infra.internal")
        backing = LocalEd25519KeyVerifier()
        backing.register_key(kp.authorized_key)
        return kp, backing

    @pytest.fixture
    def key_verifier(self, _kp_and_backing: tuple[Any, LocalEd25519KeyVerifier]) -> KeyVerifier:
        kp, backing = _kp_and_backing
        return AWSKMSKeyVerifier(
            AWSAdapterConfig(),
            client=FakeAWSKMSClient(
                backing, kp.authorized_key.signer_identity, kp.authorized_key.key_id
            ),
        )

    @pytest.fixture
    def ed25519_signer(
        self, _kp_and_backing: tuple[Any, LocalEd25519KeyVerifier]
    ) -> tuple[AuthorizedKey, object]:
        kp, _ = _kp_and_backing
        return kp.authorized_key, kp.sign_bytes


class TestAWSWAFEnforcerContract(EdgeEnforcerContractSuite):
    @pytest.fixture
    def edge_enforcer(self) -> EdgeEnforcer:
        return AWSWAFEnvoyEnforcer(AWSAdapterConfig(), client=FakeWAFv2Client())


class TestAWSCloudWatchMetricsContract(MetricsProviderContractSuite):
    @pytest.fixture
    def metrics_provider(self) -> MetricsProvider:
        return CloudWatchMetricsProvider(AWSAdapterConfig(), client=FakeCloudWatchClient())


# ==============================================================================
# GCP Option B Full Contract Test Suites (9 Port Contracts)
# ==============================================================================


class TestGCPSpannerGraphContract(GraphStoreContractSuite):
    @pytest.fixture
    async def graph_store(self) -> AsyncIterator[GraphStore]:
        store = SpannerGraphStore(GCPAdapterConfig(), database=FakeSpannerDatabase())
        await store.initialize()
        yield store
        await store.close()


class TestGCPFirestoreLedgerContract(LedgerStoreContractSuite):
    @pytest.fixture
    async def ledger_store(self) -> AsyncIterator[LedgerStore]:
        store = FirestoreLedgerStore(GCPAdapterConfig(), client=FakeFirestoreClient())
        await store.initialize()
        yield store
        await store.close()


class TestGCPGCSArtifactContract(ArtifactStoreContractSuite):
    @pytest.fixture
    def artifact_store(self) -> ArtifactStore:
        return GCSWormArtifactStore(GCPAdapterConfig(), bucket=FakeGCSBucket())


class TestGCPFirestoreGateStateContract(GateStateStoreContractSuite):
    @pytest.fixture
    async def gate_state_store(self) -> AsyncIterator[GateStateStore]:
        store = FirestoreGateStateStore(GCPAdapterConfig(), client=FakeFirestoreClient())
        await store.initialize()
        yield store
        await store.close()


class TestGCPPubSubBusContract(EventBusContractSuite):
    @pytest.fixture
    async def event_bus(self) -> AsyncIterator[EventBus]:
        ledger = FirestoreLedgerStore(GCPAdapterConfig(), client=FakeFirestoreClient())
        await ledger.initialize()
        yield PubSubEventBus(
            GCPAdapterConfig(), ledger=ledger, publisher_client=FakePubSubPublisher()
        )
        await ledger.close()


class TestGCPGVisorSandboxContract(SandboxRunnerContractSuite):
    @pytest.fixture
    def sandbox_runner(self, tmp_path: Path) -> SandboxRunner:
        return GVisorGCESandboxRunner(
            GCPAdapterConfig(), controller=FakeGVisorController(tmp_path / "gvisor")
        )


class TestGCPCloudKMSKeyVerifierContract(KeyVerifierContractSuite):
    @pytest.fixture
    def _kp_and_backing(self) -> tuple[Any, LocalEd25519KeyVerifier]:
        kp = generate_ed25519_keypair("gcp-sec@infra.internal")
        backing = LocalEd25519KeyVerifier()
        backing.register_key(kp.authorized_key)
        return kp, backing

    @pytest.fixture
    def key_verifier(self, _kp_and_backing: tuple[Any, LocalEd25519KeyVerifier]) -> KeyVerifier:
        kp, backing = _kp_and_backing
        return CloudKMSKeyVerifier(
            GCPAdapterConfig(),
            client=FakeGCPKMSClient(
                backing, kp.authorized_key.signer_identity, kp.authorized_key.key_id
            ),
        )

    @pytest.fixture
    def ed25519_signer(
        self, _kp_and_backing: tuple[Any, LocalEd25519KeyVerifier]
    ) -> tuple[AuthorizedKey, object]:
        kp, _ = _kp_and_backing
        return kp.authorized_key, kp.sign_bytes


class TestGCPCloudArmorEnforcerContract(EdgeEnforcerContractSuite):
    @pytest.fixture
    def edge_enforcer(self) -> EdgeEnforcer:
        return CloudArmorEnforcer(GCPAdapterConfig(), client=FakeCloudArmorClient())


class TestGCPCloudMonitoringMetricsContract(MetricsProviderContractSuite):
    @pytest.fixture
    def metrics_provider(self) -> MetricsProvider:
        return CloudMonitoringMetricsProvider(
            GCPAdapterConfig(), client=FakeCloudMonitoringClient()
        )


class TestAWSSQSFactQueueContract(FactQueueContractSuite):
    @pytest.fixture
    async def fact_queue(self) -> AsyncIterator[FactQueue]:
        queue = SQSFIFOFactQueue(AWSAdapterConfig(), client=FakeSQSFIFOClient())
        await queue.initialize()
        yield queue
        await queue.close()


class TestAWSS3RuleSetProviderContract(RuleSetProviderContractSuite):
    @pytest.fixture
    def rule_set_provider(self) -> RuleSetProvider:
        return S3RuleSetProvider(AWSAdapterConfig(), client=FakeS3Client())


class TestGCPPubSubFactQueueContract(FactQueueContractSuite):
    @pytest.fixture
    async def fact_queue(self) -> AsyncIterator[FactQueue]:
        broker = FakePubSubOrderedBroker()
        queue = PubSubOrderedFactQueue(GCPAdapterConfig(), publisher=broker, subscriber=broker)
        await queue.initialize()
        yield queue
        await queue.close()


class TestGCPGCSRuleSetProviderContract(RuleSetProviderContractSuite):
    @pytest.fixture
    def rule_set_provider(self) -> RuleSetProvider:
        return GCSRuleSetProvider(GCPAdapterConfig(), bucket=FakeGCSBucket())


class TestAWSDynamoDBSchedulerLeaseContract(SchedulerLeaseStoreContractSuite):
    @pytest.fixture
    async def lease_store(self) -> AsyncIterator[SchedulerLeaseStore]:
        store = DynamoDBSchedulerLeaseStore(AWSAdapterConfig(), client=FakeDynamoDBLeaseClient())
        await store.initialize()
        yield store
        await store.close()


class TestGCPFirestoreSchedulerLeaseContract(SchedulerLeaseStoreContractSuite):
    @pytest.fixture
    async def lease_store(self) -> AsyncIterator[SchedulerLeaseStore]:
        store = FirestoreSchedulerLeaseStore(GCPAdapterConfig(), client=FakeFirestoreClient())
        await store.initialize()
        yield store
        await store.close()


class _FakeDynamoDBKVClient:
    """Minimal boto3 DynamoDB client double supporting pk/sk get_item, put_item, scan."""

    def __init__(self) -> None:
        self.items: dict[tuple[str, str], dict[str, Any]] = {}

    def get_item(self, *, TableName: str, Key: dict[str, Any]) -> dict[str, Any]:
        del TableName
        key = (str(Key["pk"]["S"]), str(Key["sk"]["S"]))
        item = self.items.get(key)
        return {"Item": dict(item)} if item is not None else {}

    def put_item(self, *, TableName: str, Item: dict[str, Any]) -> dict[str, Any]:
        del TableName
        key = (str(Item["pk"]["S"]), str(Item["sk"]["S"]))
        self.items[key] = dict(Item)
        return {}

    def scan(self, *, TableName: str, **kwargs: Any) -> dict[str, Any]:
        del TableName, kwargs
        return {"Items": [dict(v) for v in self.items.values()]}


class TestAWSDynamoDBAgentTaskQueueContract(AgentTaskQueueContractSuite):
    @pytest.fixture
    async def task_queue(self) -> AsyncIterator[AgentTaskQueue]:
        queue = DynamoDBAgentTaskQueue(AWSAdapterConfig(), client=_FakeDynamoDBKVClient())
        await queue.initialize()
        yield queue
        await queue.close()


class TestGCPFirestoreAgentTaskQueueContract(AgentTaskQueueContractSuite):
    @pytest.fixture
    async def task_queue(self) -> AsyncIterator[AgentTaskQueue]:
        queue = FirestoreAgentTaskQueue(GCPAdapterConfig(), client=FakeFirestoreClient())
        await queue.initialize()
        yield queue
        await queue.close()
