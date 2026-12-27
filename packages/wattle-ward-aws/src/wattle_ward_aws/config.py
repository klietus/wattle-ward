"""Typed AWS Option A adapter configuration."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class AWSAdapterConfig(BaseModel):
    """Configuration for AWS Option A infrastructure adapters (Neptune, DynamoDB, S3, EventBridge, Firecracker, KMS, WAF)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    region: str = "us-west-2"
    neptune_endpoint: str = "wss://neptune.internal:8182/gremlin"
    dynamodb_ledger_table: str = "wattle-ward-ledger"
    dynamodb_gate_state_table: str = "wattle-ward-gate-state"
    s3_worm_bucket: str = "wattle-ward-artifacts-worm"
    eventbridge_bus_name: str = "wattle-ward-events"
    msk_bootstrap_servers: str = ""
    firecracker_asg_name: str = "wattle-ward-baremetal-asg"
    step_functions_arn: str = ""
    kms_key_id: str = "alias/wattle-ward-hitl-verifier"
    waf_web_acl_arn: str = ""
    cloudwatch_namespace: str = "WattleWard"
    sqs_fact_queue_url: str = ""
    sqs_fact_dlq_url: str = ""
    s3_rules_prefix: str = "rules"
    dynamodb_scheduler_leases_table: str = "wattle-ward-scheduler-leases"
    dynamodb_agent_tasks_table: str = "wattle-ward-agent-tasks"
