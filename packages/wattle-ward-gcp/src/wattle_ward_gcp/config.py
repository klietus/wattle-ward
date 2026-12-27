"""Typed GCP Option B adapter configuration."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class GCPAdapterConfig(BaseModel):
    """Configuration for GCP Option B infrastructure adapters (Spanner, Firestore, GCS, Pub/Sub, gVisor, Cloud KMS, Cloud Armor)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_id: str = "wattle-ward-prod"
    region: str = "us-central1"
    spanner_instance: str = "wattle-ward-graph"
    spanner_database: str = "symbolic-graph"
    firestore_database: str = "(default)"
    gcs_worm_bucket: str = "wattle-ward-proofs-worm"
    pubsub_topic: str = "wattle-ward-orchestration"
    gce_sandbox_pool: str = "wattle-ward-gvisor-pool"
    cloud_kms_keyring: str = "wattle-ward-hitl-keyring"
    cloud_armor_policy: str = "wattle-ward-edge-policy"
    monitoring_metric_prefix: str = "custom.googleapis.com/wattle_ward"
    pubsub_fact_topic: str = "wattle-ward-facts"
    pubsub_fact_subscription: str = "wattle-ward-facts-reconciler"
    pubsub_fact_dlq_topic: str = ""
    gcs_rules_prefix: str = "rules"
    firestore_leases_collection: str = "scheduler_leases"
    firestore_agent_tasks_collection: str = "agent_tasks"
