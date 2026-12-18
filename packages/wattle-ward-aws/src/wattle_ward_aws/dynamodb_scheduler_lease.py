"""DynamoDBSchedulerLeaseStore — AWS DynamoDB distributed fenced-lease store (`boto3`)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

from wattle_ward_core.ports.scheduler import SchedulerLease

from wattle_ward_aws._sdk import is_aws_error_code, require_boto3_client
from wattle_ward_aws.config import AWSAdapterConfig


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


def _parse_iso(raw: str) -> datetime:
    return datetime.fromisoformat(raw).astimezone(UTC)


def _decode_lease(item: dict[str, Any]) -> SchedulerLease:
    return SchedulerLease(
        job_id=str(item["job_id"]["S"]),
        holder_id=str(item["holder_id"]["S"]),
        fence_token=int(item["fence_token"]["N"]),
        acquired_at=_parse_iso(str(item["acquired_at"]["S"])),
        expires_at=_parse_iso(str(item["expires_at"]["S"])),
    )


class DynamoDBSchedulerLeaseStore:
    """Distributed fenced-lease store backed by Amazon DynamoDB conditional writes."""

    def __init__(
        self,
        config: AWSAdapterConfig,
        *,
        client: Any | None = None,
    ) -> None:
        self._config = config
        self._client = client

    def _ddb(self) -> Any:
        if self._client is None:
            self._client = require_boto3_client(
                "dynamodb",
                region=self._config.region,
                adapter_name="DynamoDBSchedulerLeaseStore",
            )
        return self._client

    async def initialize(self) -> None:
        await asyncio.to_thread(self._ddb)

    def _get_item_sync(self, job_id: str) -> SchedulerLease | None:
        resp: dict[str, Any] = self._ddb().get_item(
            TableName=self._config.dynamodb_scheduler_leases_table,
            Key={"job_id": {"S": job_id}},
        )
        item = resp.get("Item")
        return _decode_lease(item) if item else None

    def _acquire_sync(
        self,
        *,
        job_id: str,
        holder_id: str,
        ttl_seconds: float,
        now: datetime | None,
    ) -> SchedulerLease | None:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        expires = current + timedelta(seconds=max(1.0, ttl_seconds))
        existing = self._get_item_sync(job_id)

        if existing is not None:
            if existing.expires_at > current and existing.holder_id != holder_id:
                return None
            next_fence = existing.fence_token + 1
            cond = "fence_token = :expected_fence"
            expr_vals: dict[str, Any] = {":expected_fence": {"N": str(existing.fence_token)}}
        else:
            next_fence = 1
            cond = "attribute_not_exists(job_id)"
            expr_vals = {}

        put_kwargs: dict[str, Any] = {
            "TableName": self._config.dynamodb_scheduler_leases_table,
            "Item": {
                "job_id": {"S": job_id},
                "holder_id": {"S": holder_id},
                "fence_token": {"N": str(next_fence)},
                "acquired_at": {"S": _iso(current)},
                "expires_at": {"S": _iso(expires)},
            },
            "ConditionExpression": cond,
        }
        if expr_vals:
            put_kwargs["ExpressionAttributeValues"] = expr_vals

        try:
            self._ddb().put_item(**put_kwargs)
        except Exception as exc:
            if is_aws_error_code(exc, "ConditionalCheckFailedException"):
                return None
            raise

        return SchedulerLease(
            job_id=job_id,
            holder_id=holder_id,
            fence_token=next_fence,
            acquired_at=current,
            expires_at=expires,
        )

    async def acquire_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> SchedulerLease | None:
        return await asyncio.to_thread(
            self._acquire_sync,
            job_id=job_id,
            holder_id=holder_id,
            ttl_seconds=ttl_seconds,
            now=now,
        )

    def _renew_sync(
        self,
        *,
        job_id: str,
        holder_id: str,
        fence_token: int,
        ttl_seconds: float,
        now: datetime | None,
    ) -> SchedulerLease | None:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        expires = current + timedelta(seconds=max(1.0, ttl_seconds))
        existing = self._get_item_sync(job_id)
        if (
            existing is None
            or existing.holder_id != holder_id
            or existing.fence_token != fence_token
        ):
            return None

        self._ddb().put_item(
            TableName=self._config.dynamodb_scheduler_leases_table,
            Item={
                "job_id": {"S": job_id},
                "holder_id": {"S": holder_id},
                "fence_token": {"N": str(fence_token)},
                "acquired_at": {"S": _iso(existing.acquired_at)},
                "expires_at": {"S": _iso(expires)},
            },
            ConditionExpression="holder_id = :h AND fence_token = :f",
            ExpressionAttributeValues={
                ":h": {"S": holder_id},
                ":f": {"N": str(fence_token)},
            },
        )
        return SchedulerLease(
            job_id=job_id,
            holder_id=holder_id,
            fence_token=fence_token,
            acquired_at=existing.acquired_at,
            expires_at=expires,
        )

    async def renew_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        fence_token: int,
        ttl_seconds: float,
        now: datetime | None = None,
    ) -> SchedulerLease | None:
        return await asyncio.to_thread(
            self._renew_sync,
            job_id=job_id,
            holder_id=holder_id,
            fence_token=fence_token,
            ttl_seconds=ttl_seconds,
            now=now,
        )

    def _release_sync(self, *, job_id: str, holder_id: str, fence_token: int) -> bool:
        existing = self._get_item_sync(job_id)
        if (
            existing is None
            or existing.holder_id != holder_id
            or existing.fence_token != fence_token
        ):
            return False
        expired = datetime(1970, 1, 1, tzinfo=UTC)
        self._ddb().put_item(
            TableName=self._config.dynamodb_scheduler_leases_table,
            Item={
                "job_id": {"S": job_id},
                "holder_id": {"S": holder_id},
                "fence_token": {"N": str(fence_token)},
                "acquired_at": {"S": _iso(existing.acquired_at)},
                "expires_at": {"S": _iso(expired)},
            },
        )
        return True

    async def release_lease(
        self,
        *,
        job_id: str,
        holder_id: str,
        fence_token: int,
    ) -> bool:
        return await asyncio.to_thread(
            self._release_sync, job_id=job_id, holder_id=holder_id, fence_token=fence_token
        )

    async def get_lease(self, job_id: str) -> SchedulerLease | None:
        return await asyncio.to_thread(self._get_item_sync, job_id)

    def _list_sync(self) -> list[SchedulerLease]:
        resp: dict[str, Any] = self._ddb().scan(
            TableName=self._config.dynamodb_scheduler_leases_table
        )
        leases = [_decode_lease(item) for item in resp.get("Items", [])]
        leases.sort(key=lambda item: item.job_id)
        return leases

    async def list_leases(self) -> list[SchedulerLease]:
        return await asyncio.to_thread(self._list_sync)

    async def close(self) -> None:
        return None
