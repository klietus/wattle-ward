"""Canonical JSON serialization and deterministic SHA-256 hashing utilities."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel

VOLATILE_NODE_FIELDS: frozenset[str] = frozenset(
    {"version", "state_version_hash", "created_at", "updated_at"}
)


def _normalize_value(value: Any) -> Any:
    """Recursively normalize Python/Pydantic values into canonical JSON primitives."""
    if isinstance(value, BaseModel):
        return _normalize_value(value.model_dump(mode="python"))
    if isinstance(value, datetime):
        utc_dt = value.astimezone(UTC) if value.tzinfo is not None else value.replace(tzinfo=UTC)
        return utc_dt.isoformat().replace("+00:00", "Z")
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {
            str(k): _normalize_value(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_normalize_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        normalized = [_normalize_value(item) for item in value]
        return sorted(
            normalized, key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"))
        )
    return value


def canonical_json_bytes(data: Any) -> bytes:
    """Serialize any supported object into deterministic UTF-8 canonical JSON bytes."""
    normalized = _normalize_value(data)
    text = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return text.encode("utf-8")


def sha256_bytes(payload: bytes) -> str:
    """Return a prefixed SHA-256 digest (`sha256:<hex>`) over raw bytes."""
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def sha256_canonical(data: Any) -> str:
    """Return a prefixed SHA-256 digest (`sha256:<hex>`) over canonical JSON serialization."""
    return sha256_bytes(canonical_json_bytes(data))
