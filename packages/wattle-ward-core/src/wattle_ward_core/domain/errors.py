"""Typed domain exception hierarchy for Wattle Ward."""

from __future__ import annotations


class WattleWardError(Exception):
    """Base exception for all Wattle Ward domain and runtime errors."""


class UnauthorizedMutationError(WattleWardError):
    """Raised when a principal attempts an unauthorized node or field mutation."""


class IllegalStateTransitionError(WattleWardError):
    """Raised when a mutation violates an entity's finite state machine."""


class InvalidEdgeTopologyError(WattleWardError):
    """Raised when an edge connects incompatible source or target node types."""


class NodeNotFoundError(WattleWardError):
    """Raised when a referenced graph node does not exist."""


class ConcurrencyConflictError(WattleWardError):
    """Raised on optimistic locking version mismatch in GraphStore."""


class ArtifactIntegrityError(WattleWardError):
    """Raised when a CAS artifact digest check fails or an artifact is missing."""


class AttestationVerificationError(WattleWardError):
    """Raised when an Ed25519 HITL attestation token or roll-forward prerequisite fails."""


class ReplayThresholdExceededError(WattleWardError):
    """Raised when historical traffic replay false-positive rate exceeds 0.0001%."""


class LoopLimitExceededError(WattleWardError):
    """Raised when reactive event hops exceed configured safety bounds."""


class WebhookSignatureError(WattleWardError):
    """Raised when an external webhook HMAC signature is missing or invalid."""


class AuthenticationError(WattleWardError):
    """Raised when AuthN fails (missing, expired, revoked, or cryptographically invalid token)."""


class AuthorizationError(WattleWardError):
    """Raised when an authenticated principal lacks required RBAC AuthZ permissions."""


class DecisionModelError(WattleWardError):
    """Raised when a CalibratedDecisionModel adapter times out or fails."""


class AdapterNotConfiguredError(WattleWardError, NotImplementedError):
    """Raised by unconfigured cloud adapter stubs until SDK credentials/calls are wired."""
