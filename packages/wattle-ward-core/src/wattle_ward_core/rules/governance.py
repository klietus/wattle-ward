"""RulePackGovernanceService — propose, validate, shadow, Ed25519 HITL promote, and <100ms zero-auth rollback."""

from __future__ import annotations

import base64
import secrets
import time
from datetime import UTC, datetime

from wattle_ward_core.domain.canonical import canonical_json_bytes, sha256_canonical
from wattle_ward_core.domain.enums import RulePackState
from wattle_ward_core.domain.errors import (
    AttestationVerificationError,
    ConcurrencyConflictError,
    WattleWardError,
)
from wattle_ward_core.domain.facts import FactEnvelope
from wattle_ward_core.domain.rules import (
    RulePackManifest,
    RulePackPointer,
    RulePackProposal,
    RulePackRollbackReceipt,
    RulePackTransitionRecord,
    RulePromotionAttestationToken,
    RulePromotionChallenge,
    RulePromotionSubject,
    RuleValidationReport,
)
from wattle_ward_core.domain.telemetry import MetricNames
from wattle_ward_core.ports.ledger import LedgerStore
from wattle_ward_core.ports.rules import RuleSetProvider
from wattle_ward_core.ports.security import KeyVerifier
from wattle_ward_core.ports.telemetry import NoopTelemetryProvider, TelemetryProvider
from wattle_ward_core.rules.designer import RuleDryRunEvaluator
from wattle_ward_core.rules.evaluator import lint_rule_pack

RULE_ROLLBACK_SLO_MS: float = 100.0


class RulePackGovernanceService:
    """Enforces Operational Asymmetry over flat-storage symbolic rule packs.

    - Hard to roll forward: propose -> static/dry-run validate -> optional shadow ->
      single-use challenge-nonce Ed25519 HITL signature -> atomic pointer swap.
    - Trivial to roll back: ZERO-AUTH <100ms atomic pointer revert to `previous_active_version`,
      retrying across optimistic-lock races and preventing direct re-promotion of reverted versions.
    """

    def __init__(
        self,
        *,
        rule_provider: RuleSetProvider,
        dry_run_evaluator: RuleDryRunEvaluator,
        key_verifier: KeyVerifier,
        ledger: LedgerStore,
        telemetry: TelemetryProvider | None = None,
        token_ttl_seconds: int = 3600,
    ) -> None:
        self._rules = rule_provider
        self._dry_run = dry_run_evaluator
        self._keys = key_verifier
        self._ledger = ledger
        self._telemetry: TelemetryProvider = telemetry or NoopTelemetryProvider()
        self._ttl = token_ttl_seconds
        self._pending_challenges: dict[str, RulePromotionChallenge] = {}

    async def propose_pack(
        self,
        manifest: RulePackManifest,
        *,
        proposed_by: str,
        rationale: str = "",
    ) -> RulePackProposal:
        """Persist a candidate rule pack immutably as version N+1 in `proposed` state."""
        pointer = await self._rules.get_pointer(manifest.pack_id)
        next_version = (
            (pointer.latest_version + 1) if pointer is not None else max(1, manifest.version)
        )
        parent_version = pointer.active_version if pointer is not None else manifest.parent_version
        stamped = manifest.model_copy(
            update={"version": next_version, "parent_version": parent_version}
        ).with_computed_hash()

        await self._rules.save_pack_version(stamped)
        proposal = RulePackProposal(
            pack_id=stamped.pack_id,
            version=stamped.version,
            content_hash=stamped.content_hash,
            state=RulePackState.PROPOSED,
            proposed_by=proposed_by,
            rationale=rationale,
            manifest=stamped,
        )
        await self._rules.save_proposal(proposal)

        base_ptr = pointer or RulePackPointer(pack_id=stamped.pack_id)
        updated_states = {**base_ptr.version_states, str(stamped.version): RulePackState.PROPOSED}
        updated_ptr = base_ptr.model_copy(
            update={
                "latest_version": max(base_ptr.latest_version, stamped.version),
                "version_states": updated_states,
                "updated_at": datetime.now(UTC),
                "updated_by": proposed_by,
                "history": [
                    *base_ptr.history,
                    RulePackTransitionRecord(
                        from_version=base_ptr.active_version,
                        to_version=stamped.version,
                        action="propose",
                        actor=proposed_by,
                        reason=rationale,
                    ),
                ],
            }
        )
        await self._rules.commit_pointer(
            updated_ptr, expected_etag=pointer.etag if pointer else None
        )
        return proposal

    async def validate_proposal(
        self,
        proposal_id: str,
        *,
        sample_facts: list[FactEnvelope] | None = None,
    ) -> RulePackProposal:
        """Run static linting + side-effect-free live-graph dry-run replay on a proposal."""
        proposal = await self._rules.get_proposal(proposal_id)
        if proposal is None:
            raise WattleWardError(f"RulePackProposal '{proposal_id}' not found")
        if proposal.state == RulePackState.ROLLED_BACK:
            raise WattleWardError(
                f"Proposal '{proposal_id}' was rolled back; submit a new proposal version instead"
            )

        diagnostics = lint_rule_pack(proposal.manifest)
        dry_run = await self._dry_run.dry_run_evaluate(
            candidate_manifest=proposal.manifest,
            sample_facts=sample_facts,
            include_active_diff=True,
        )
        passed = dry_run.safe_to_propose and not any(d.severity == "error" for d in diagnostics)
        report = RuleValidationReport(
            pack_id=proposal.pack_id,
            version=proposal.version,
            content_hash=proposal.content_hash,
            passed=passed,
            lint_diagnostics=diagnostics,
            dry_run_report=dry_run,
        ).with_computed_hash()

        new_state = RulePackState.VALIDATED if passed else RulePackState.PROPOSED
        updated = proposal.model_copy(
            update={
                "state": new_state,
                "validation_report": report,
                "updated_at": datetime.now(UTC),
            }
        )
        await self._rules.update_proposal(updated)

        pointer = await self._rules.get_pointer(proposal.pack_id)
        if pointer is not None and passed:
            states = {**pointer.version_states, str(proposal.version): RulePackState.VALIDATED}
            await self._rules.commit_pointer(
                pointer.model_copy(
                    update={
                        "version_states": states,
                        "updated_at": datetime.now(UTC),
                        "history": [
                            *pointer.history,
                            RulePackTransitionRecord(
                                from_version=pointer.active_version,
                                to_version=proposal.version,
                                action="validate",
                                actor="rule_validator",
                                reason=f"report={report.report_hash}",
                            ),
                        ],
                    }
                ),
                expected_etag=pointer.etag,
            )
        return updated

    async def deploy_shadow_pack(
        self, proposal_id: str, *, actor: str = "appsec"
    ) -> RulePackPointer:
        """Attach a validated proposal as live `shadow_version` for passive side-by-side diffing."""
        proposal = await self._rules.get_proposal(proposal_id)
        if proposal is None:
            raise WattleWardError(f"RulePackProposal '{proposal_id}' not found")
        if proposal.state not in {RulePackState.VALIDATED, RulePackState.SHADOW}:
            raise WattleWardError(
                f"Proposal '{proposal_id}' must be validated before shadow deployment "
                f"(current state='{proposal.state.value}')"
            )

        pointer = await self._rules.get_pointer(proposal.pack_id)
        if pointer is None:
            raise WattleWardError(f"No pointer found for pack '{proposal.pack_id}'")

        updated_prop = proposal.model_copy(
            update={"state": RulePackState.SHADOW, "updated_at": datetime.now(UTC)}
        )
        await self._rules.update_proposal(updated_prop)

        states = {**pointer.version_states, str(proposal.version): RulePackState.SHADOW}
        return await self._rules.commit_pointer(
            pointer.model_copy(
                update={
                    "shadow_version": proposal.version,
                    "shadow_content_hash": proposal.content_hash,
                    "version_states": states,
                    "updated_at": datetime.now(UTC),
                    "updated_by": actor,
                    "history": [
                        *pointer.history,
                        RulePackTransitionRecord(
                            from_version=pointer.shadow_version,
                            to_version=proposal.version,
                            action="shadow",
                            actor=actor,
                        ),
                    ],
                }
            ),
            expected_etag=pointer.etag,
        )

    async def request_promotion_challenge(
        self,
        proposal_id: str,
        *,
        now_epoch: int | None = None,
    ) -> RulePromotionChallenge:
        """Verify promotion prerequisites and mint a single-use Ed25519 signing challenge."""
        proposal = await self._rules.get_proposal(proposal_id)
        if proposal is None:
            raise AttestationVerificationError(f"RulePackProposal '{proposal_id}' not found")
        if proposal.state not in {RulePackState.VALIDATED, RulePackState.SHADOW}:
            raise AttestationVerificationError(
                f"Proposal '{proposal_id}' must be in 'validated' or 'shadow' state to promote "
                f"(got '{proposal.state.value}')"
            )
        if proposal.validation_report is None or not proposal.validation_report.passed:
            raise AttestationVerificationError(
                f"Proposal '{proposal_id}' does not have a passing RuleValidationReport"
            )

        pointer = await self._rules.get_pointer(proposal.pack_id)
        if pointer is not None:
            ver_state = pointer.version_states.get(str(proposal.version))
            if ver_state == RulePackState.ROLLED_BACK:
                raise AttestationVerificationError(
                    f"Version {proposal.version} of '{proposal.pack_id}' was rolled back and "
                    "cannot be promoted directly; submit a new proposal version"
                )

        issued_at = now_epoch if now_epoch is not None else int(time.time())
        expires_at = issued_at + self._ttl
        nonce = secrets.token_hex(16)

        subject = RulePromotionSubject(
            proposal_id=proposal.proposal_id,
            pack_id=proposal.pack_id,
            version=proposal.version,
            content_hash=proposal.content_hash,
            validation_report_hash=proposal.validation_report.report_hash,
            challenge_nonce=nonce,
        )
        signing_preview = canonical_json_bytes(
            {
                "token_type": "RULE_PACK_PROMOTION_AUTHORIZATION",
                "issued_at": issued_at,
                "expires_at": expires_at,
                "subject": subject.model_dump(mode="python"),
            }
        )
        challenge = RulePromotionChallenge(
            challenge_nonce=nonce,
            subject=subject,
            issued_at=issued_at,
            expires_at=expires_at,
            signing_payload_b64=base64.b64encode(signing_preview).decode("ascii"),
        )
        self._pending_challenges[nonce] = challenge
        return challenge

    async def promote_rule_pack(
        self,
        token: RulePromotionAttestationToken,
        *,
        now_epoch: int | None = None,
    ) -> RulePackPointer:
        """Verify Ed25519 HITL signature, burn single-use challenge nonce, and promote pack to ACTIVE."""
        now = now_epoch if now_epoch is not None else int(time.time())
        if now >= token.expires_at or token.issued_at > now + 30:
            raise AttestationVerificationError(
                "Rule promotion attestation token expired or invalid"
            )

        # 1. Cryptographically verify Ed25519 signature against authorized AppSec public key
        payload_bytes = canonical_json_bytes(token.signing_payload())
        if not self._keys.verify_signature(
            signer_identity=token.signer_identity,
            key_id=token.key_id,
            message=payload_bytes,
            signature_hex=token.signature,
        ):
            raise AttestationVerificationError(
                f"Invalid Ed25519 signature from signer '{token.signer_identity}'"
            )

        # 2. Atomically consume single-use challenge nonce (replay protection)
        challenge = self._pending_challenges.pop(token.subject.challenge_nonce, None)
        if challenge is None:
            raise AttestationVerificationError(
                "Rule promotion challenge nonce missing or already consumed (replay rejected)"
            )
        if challenge.subject != token.subject:
            raise AttestationVerificationError("Token subject does not match issued challenge")
        if now >= challenge.expires_at:
            raise AttestationVerificationError("Issued rule promotion challenge has expired")

        first_use = await self._ledger.record_webhook_delivery(
            "rule_promotion_nonce", token.subject.challenge_nonce
        )
        if not first_use:
            raise AttestationVerificationError("Rule promotion challenge nonce already consumed")

        # 3. Verify pack snapshot integrity in flat storage before atomic pointer swap
        pack = await self._rules.get_pack_version(token.subject.pack_id, token.subject.version)
        if pack is None or pack.content_hash != token.subject.content_hash:
            raise AttestationVerificationError(
                f"Flat-storage rule pack '{token.subject.pack_id}' v{token.subject.version} "
                "missing or content_hash mismatch"
            )

        pointer = await self._rules.get_pointer(token.subject.pack_id)
        if pointer is None:
            pointer = RulePackPointer(pack_id=token.subject.pack_id)

        old_active = pointer.active_version
        old_active_hash = pointer.active_content_hash
        states = dict(pointer.version_states)
        if old_active is not None:
            states[str(old_active)] = RulePackState.DEPRECATED
        states[str(pack.version)] = RulePackState.ACTIVE

        token_hash = sha256_canonical(token)
        new_ptr = pointer.model_copy(
            update={
                "active_version": pack.version,
                "active_content_hash": pack.content_hash,
                "previous_active_version": old_active,
                "previous_active_content_hash": old_active_hash,
                "shadow_version": (
                    None if pointer.shadow_version == pack.version else pointer.shadow_version
                ),
                "shadow_content_hash": (
                    None if pointer.shadow_version == pack.version else pointer.shadow_content_hash
                ),
                "latest_version": max(pointer.latest_version, pack.version),
                "version_states": states,
                "updated_at": datetime.now(UTC),
                "updated_by": token.signer_identity,
                "last_attestation_token_hash": token_hash,
                "history": [
                    *pointer.history,
                    RulePackTransitionRecord(
                        from_version=old_active,
                        to_version=pack.version,
                        action="promote",
                        actor=token.signer_identity,
                        attestation_token_hash=token_hash,
                    ),
                ],
            }
        )
        committed = await self._rules.commit_pointer(new_ptr, expected_etag=pointer.etag or None)

        proposal = await self._rules.get_proposal(token.subject.proposal_id)
        if proposal is not None:
            await self._rules.update_proposal(
                proposal.model_copy(
                    update={"state": RulePackState.ACTIVE, "updated_at": datetime.now(UTC)}
                )
            )

        self._telemetry.metrics.increment(
            MetricNames.RULES_PROMOTIONS_TOTAL,
            tags={"pack_id": pack.pack_id},
        )
        return committed

    async def rollback_rule_pack(
        self,
        pack_id: str,
        *,
        reason: str,
        target_version: int | None = None,
        trigger_source: str = "manual_rollback",
        max_retries: int = 5,
    ) -> RulePackRollbackReceipt:
        """ZERO-AUTH <100ms atomic rule pack rollback bypassing the FIFO queue and all gates."""
        t0 = time.perf_counter()
        reverted_from: int | None = None
        restored_to: int | None = None
        restored_hash: str | None = None

        for attempt in range(max_retries):
            pointer = await self._rules.get_pointer(pack_id)
            if pointer is None:
                raise WattleWardError(f"Rule pack '{pack_id}' not found")

            reverted_from = pointer.active_version
            restored_to = (
                target_version if target_version is not None else pointer.previous_active_version
            )
            if restored_to is not None:
                target_pack = await self._rules.get_pack_version(pack_id, restored_to)
                if target_pack is None:
                    raise WattleWardError(
                        f"Cannot rollback '{pack_id}' to missing version v{restored_to}"
                    )
                restored_hash = target_pack.content_hash
            else:
                restored_hash = None

            states = dict(pointer.version_states)
            if reverted_from is not None:
                states[str(reverted_from)] = RulePackState.ROLLED_BACK
            if restored_to is not None:
                states[str(restored_to)] = RulePackState.ACTIVE

            updated_ptr = pointer.model_copy(
                update={
                    "active_version": restored_to,
                    "active_content_hash": restored_hash,
                    "previous_active_version": None,
                    "previous_active_content_hash": None,
                    "version_states": states,
                    "updated_at": datetime.now(UTC),
                    "updated_by": trigger_source,
                    "history": [
                        *pointer.history,
                        RulePackTransitionRecord(
                            from_version=reverted_from,
                            to_version=restored_to,
                            action="rollback",
                            actor=trigger_source,
                            reason=reason,
                        ),
                    ],
                }
            )
            try:
                await self._rules.commit_pointer(updated_ptr, expected_etag=pointer.etag or None)
                break
            except ConcurrencyConflictError:
                if attempt == max_retries - 1:
                    raise

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        within_slo = duration_ms < RULE_ROLLBACK_SLO_MS
        self._telemetry.metrics.increment(
            MetricNames.RULES_ROLLBACKS_TOTAL,
            tags={"pack_id": pack_id, "slo_met": str(within_slo).lower()},
        )
        return RulePackRollbackReceipt(
            pack_id=pack_id,
            reverted_from_version=reverted_from,
            restored_to_version=restored_to,
            restored_content_hash=restored_hash,
            reason=reason,
            trigger_source=trigger_source,
            duration_ms=duration_ms,
            within_slo=within_slo,
        )
