"""Reusable contract test suite for flat-storage RuleSetProvider adapters."""

from __future__ import annotations

import pytest
from wattle_ward_core.domain.enums import FactType, RuleActionType, RulePackState
from wattle_ward_core.domain.errors import ConcurrencyConflictError
from wattle_ward_core.domain.rules import (
    FieldPredicate,
    PredicateGroup,
    RuleAction,
    RulePackManifest,
    RulePackPointer,
    RulePackProposal,
    RuleWhen,
    SymbolicRule,
)
from wattle_ward_core.ports.rules import RuleSetProvider


class RuleSetProviderContractSuite:
    """Subclass and provide a `rule_set_provider` fixture implementing RuleSetProvider."""

    async def test_versioned_packs_proposals_and_atomic_pointer_swaps(
        self, rule_set_provider: RuleSetProvider
    ) -> None:
        assert rule_set_provider.provider_id

        v1 = RulePackManifest(
            pack_id="core-test",
            version=1,
            rules=[
                SymbolicRule(
                    rule_id="r1",
                    when=RuleWhen(
                        fact_types=[FactType.DEPLOYMENT_OBSERVED],
                        predicates=PredicateGroup(
                            all=[
                                FieldPredicate(
                                    field="fact.payload.rollout_state", op="eq", value="prod_100"
                                )
                            ]
                        ),
                    ),
                    then=[
                        RuleAction(
                            action=RuleActionType.DISPATCH_WORKFLOW,
                            workflow="re_score",
                        )
                    ],
                )
            ],
        ).with_computed_hash()

        saved_v1 = await rule_set_provider.save_pack_version(v1)
        assert saved_v1.content_hash == v1.content_hash
        # Idempotent re-save of same hash succeeds
        assert (await rule_set_provider.save_pack_version(v1)).content_hash == v1.content_hash
        # Different content under same immutable version raises ConcurrencyConflictError
        v1_conflict = v1.model_copy(update={"rules": []}).with_computed_hash()
        with pytest.raises(ConcurrencyConflictError):
            await rule_set_provider.save_pack_version(v1_conflict)

        loaded_v1 = await rule_set_provider.get_pack_version("core-test", 1)
        assert loaded_v1 is not None
        assert loaded_v1.content_hash == v1.content_hash
        assert await rule_set_provider.get_pack_version("core-test", 99) is None
        assert await rule_set_provider.get_pointer("missing-pack") is None
        assert await rule_set_provider.get_proposal("missing-prop") is None

        prop = RulePackProposal(
            pack_id="core-test",
            version=1,
            content_hash=v1.content_hash,
            proposed_by="sec-eng@acme.io",
            manifest=v1,
        )
        await rule_set_provider.save_proposal(prop)
        loaded_prop = await rule_set_provider.get_proposal(prop.proposal_id)
        assert loaded_prop is not None and loaded_prop.state == RulePackState.PROPOSED

        updated_prop = prop.model_copy(update={"state": RulePackState.SHADOW})
        await rule_set_provider.update_proposal(updated_prop)
        filtered = await rule_set_provider.list_proposals(
            pack_id="core-test", state=RulePackState.SHADOW
        )
        assert [p.proposal_id for p in filtered] == [prop.proposal_id]
        assert await rule_set_provider.list_proposals(pack_id="other-pack") == []

        ptr = RulePackPointer(
            pack_id="core-test",
            active_version=1,
            active_content_hash=v1.content_hash,
            shadow_version=1,
            shadow_content_hash=v1.content_hash,
            latest_version=1,
            version_states={"1": RulePackState.ACTIVE},
        )
        committed = await rule_set_provider.commit_pointer(ptr, expected_etag=None)
        assert committed.etag

        # Creating again with expected_etag=None raises ConcurrencyConflictError
        with pytest.raises(ConcurrencyConflictError):
            await rule_set_provider.commit_pointer(committed, expected_etag=None)

        # Optimistic concurrency conflict on stale etag
        with pytest.raises(ConcurrencyConflictError):
            await rule_set_provider.commit_pointer(committed, expected_etag="stale-etag")

        active = await rule_set_provider.get_active_packs()
        assert [p.pack_id for p in active] == ["core-test"]
        shadow = await rule_set_provider.get_shadow_packs()
        assert [p.pack_id for p in shadow] == ["core-test"]
        assert len(await rule_set_provider.list_packs()) >= 1
