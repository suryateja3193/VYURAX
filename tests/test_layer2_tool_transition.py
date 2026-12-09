"""Offline security tool transition and degradation tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from itertools import product

import pytest

from backend.app.core.layer2_zones import Formation

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_tool_health import (
    ToolAvailability as Availability,
    ToolHealthState as Health,
)

from backend.app.core.layer2_tool_capability import (
    ToolCapability as Capability,
)

from backend.app.core.layer2_tool_inventory import (
    ToolInventoryState as InventoryState,
)

from backend.app.core.layer2_tool_transition import (
    ToolTransitionState as State,
    ToolChangeKind as Kind,
    assess_tool_transition,
)

from test_layer2_tool_inventory import (
    NOW,
    REQUIRED,
    fixture,
    snapshot,
    alter,
)


LATER = NOW+timedelta(seconds=1)

VALID_STATES = (
    InventoryState.CURRENT_REFERENCE,
    InventoryState.DEGRADED_REFERENCE,
    InventoryState.UNAVAILABLE_REFERENCE,
    InventoryState.MISSING_REQUIRED_CAPABILITIES,
)

UNCERTAIN_STATES = (
    InventoryState.INSUFFICIENT_EVIDENCE,
    InventoryState.STALE,
    InventoryState.CONFLICTING,
    InventoryState.REJECTED,
)


def advance(bundle, reference, target_state=None):
    if target_state is not None:
        bundle = alter(bundle, target_state)

    health = replace(
        bundle.health_observation,
        observation_revision=3,
        observed_at=LATER,
    )

    capability = replace(
        bundle.capability_observation,
        observation_revision=3,
        observed_at=LATER,
    )

    return (
        replace(
            bundle,
            health_observation=health,
            capability_observation=capability,
        ),
        replace(
            reference,
            expected_health_revision=3,
            expected_capability_revision=3,
        ),
    )


def compare(
    previous=None,
    current=None,
    previous_references=None,
    current_references=None,
    **changes,
):
    bundle, reference = fixture()

    if previous is None:
        previous = snapshot((bundle,))

    if current is None:
        current = previous

    if previous_references is None:
        previous_references = (reference,)

    if current_references is None:
        current_references = previous_references

    values = {
        "expected_inventory_id": "inventory-001",
        "expected_previous_revision": previous.inventory_revision,
        "expected_current_revision": current.inventory_revision,
        "previous_references": previous_references,
        "current_references": current_references,
        "evaluated_at": LATER,
        "maximum_age": timedelta(seconds=60),
    }

    values.update(changes)

    return assess_tool_transition(
        previous,
        current,
        **values,
    )


def compare_pair(old, new, old_ref, new_ref, **changes):
    return compare(
        snapshot((old,)),
        snapshot(
            (new,),
            inventory_revision=3,
            collected_at=LATER,
        ),
        (old_ref,),
        (new_ref,),
        **changes,
    )


def denied(result):
    assert result.execution_authorized is False
    assert result.communication_authorized is False
    assert result.automatic_recovery_authorized is False
    assert result.automatic_failover_authorized is False
    assert result.source_authenticated is False
    assert result.live_health_verified is False
    assert result.live_capabilities_verified is False
    assert result.operational_readiness_verified is False

    for change in result.changes:
        assert change.execution_authorized is False
        assert change.automatic_recovery_authorized is False


def test_unchanged_reference():
    result = compare()

    assert result.state is State.UNCHANGED_REFERENCE
    assert result.changes == ()

    denied(result)


def test_reference_advancement_without_semantic_change():
    old, ref = fixture()
    new, new_ref = advance(old, ref)

    result = compare_pair(old, new, ref, new_ref)

    assert result.state is State.ADVANCED_REFERENCE
    assert result.changes == ()

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize(
    "old_state,new_state",
    tuple(product(VALID_STATES[:3], repeat=2)),
)
def test_functional_health_transition_matrix(
    formation, role, old_state, new_state,
):
    original, ref = fixture(
        formation=formation,
        role=role,
    )

    old = alter(original, old_state)
    new, new_ref = advance(
        alter(original, new_state),
        ref,
    )

    result = compare_pair(old, new, ref, new_ref)

    ranking = {
        InventoryState.CURRENT_REFERENCE: 0,
        InventoryState.DEGRADED_REFERENCE: 1,
        InventoryState.UNAVAILABLE_REFERENCE: 2,
    }

    if ranking[new_state] > ranking[old_state]:
        expected = State.DETERIORATION_DETECTED

    elif ranking[new_state] < ranking[old_state]:
        expected = State.IMPROVEMENT_DETECTED

    else:
        expected = State.ADVANCED_REFERENCE

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize(
    "old_state,new_state",
    tuple(product(UNCERTAIN_STATES, repeat=2)),
)
def test_uncertain_inventory_transition_matrix(old_state, new_state):
    bundle, ref = fixture()

    old = alter(bundle, old_state)
    new = alter(bundle, new_state)

    # Keep original observation revisions to preserve deliberately
    # stale evidence instead of refreshing it during test setup.
    result = compare(
        snapshot((old,)),
        snapshot((new,)),
        (ref,),
        (ref,),
    )

    states = (old_state, new_state)

    if InventoryState.REJECTED in states:
        expected = State.REJECTED

    elif InventoryState.CONFLICTING in states:
        expected = State.CONFLICTING

    elif InventoryState.STALE in states:
        expected = State.STALE

    else:
        expected = State.INSUFFICIENT_EVIDENCE

    assert result.state is expected
    assert result.changes == ()

    denied(result)


@pytest.mark.parametrize("state", UNCERTAIN_STATES)
@pytest.mark.parametrize("side", ("previous", "current"))
def test_uncertain_side_blocks_transition(state, side):
    bundle, ref = fixture()
    altered = alter(bundle, state)

    old = altered if side == "previous" else bundle
    new = altered if side == "current" else bundle

    result = compare(
        snapshot((old,)),
        snapshot((new,)),
        (ref,),
        (ref,),
    )

    assert result.state.value == state.value
    assert result.changes == ()

    denied(result)


@pytest.mark.parametrize(
    "old_caps,new_caps,expected",
    (
        (REQUIRED, (), State.DETERIORATION_DETECTED),
        ((), REQUIRED, State.IMPROVEMENT_DETECTED),
        (
            REQUIRED,
            REQUIRED+(Capability.ZONE_ISOLATION,),
            State.IMPROVEMENT_DETECTED,
        ),
        (
            REQUIRED+(Capability.ZONE_ISOLATION,),
            REQUIRED,
            State.DETERIORATION_DETECTED,
        ),
        (
            (Capability.DEFAULT_DENY,),
            (Capability.PACKET_FILTERING,),
            State.MIXED_CHANGE,
        ),
    ),
)
def test_declared_capability_transition(old_caps, new_caps, expected):
    original, ref = fixture()

    old = replace(
        original,
        capability_observation=replace(
            original.capability_observation,
            declared_capabilities=old_caps,
        ),
    )

    new = replace(
        original,
        capability_observation=replace(
            original.capability_observation,
            declared_capabilities=new_caps,
        ),
    )

    new, new_ref = advance(new, ref)

    result = compare_pair(old, new, ref, new_ref)

    assert result.state is expected

    denied(result)


def test_health_deterioration_and_capability_gain():
    old, ref = fixture()

    new = alter(old, InventoryState.DEGRADED_REFERENCE)

    new = replace(
        new,
        capability_observation=replace(
            new.capability_observation,
            declared_capabilities=REQUIRED+(
                Capability.ZONE_ISOLATION,
            ),
        ),
    )

    new, new_ref = advance(new, ref)

    result = compare_pair(old, new, ref, new_ref)

    assert result.state is State.MIXED_CHANGE
    assert result.deteriorated_tools == ("tool-one",)
    assert result.improved_tools == ("tool-one",)

    denied(result)


def test_cross_formation_mixed_transition():
    first, first_ref = fixture("primary")

    second, second_ref = fixture(
        "secondary",
        formation=Formation.SECONDARY,
    )

    old_second = alter(
        second,
        InventoryState.DEGRADED_REFERENCE,
    )

    new_first, new_first_ref = advance(
        first,
        first_ref,
        InventoryState.DEGRADED_REFERENCE,
    )

    new_second, new_second_ref = advance(
        second,
        second_ref,
    )

    result = compare(
        snapshot((first, old_second)),
        snapshot(
            (new_first, new_second),
            inventory_revision=3,
            collected_at=LATER,
        ),
        (first_ref, second_ref),
        (new_first_ref, new_second_ref),
    )

    assert result.state is State.MIXED_CHANGE
    assert result.deteriorated_tools == ("tool-primary",)
    assert result.improved_tools == ("tool-secondary",)

    denied(result)


def test_added_tool_is_not_automatic_improvement():
    first, first_ref = fixture("first")
    second, second_ref = fixture("second")

    result = compare(
        snapshot((first,)),
        snapshot(
            (first, second),
            inventory_revision=3,
            collected_at=LATER,
        ),
        (first_ref,),
        (first_ref, second_ref),
    )

    assert result.state is State.REFERENCE_CHANGE
    assert result.changes[0].kind is Kind.ADDED
    assert result.improved_tools == ()

    denied(result)


def test_removed_tool_is_not_automatic_deterioration():
    first, first_ref = fixture("first")
    second, second_ref = fixture("second")

    result = compare(
        snapshot((first, second)),
        snapshot(
            (first,),
            inventory_revision=3,
            collected_at=LATER,
        ),
        (first_ref, second_ref),
        (first_ref,),
    )

    assert result.state is State.REFERENCE_CHANGE
    assert result.changes[0].kind is Kind.REMOVED
    assert result.deteriorated_tools == ()

    denied(result)


def test_missing_expected_tool_is_not_accepted_removal():
    first, first_ref = fixture("first")
    second, second_ref = fixture("second")

    result = compare(
        snapshot((first, second)),
        snapshot(
            (first,),
            inventory_revision=3,
            collected_at=LATER,
        ),
        (first_ref, second_ref),
        (first_ref, second_ref),
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.changes == ()

    denied(result)


def test_empty_current_inventory_cannot_establish_total_removal():
    result = compare(
        current=snapshot(
            (),
            inventory_revision=3,
            collected_at=LATER,
        ),
        current_references=(),
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


def test_inventory_revision_regression():
    result = compare(
        current=snapshot(inventory_revision=1),
    )

    assert result.state is State.CONFLICTING
    assert "INVENTORY_REVISION_REGRESSION" in result.reason_codes

    denied(result)


def test_inventory_advance_requires_later_collection():
    result = compare(
        current=snapshot(inventory_revision=3),
    )

    assert result.state is State.CONFLICTING

    denied(result)


def test_timestamp_refresh_requires_inventory_revision():
    result = compare(
        current=snapshot(collected_at=LATER),
    )

    assert result.state is State.CONFLICTING

    denied(result)


def test_inventory_timestamp_regression():
    bundle, ref = fixture()

    result = compare(
        snapshot((bundle,), collected_at=LATER),
        snapshot((bundle,), inventory_revision=3),
        (ref,),
        (ref,),
    )

    assert result.state is State.CONFLICTING
    assert "INVENTORY_TIMESTAMP_REGRESSION" in result.reason_codes

    denied(result)


@pytest.mark.parametrize(
    "field",
    ("health_observation", "capability_observation"),
)
def test_observation_revision_regression(field):
    old, ref = fixture()

    new = replace(
        old,
        **{
            field: replace(
                getattr(old, field),
                observation_revision=1,
            ),
        },
    )

    expected_field = (
        "expected_health_revision"
        if field == "health_observation"
        else "expected_capability_revision"
    )

    new_ref = replace(
        ref,
        **{expected_field: 1},
    )

    result = compare_pair(old, new, ref, new_ref)

    assert result.state is State.CONFLICTING
    assert result.changes == ()

    denied(result)


@pytest.mark.parametrize(
    "field",
    ("health_observation", "capability_observation"),
)
def test_observation_timestamp_regression(field):
    old, ref = fixture()
    new, new_ref = advance(old, ref)

    new = replace(
        new,
        **{
            field: replace(
                getattr(new, field),
                observed_at=NOW-timedelta(seconds=1),
            ),
        },
    )

    result = compare_pair(old, new, ref, new_ref)

    assert result.state is State.CONFLICTING

    denied(result)


def test_health_change_requires_observation_revision():
    old, ref = fixture()
    new = alter(old, InventoryState.DEGRADED_REFERENCE)

    result = compare_pair(old, new, ref, ref)

    assert result.state is State.CONFLICTING

    assert (
        "HEALTH_CHANGE_WITHOUT_REVISION:tool-one"
        in result.reason_codes
    )

    denied(result)


def test_capability_change_requires_observation_revision():
    old, ref = fixture()

    new = replace(
        old,
        capability_observation=replace(
            old.capability_observation,
            declared_capabilities=(),
        ),
    )

    result = compare_pair(old, new, ref, ref)

    assert result.state is State.CONFLICTING

    assert (
        "CAPABILITY_CHANGE_WITHOUT_REVISION:tool-one"
        in result.reason_codes
    )

    denied(result)


def test_requirements_change_requires_revision():
    old, ref = fixture()
    new, new_ref = advance(old, ref)

    new_ref = replace(
        new_ref,
        requirements=replace(
            new_ref.requirements,
            required_capabilities=(Capability.DEFAULT_DENY,),
        ),
    )

    result = compare_pair(old, new, ref, new_ref)

    assert result.state is State.CONFLICTING

    denied(result)


def test_requirement_revision_regression():
    old, ref = fixture()
    new, new_ref = advance(old, ref)

    new = replace(
        new,
        capability_observation=replace(
            new.capability_observation,
            requirement_revision=1,
        ),
    )

    new_ref = replace(
        new_ref,
        requirements=replace(
            new_ref.requirements,
            requirement_revision=1,
        ),
    )

    result = compare_pair(old, new, ref, new_ref)

    assert result.state is State.CONFLICTING

    denied(result)


def test_valid_requirement_change():
    old, ref = fixture()
    new, new_ref = advance(old, ref)

    new = replace(
        new,
        capability_observation=replace(
            new.capability_observation,
            requirement_revision=3,
        ),
    )

    new_ref = replace(
        new_ref,
        requirements=replace(
            new_ref.requirements,
            requirement_revision=3,
            required_capabilities=(Capability.DEFAULT_DENY,),
        ),
    )

    result = compare_pair(old, new, ref, new_ref)

    assert result.state is State.REFERENCE_CHANGE
    assert result.changes[0].requirements_changed is True

    denied(result)


def test_source_id_reassignment():
    old, old_ref = fixture("old")
    new, new_ref = fixture("new")

    new_source = replace(
        new.source,
        source_id=old.source.source_id,
    )

    new = replace(new, source=new_source)
    new_ref = replace(new_ref, source=new_source)

    result = compare_pair(old, new, old_ref, new_ref)

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize(
    "old_kind,new_kind",
    tuple(product(("health", "capability"), repeat=2)),
)
def test_observation_identity_reassignment(old_kind, new_kind):
    old, old_ref = fixture("old")
    new, new_ref = fixture("new")

    new_field = f"{new_kind}_observation"
    old_field = f"{old_kind}_observation"

    new = replace(
        new,
        **{
            new_field: replace(
                getattr(new, new_field),
                observation_id=getattr(
                    old, old_field
                ).observation_id,
            ),
        },
    )

    result = compare_pair(old, new, old_ref, new_ref)

    assert result.state is State.CONFLICTING

    denied(result)


def test_cross_formation_binding_change_rejected():
    old, old_ref = fixture()

    new, new_ref = fixture(
        formation=Formation.SECONDARY,
    )

    new, new_ref = advance(new, new_ref)

    result = compare_pair(old, new, old_ref, new_ref)

    assert result.state is State.CONFLICTING

    denied(result)


def test_duplicate_tool_identity_blocks_transition():
    bundle, ref = fixture()

    result = compare(
        current=snapshot((bundle, bundle)),
        current_references=(ref,),
    )

    assert result.state is State.CONFLICTING

    denied(result)


def test_future_collection_rejected():
    result = compare(
        current=snapshot(
            inventory_revision=3,
            collected_at=LATER+timedelta(seconds=1),
        ),
    )

    assert result.state is State.REJECTED

    denied(result)


def test_stale_previous_inventory_not_upgraded():
    old, ref = fixture()

    new, new_ref = advance(old, ref)

    result = compare_pair(
        old,
        new,
        ref,
        new_ref,
        maximum_age=timedelta(milliseconds=500),
    )

    assert result.state is State.STALE
    assert result.changes == ()

    denied(result)


def test_deterministic_ordering():
    first, first_ref = fixture("first")
    second, second_ref = fixture("second")

    first_new, first_new_ref = advance(
        first,
        first_ref,
        InventoryState.DEGRADED_REFERENCE,
    )

    second_new, second_new_ref = advance(
        second,
        second_ref,
        InventoryState.UNAVAILABLE_REFERENCE,
    )

    def assess_order(old, new, old_refs, new_refs):
        return compare(
            snapshot(old),
            snapshot(
                new,
                inventory_revision=3,
                collected_at=LATER,
            ),
            old_refs,
            new_refs,
        )

    result1 = assess_order(
        (first, second),
        (first_new, second_new),
        (first_ref, second_ref),
        (first_new_ref, second_new_ref),
    )

    result2 = assess_order(
        (second, first),
        (second_new, first_new),
        (second_ref, first_ref),
        (second_new_ref, first_new_ref),
    )

    assert result1 == result2

    denied(result1)


@pytest.mark.parametrize("value", (
    None, True, [], {}, "invalid", 1,
))
@pytest.mark.parametrize("side", ("previous", "current"))
def test_invalid_snapshot_type(value, side):
    bundle, ref = fixture()
    valid = snapshot()

    previous = value if side == "previous" else valid
    current = value if side == "current" else valid

    with pytest.raises(TypeError):
        assess_tool_transition(
            previous,
            current,
            expected_inventory_id="inventory-001",
            expected_previous_revision=2,
            expected_current_revision=2,
            previous_references=(ref,),
            current_references=(ref,),
            evaluated_at=LATER,
            maximum_age=timedelta(seconds=60),
        )


def test_immutable_transition_assessment():
    result = compare()

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


def test_immutable_tool_change():
    old, ref = fixture()

    new, new_ref = advance(
        old,
        ref,
        InventoryState.DEGRADED_REFERENCE,
    )

    change = compare_pair(
        old, new, ref, new_ref
    ).changes[0]

    with pytest.raises(FrozenInstanceError):
        change.kind = Kind.IMPROVED


def test_improvement_does_not_authorize_recovery():
    bundle, ref = fixture()

    old = alter(
        bundle,
        InventoryState.UNAVAILABLE_REFERENCE,
    )

    new, new_ref = advance(bundle, ref)

    result = compare_pair(old, new, ref, new_ref)

    assert result.state is State.IMPROVEMENT_DETECTED
    assert result.current_inventory_state is (
        InventoryState.CURRENT_REFERENCE
    )

    denied(result)
