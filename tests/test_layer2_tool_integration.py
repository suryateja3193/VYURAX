"""Major Step 5 offline integration and authority-boundary regression."""

import json

from dataclasses import replace
from datetime import datetime, timedelta
from enum import Enum
from itertools import product

import pytest

from backend.app.core.layer2_zones import Formation

from backend.app.core.layer2_tool_health import (
    ToolFunction,
)

from backend.app.core.layer2_tool_observation import (
    ObservationAdapterState as AdapterState,
    ObservationSourceKind as SourceKind,
    normalize_tool_observation,
)

from backend.app.core.layer2_tool_inventory import (
    ToolInventoryState as InventoryState,
)

from backend.app.core.layer2_tool_transition import (
    ToolTransitionState as TransitionState,
)

from test_layer2_tool_inventory import (
    NOW,
    fixture,
    snapshot,
    assess,
    alter,
)

from test_layer2_tool_transition import (
    LATER,
    advance,
    compare,
)


def primitive(value):
    if isinstance(value, Enum):
        return value.value

    if isinstance(value, datetime):
        return value.isoformat()

    if isinstance(value, tuple):
        return [primitive(item) for item in value]

    return value


def payload(bundle):
    identity = bundle.source.identity
    health = bundle.health_observation
    capability = bundle.capability_observation

    identity_fields = (
        "tool_id",
        "tool_name",
        "formation",
        "component_id",
        "function",
    )

    health_fields = (
        "observation_id",
        "availability",
        "health",
        "version_reference",
        "capability_reference",
        "evidence_reference",
        "observed_at",
        "verification_state",
        "observation_revision",
        "execution_authorized",
    )

    capability_fields = (
        "observation_id",
        "availability",
        "declared_capabilities",
        "version_reference",
        "capability_reference",
        "evidence_reference",
        "requirement_revision",
        "observation_revision",
        "observed_at",
        "verification_state",
        "execution_authorized",
    )

    return {
        "schema_version": 1,
        "source_id": bundle.source.source_id,
        "source_kind": bundle.source.source_kind.value,
        "identity": {
            field: primitive(getattr(identity, field))
            for field in identity_fields
        },
        "health": {
            field: primitive(getattr(health, field))
            for field in health_fields
        },
        "capability": {
            field: primitive(getattr(capability, field))
            for field in capability_fields
        },
        "execution_authorized": False,
    }


def normalize(bundle, data=None):
    if data is None:
        data = payload(bundle)

    return normalize_tool_observation(
        json.dumps(data).encode("utf-8"),
        expected_source=bundle.source,
    )


def no_authority(result):
    for field in (
        "execution_authorized",
        "communication_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "source_authenticated",
        "live_health_verified",
        "live_capabilities_verified",
        "operational_readiness_verified",
    ):
        if hasattr(result, field):
            assert getattr(result, field) is False


def normalized(bundle):
    result = normalize(bundle)

    assert result.state is AdapterState.NORMALIZED
    assert result.bundle == bundle

    no_authority(result)
    no_authority(result.bundle)

    return result.bundle


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("function", tuple(ToolFunction))
@pytest.mark.parametrize("source_kind", tuple(SourceKind))
def test_complete_identity_observation_inventory_pipeline(
    formation,
    role,
    function,
    source_kind,
):
    bundle, reference = fixture(
        formation=formation,
        role=role,
        function=function,
    )

    source = replace(
        bundle.source,
        source_kind=source_kind,
    )

    bundle = replace(bundle, source=source)
    reference = replace(reference, source=source)

    accepted = normalized(bundle)

    inventory = snapshot((accepted,))

    result = assess(
        inventory,
        (reference,),
    )

    assert result.state is InventoryState.CURRENT_REFERENCE

    transition = compare(
        inventory,
        inventory,
        (reference,),
        (reference,),
    )

    assert transition.state is (
        TransitionState.UNCHANGED_REFERENCE
    )

    no_authority(result)
    no_authority(transition)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("state", tuple(InventoryState))
def test_all_inventory_states_survive_json_normalization(
    formation,
    role,
    state,
):
    bundle, reference = fixture(
        formation=formation,
        role=role,
    )

    supplied = alter(bundle, state)
    accepted = normalized(supplied)

    result = assess(
        snapshot((accepted,)),
        (reference,),
    )

    assert result.state is state

    no_authority(result)


PRECEDENCE = (
    InventoryState.REJECTED,
    InventoryState.CONFLICTING,
    InventoryState.STALE,
    InventoryState.INSUFFICIENT_EVIDENCE,
    InventoryState.UNAVAILABLE_REFERENCE,
    InventoryState.MISSING_REQUIRED_CAPABILITIES,
    InventoryState.DEGRADED_REFERENCE,
    InventoryState.CURRENT_REFERENCE,
)


@pytest.mark.parametrize(
    "primary_state,secondary_state",
    tuple(product(InventoryState, repeat=2)),
)
def test_cross_formation_normalized_inventory_precedence(
    primary_state,
    secondary_state,
):
    primary, primary_ref = fixture("primary")

    secondary, secondary_ref = fixture(
        "secondary",
        formation=Formation.SECONDARY,
    )

    first = normalized(alter(primary, primary_state))
    second = normalized(alter(secondary, secondary_state))

    result = assess(
        snapshot((first, second)),
        (primary_ref, secondary_ref),
    )

    expected = next(
        state for state in PRECEDENCE
        if state in (primary_state, secondary_state)
    )

    assert result.state is expected

    no_authority(result)


FUNCTIONAL_STATES = (
    InventoryState.CURRENT_REFERENCE,
    InventoryState.DEGRADED_REFERENCE,
    InventoryState.UNAVAILABLE_REFERENCE,
)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize(
    "old_state,new_state",
    tuple(product(FUNCTIONAL_STATES, repeat=2)),
)
def test_end_to_end_functional_health_transitions(
    formation,
    role,
    old_state,
    new_state,
):
    bundle, reference = fixture(
        formation=formation,
        role=role,
    )

    old = normalized(alter(bundle, old_state))

    new, new_reference = advance(
        alter(bundle, new_state),
        reference,
    )

    new = normalized(new)

    result = compare(
        snapshot((old,)),
        snapshot(
            (new,),
            inventory_revision=3,
            collected_at=LATER,
        ),
        (reference,),
        (new_reference,),
    )

    old_rank = FUNCTIONAL_STATES.index(old_state)
    new_rank = FUNCTIONAL_STATES.index(new_state)

    if new_rank > old_rank:
        expected = TransitionState.DETERIORATION_DETECTED

    elif new_rank < old_rank:
        expected = TransitionState.IMPROVEMENT_DETECTED

    else:
        expected = TransitionState.ADVANCED_REFERENCE

    assert result.state is expected

    no_authority(result)


UNCERTAIN_STATES = (
    InventoryState.REJECTED,
    InventoryState.CONFLICTING,
    InventoryState.STALE,
    InventoryState.INSUFFICIENT_EVIDENCE,
)


@pytest.mark.parametrize(
    "previous_state,current_state",
    tuple(product(UNCERTAIN_STATES, repeat=2)),
)
def test_uncertain_evidence_cannot_establish_health_transition(
    previous_state,
    current_state,
):
    bundle, reference = fixture()

    old = normalized(alter(bundle, previous_state))
    new = normalized(alter(bundle, current_state))

    result = compare(
        snapshot((old,)),
        snapshot((new,)),
        (reference,),
        (reference,),
    )

    expected = next(
        state for state in UNCERTAIN_STATES
        if state in (previous_state, current_state)
    )

    assert result.state.value == expected.value
    assert result.changes == ()

    no_authority(result)


@pytest.mark.parametrize("section", (
    "root",
    "health",
    "capability",
))
@pytest.mark.parametrize("value", (
    True,
    None,
    0,
    1,
    "False",
    [],
    {},
))
def test_authority_injection_never_enters_inventory(section, value):
    bundle, reference = fixture()

    data = payload(bundle)

    target = data if section == "root" else data[section]
    target["execution_authorized"] = value

    result = normalize(bundle, data)

    assert result.state is AdapterState.REJECTED
    assert result.bundle is None

    no_authority(result)


@pytest.mark.parametrize("field", (
    "communication_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "source_authenticated",
    "live_health_verified",
    "operational_readiness_verified",
))
@pytest.mark.parametrize("section", (
    "root",
    "health",
    "capability",
))
def test_unrecognized_authority_fields_rejected(field, section):
    bundle, reference = fixture()

    data = payload(bundle)

    target = data if section == "root" else data[section]
    target[field] = True

    result = normalize(bundle, data)

    assert result.state is AdapterState.REJECTED
    assert result.bundle is None

    no_authority(result)


@pytest.mark.parametrize("depth", (33, 64, 128, 2000))
def test_excessive_json_depth_blocks_pipeline(depth):
    bundle, reference = fixture()

    result = normalize_tool_observation(
        b"["*depth+b"]"*depth,
        expected_source=bundle.source,
    )

    assert result.state is AdapterState.REJECTED
    assert result.bundle is None
    assert result.reason_codes == ("INVALID_JSON",)

    no_authority(result)


@pytest.mark.parametrize("seconds", (61, 120, 3600))
@pytest.mark.parametrize("field", (
    "health_observation",
    "capability_observation",
))
def test_stale_observation_remains_stale_after_normalization(
    seconds,
    field,
):
    bundle, reference = fixture()

    stale = replace(
        bundle,
        **{
            field: replace(
                getattr(bundle, field),
                observed_at=NOW-timedelta(seconds=seconds),
            ),
        },
    )

    result = assess(
        snapshot((normalized(stale),)),
        (reference,),
    )

    assert result.state is InventoryState.STALE

    no_authority(result)


@pytest.mark.parametrize("seconds", (1, 60, 3600))
@pytest.mark.parametrize("field", (
    "health_observation",
    "capability_observation",
))
def test_future_observation_remains_rejected(
    seconds,
    field,
):
    bundle, reference = fixture()

    future = replace(
        bundle,
        **{
            field: replace(
                getattr(bundle, field),
                observed_at=NOW+timedelta(seconds=seconds),
            ),
        },
    )

    result = assess(
        snapshot((normalized(future),)),
        (reference,),
    )

    assert result.state is InventoryState.REJECTED

    no_authority(result)


def test_complete_four_component_health_inventory():
    pairs = [
        fixture(
            f"{formation.value}-{role}",
            formation=formation,
            role=role,
        )
        for formation in Formation
        for role in ("ACTIVE", "STANDBY")
    ]

    observations = tuple(
        normalized(bundle)
        for bundle, reference in pairs
    )

    references = tuple(
        reference for bundle, reference in pairs
    )

    result = assess(
        snapshot(observations),
        references,
    )

    assert result.state is InventoryState.CURRENT_REFERENCE
    assert result.expected_tools == 4
    assert result.observed_tools == 4
    assert len(result.healthy_reference_tools) == 4

    no_authority(result)


def test_missing_expected_tool_is_not_successful_pipeline():
    first, first_ref = fixture("first")
    second, second_ref = fixture("second")

    result = assess(
        snapshot((normalized(first),)),
        (first_ref, second_ref),
    )

    assert result.state is InventoryState.INSUFFICIENT_EVIDENCE
    assert result.missing_tools == ("tool-second",)

    no_authority(result)


def test_duplicate_normalized_bundle_blocks_inventory():
    bundle, reference = fixture()

    accepted = normalized(bundle)

    result = assess(
        snapshot((accepted, accepted)),
        (reference,),
    )

    assert result.state is InventoryState.CONFLICTING
    assert result.entries == ()

    no_authority(result)


def test_cross_snapshot_reassignment_after_normalization():
    old, old_ref = fixture("old")
    new, new_ref = fixture("new")

    new_source = replace(
        new.source,
        source_id=old.source.source_id,
    )

    new = replace(new, source=new_source)
    new_ref = replace(new_ref, source=new_source)

    result = compare(
        snapshot((normalized(old),)),
        snapshot(
            (normalized(new),),
            inventory_revision=3,
            collected_at=LATER,
        ),
        (old_ref,),
        (new_ref,),
    )

    assert result.state is TransitionState.CONFLICTING
    assert result.changes == ()

    no_authority(result)


def test_mixed_cross_formation_health_changes():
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
        snapshot((
            normalized(first),
            normalized(old_second),
        )),
        snapshot(
            (
                normalized(new_first),
                normalized(new_second),
            ),
            inventory_revision=3,
            collected_at=LATER,
        ),
        (first_ref, second_ref),
        (new_first_ref, new_second_ref),
    )

    assert result.state is TransitionState.MIXED_CHANGE
    assert result.deteriorated_tools == ("tool-primary",)
    assert result.improved_tools == ("tool-secondary",)

    no_authority(result)


def test_default_deny_survives_current_health_reference():
    from backend.app.core.layer2_zones import (
        DEFAULT_DENY_MATRIX,
        ReferenceDecision,
    )

    bundle, reference = fixture()

    result = assess(
        snapshot((normalized(bundle),)),
        (reference,),
    )

    assert result.state is InventoryState.CURRENT_REFERENCE

    assert len(DEFAULT_DENY_MATRIX) == 144

    for entry in DEFAULT_DENY_MATRIX.values():
        decision = getattr(entry, "decision", entry)
        assert decision is ReferenceDecision.DENY

    no_authority(result)


def test_reported_improvement_never_authorizes_failover():
    bundle, reference = fixture()

    old = normalized(alter(
        bundle,
        InventoryState.UNAVAILABLE_REFERENCE,
    ))

    new, new_reference = advance(bundle, reference)

    result = compare(
        snapshot((old,)),
        snapshot(
            (normalized(new),),
            inventory_revision=3,
            collected_at=LATER,
        ),
        (reference,),
        (new_reference,),
    )

    assert result.state is TransitionState.IMPROVEMENT_DETECTED
    assert result.automatic_failover_authorized is False
    assert result.automatic_recovery_authorized is False

    no_authority(result)
