"""Synthetic offline tool inventory regression tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import Formation

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_tool_health import (
    ToolAvailability as Availability,
    ToolFunction,
    ToolHealthObservation,
    ToolHealthState as Health,
    ToolIdentity,
)

from backend.app.core.layer2_tool_capability import (
    ToolCapability as Capability,
    ToolCapabilityObservation,
    ToolCapabilityRequirements,
)

from backend.app.core.layer2_tool_observation import (
    ObservationSourceBinding,
    ObservationSourceKind,
    ToolObservationBundle,
)

from backend.app.core.layer2_tool_inventory import (
    MAX_TOOL_INVENTORY_RECORDS,
    ToolHealthInventory,
    ToolInventoryReference,
    ToolInventoryState as State,
    assess_tool_inventory,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

REQUIRED = (
    Capability.DEFAULT_DENY,
    Capability.PACKET_FILTERING,
)


def fixture(
    name="one",
    formation=Formation.PRIMARY,
    role="ACTIVE",
    function=ToolFunction.PACKET_FILTERING,
):
    identity = ToolIdentity(
        tool_id=f"tool-{name}",
        tool_name=f"synthetic-{name}",
        formation=formation,
        component_id=f"L2-{formation.value}-{role}",
        function=function,
    )

    source = ObservationSourceBinding(
        source_id=f"source-{name}",
        source_kind=ObservationSourceKind.SYNTHETIC_FIXTURE,
        identity=identity,
    )

    health = ToolHealthObservation(
        observation_id=f"health-{name}",
        identity=identity,
        availability=Availability.AVAILABLE,
        health=Health.HEALTHY,
        version_reference="version-001",
        capability_reference="capability-001",
        evidence_reference=f"health-evidence-{name}",
        observed_at=NOW,
        verification_state=Verification.VERIFIED,
        observation_revision=2,
    )

    capability = ToolCapabilityObservation(
        observation_id=f"capability-{name}",
        identity=identity,
        availability=Availability.AVAILABLE,
        declared_capabilities=REQUIRED,
        version_reference="version-001",
        capability_reference="capability-001",
        evidence_reference=f"capability-evidence-{name}",
        requirement_revision=2,
        observation_revision=2,
        observed_at=NOW,
        verification_state=Verification.VERIFIED,
    )

    bundle = ToolObservationBundle(
        source=source,
        health_observation=health,
        capability_observation=capability,
    )

    reference = ToolInventoryReference(
        source=source,
        requirements=ToolCapabilityRequirements(
            identity=identity,
            requirement_revision=2,
            required_capabilities=REQUIRED,
        ),
        expected_health_revision=2,
        expected_capability_revision=2,
        expected_version_reference="version-001",
        expected_capability_reference="capability-001",
        expected_health_evidence_reference=f"health-evidence-{name}",
        expected_capability_evidence_reference=f"capability-evidence-{name}",
    )

    return bundle, reference


def snapshot(observations=None, **changes):
    values = {
        "inventory_id": "inventory-001",
        "inventory_revision": 2,
        "collected_at": NOW,
        "observations": (
            (fixture()[0],)
            if observations is None
            else observations
        ),
    }

    values.update(changes)

    return ToolHealthInventory(**values)


def assess(record=None, references=None, **changes):
    if record is None:
        record = snapshot()

    if references is None:
        references = (fixture()[1],)

    values = {
        "expected_inventory_id": "inventory-001",
        "expected_inventory_revision": 2,
        "expected_references": references,
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    values.update(changes)

    return assess_tool_inventory(record, **values)


def denied(result):
    assert result.execution_authorized is False
    assert result.communication_authorized is False
    assert result.automatic_recovery_authorized is False
    assert result.live_health_verified is False
    assert result.live_capabilities_verified is False
    assert result.source_authenticated is False
    assert result.operational_readiness_verified is False

    for entry in result.entries:
        assert entry.execution_authorized is False


def alter(bundle, state):
    health = bundle.health_observation
    capability = bundle.capability_observation

    if state is State.DEGRADED_REFERENCE:
        health = replace(health, health=Health.DEGRADED)

    elif state is State.UNAVAILABLE_REFERENCE:
        health = replace(
            health,
            availability=Availability.UNAVAILABLE,
            health=Health.UNAVAILABLE,
        )

        capability = replace(
            capability,
            availability=Availability.UNAVAILABLE,
            declared_capabilities=(),
        )

    elif state is State.MISSING_REQUIRED_CAPABILITIES:
        capability = replace(
            capability,
            declared_capabilities=(),
        )

    elif state is State.INSUFFICIENT_EVIDENCE:
        health = replace(
            health,
            verification_state=Verification.UNVERIFIED,
        )

    elif state is State.STALE:
        health = replace(
            health,
            observation_revision=1,
        )

    elif state is State.CONFLICTING:
        health = replace(
            health,
            version_reference="unexpected-version",
        )

    elif state is State.REJECTED:
        health = replace(
            health,
            verification_state=Verification.REJECTED,
        )

    return replace(
        bundle,
        health_observation=health,
        capability_observation=capability,
    )


def test_current_inventory():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert result.expected_tools == 1
    assert result.observed_tools == 1
    assert result.healthy_reference_tools == ("tool-one",)
    assert result.missing_tools == ()
    assert result.unexpected_tools == ()

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("function", tuple(ToolFunction))
def test_all_formation_component_function_bindings(
    formation,
    role,
    function,
):
    bundle, reference = fixture(
        formation=formation,
        role=role,
        function=function,
    )

    result = assess(
        snapshot((bundle,)),
        (reference,),
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


def test_all_four_layer2_component_identities():
    pairs = [
        fixture(
            f"{formation.value}-{role}",
            formation=formation,
            role=role,
        )
        for formation in Formation
        for role in ("ACTIVE", "STANDBY")
    ]

    result = assess(
        snapshot(tuple(pair[0] for pair in pairs)),
        tuple(pair[1] for pair in pairs),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.expected_tools == 4
    assert len(result.healthy_reference_tools) == 4

    denied(result)


@pytest.mark.parametrize("state", tuple(State))
def test_individual_tool_assessment_state(state):
    bundle, reference = fixture()

    result = assess(
        snapshot((alter(bundle, state),)),
        (reference,),
    )

    assert result.state is state

    denied(result)


PRECEDENCE = (
    State.REJECTED,
    State.CONFLICTING,
    State.STALE,
    State.INSUFFICIENT_EVIDENCE,
    State.UNAVAILABLE_REFERENCE,
    State.MISSING_REQUIRED_CAPABILITIES,
    State.DEGRADED_REFERENCE,
    State.CURRENT_REFERENCE,
)


@pytest.mark.parametrize(
    "primary_state,secondary_state",
    tuple(product(State, repeat=2)),
)
def test_complete_two_formation_state_matrix(
    primary_state,
    secondary_state,
):
    primary, primary_ref = fixture("primary")

    secondary, secondary_ref = fixture(
        "secondary",
        formation=Formation.SECONDARY,
    )

    result = assess(
        snapshot((
            alter(primary, primary_state),
            alter(secondary, secondary_state),
        )),
        (primary_ref, secondary_ref),
    )

    expected = next(
        state for state in PRECEDENCE
        if state in (primary_state, secondary_state)
    )

    assert result.state is expected
    assert len(result.entries) == 2

    denied(result)


def test_degraded_health_remains_distinct():
    bundle, reference = fixture()

    result = assess(
        snapshot((alter(bundle, State.DEGRADED_REFERENCE),)),
        (reference,),
    )

    assert result.degraded_reference_tools == ("tool-one",)
    assert result.healthy_reference_tools == ()

    denied(result)


def test_unavailable_tool_remains_distinct():
    bundle, reference = fixture()

    result = assess(
        snapshot((alter(bundle, State.UNAVAILABLE_REFERENCE),)),
        (reference,),
    )

    assert result.unavailable_reference_tools == ("tool-one",)
    assert result.healthy_reference_tools == ()

    denied(result)


def test_missing_tool():
    result = assess(snapshot(()))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.missing_tools == ("tool-one",)

    denied(result)


def test_empty_expected_and_observed_inventory():
    result = assess(snapshot(()), ())

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.entries == ()

    denied(result)


def test_empty_expected_inventory_cannot_accept_observation():
    result = assess(snapshot(), ())

    assert result.state is State.CONFLICTING
    assert result.unexpected_tools == ("tool-one",)

    denied(result)


def test_missing_and_unexpected_tools():
    bundle, reference = fixture("other")

    result = assess(
        snapshot((bundle,)),
        (fixture()[1],),
    )

    assert result.state is State.CONFLICTING
    assert result.missing_tools == ("tool-one",)
    assert result.unexpected_tools == ("tool-other",)

    denied(result)


def test_duplicate_observed_tool_identity():
    bundle, reference = fixture()

    result = assess(
        snapshot((bundle, bundle)),
        (reference,),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_OBSERVED_TOOL_ID" in result.reason_codes
    assert result.entries == ()

    denied(result)


def test_duplicate_expected_tool_identity():
    bundle, reference = fixture()

    result = assess(
        snapshot((bundle,)),
        (reference, reference),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_EXPECTED_TOOL_ID" in result.reason_codes
    assert result.entries == ()

    denied(result)


def test_duplicate_source_across_distinct_tools():
    first, first_ref = fixture("first")
    second, second_ref = fixture("second")

    shared_source = replace(
        second.source,
        source_id=first.source.source_id,
    )

    second = replace(second, source=shared_source)
    second_ref = replace(second_ref, source=shared_source)

    result = assess(
        snapshot((first, second)),
        (first_ref, second_ref),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_OBSERVED_SOURCE_ID" in result.reason_codes
    assert "DUPLICATE_EXPECTED_SOURCE_ID" in result.reason_codes

    denied(result)


@pytest.mark.parametrize(
    "first_kind,second_kind",
    tuple(product(("health", "capability"), repeat=2)),
)
def test_cross_tool_duplicate_observation_identity(
    first_kind,
    second_kind,
):
    first, first_ref = fixture("first")
    second, second_ref = fixture("second")

    first_field = f"{first_kind}_observation"
    second_field = f"{second_kind}_observation"

    duplicate = replace(
        getattr(second, second_field),
        observation_id=getattr(
            first,
            first_field,
        ).observation_id,
    )

    second = replace(second, **{second_field: duplicate})

    result = assess(
        snapshot((first, second)),
        (first_ref, second_ref),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_OBSERVATION_ID" in result.reason_codes

    denied(result)


def test_source_reference_mismatch():
    bundle, reference = fixture()

    bundle = replace(
        bundle,
        source=replace(
            bundle.source,
            source_id="different-source",
        ),
    )

    result = assess(snapshot((bundle,)), (reference,))

    assert result.state is State.CONFLICTING
    assert "SOURCE_BINDING_MISMATCH:tool-one" in result.reason_codes

    denied(result)


def test_cross_formation_identity_mismatch():
    bundle, reference = fixture(
        formation=Formation.SECONDARY,
    )

    result = assess(
        snapshot((bundle,)),
        (fixture()[1],),
    )

    assert result.state is State.CONFLICTING

    denied(result)


def test_inventory_id_mismatch():
    result = assess(
        snapshot(inventory_id="different-inventory"),
    )

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize(
    "revision,expected",
    (
        (1, State.STALE),
        (2, State.CURRENT_REFERENCE),
        (3, State.CONFLICTING),
    ),
)
def test_inventory_revision(revision, expected):
    result = assess(
        snapshot(inventory_revision=revision),
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize(
    "health_revision,capability_revision,inventory_revision",
    tuple(product((1, 2, 3), repeat=3)),
)
def test_complete_revision_matrix(
    health_revision,
    capability_revision,
    inventory_revision,
):
    bundle, reference = fixture()

    bundle = replace(
        bundle,
        health_observation=replace(
            bundle.health_observation,
            observation_revision=health_revision,
        ),
        capability_observation=replace(
            bundle.capability_observation,
            observation_revision=capability_revision,
        ),
    )

    result = assess(
        snapshot(
            (bundle,),
            inventory_revision=inventory_revision,
        ),
        (reference,),
    )

    revisions = (
        health_revision,
        capability_revision,
        inventory_revision,
    )

    if 3 in revisions:
        expected = State.CONFLICTING

    elif 1 in revisions:
        expected = State.STALE

    else:
        expected = State.CURRENT_REFERENCE

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize(
    "health_state,capability_state",
    tuple(product(Verification, repeat=2)),
)
def test_verification_state_matrix(
    health_state,
    capability_state,
):
    bundle, reference = fixture()

    bundle = replace(
        bundle,
        health_observation=replace(
            bundle.health_observation,
            verification_state=health_state,
        ),
        capability_observation=replace(
            bundle.capability_observation,
            verification_state=capability_state,
        ),
    )

    result = assess(
        snapshot((bundle,)),
        (reference,),
    )

    states = (health_state, capability_state)

    if Verification.REJECTED in states:
        expected = State.REJECTED

    elif Verification.CONFLICTING in states:
        expected = State.CONFLICTING

    elif Verification.STALE in states:
        expected = State.STALE

    elif states == (
        Verification.VERIFIED,
        Verification.VERIFIED,
    ):
        expected = State.CURRENT_REFERENCE

    else:
        expected = State.INSUFFICIENT_EVIDENCE

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize(
    "seconds,expected",
    (
        (0, State.CURRENT_REFERENCE),
        (1, State.CURRENT_REFERENCE),
        (59, State.CURRENT_REFERENCE),
        (60, State.CURRENT_REFERENCE),
        (61, State.STALE),
        (120, State.STALE),
        (86400, State.STALE),
    ),
)
def test_inventory_freshness(seconds, expected):
    bundle, reference = fixture()
    timestamp = NOW-timedelta(seconds=seconds)

    bundle = replace(
        bundle,
        health_observation=replace(
            bundle.health_observation,
            observed_at=timestamp,
        ),
        capability_observation=replace(
            bundle.capability_observation,
            observed_at=timestamp,
        ),
    )

    result = assess(
        snapshot((bundle,), collected_at=timestamp),
        (reference,),
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("seconds", (1, 60, 86400))
def test_future_inventory_collection(seconds):
    result = assess(
        snapshot(collected_at=NOW+timedelta(seconds=seconds)),
    )

    assert result.state is State.REJECTED

    denied(result)


@pytest.mark.parametrize("field", (
    "health_observation",
    "capability_observation",
))
@pytest.mark.parametrize("seconds", (1, 60, 86400))
def test_observation_after_inventory_collection(field, seconds):
    bundle, reference = fixture()

    bundle = replace(
        bundle,
        **{
            field: replace(
                getattr(bundle, field),
                observed_at=NOW+timedelta(seconds=seconds),
            ),
        },
    )

    result = assess(snapshot((bundle,)), (reference,))

    assert result.state is State.REJECTED

    denied(result)


def test_collection_timestamp_precedes_child_observation():
    result = assess(
        snapshot(collected_at=NOW-timedelta(seconds=1)),
    )

    assert result.state is State.REJECTED

    denied(result)


def test_rejection_precedes_inventory_conflict():
    result = assess(
        snapshot(
            inventory_id="different-inventory",
            collected_at=NOW+timedelta(seconds=1),
        ),
    )

    assert result.state is State.REJECTED

    denied(result)


def test_conflict_precedes_staleness():
    result = assess(
        snapshot(
            inventory_id="different-inventory",
            inventory_revision=1,
        ),
    )

    assert result.state is State.CONFLICTING

    denied(result)


def test_staleness_precedes_missing_evidence():
    result = assess(
        snapshot((), inventory_revision=1),
    )

    assert result.state is State.STALE

    denied(result)


def test_canonical_entry_order():
    first, first_ref = fixture("first")
    second, second_ref = fixture("second")

    result1 = assess(
        snapshot((first, second)),
        (first_ref, second_ref),
    )

    result2 = assess(
        snapshot((second, first)),
        (second_ref, first_ref),
    )

    assert result1 == result2

    denied(result1)


INVALID_REFERENCES = (
    "", " ", "two words", "line\nbreak",
    "\x00", "é", "a"*257,
    None, True, 1, [], {},
)


@pytest.mark.parametrize("value", INVALID_REFERENCES)
def test_invalid_inventory_id(value):
    with pytest.raises((TypeError, ValueError)):
        snapshot(inventory_id=value)


@pytest.mark.parametrize("value", INVALID_REFERENCES)
def test_invalid_expected_inventory_id(value):
    with pytest.raises((TypeError, ValueError)):
        assess(expected_inventory_id=value)


@pytest.mark.parametrize("field", (
    "expected_version_reference",
    "expected_capability_reference",
    "expected_health_evidence_reference",
    "expected_capability_evidence_reference",
))
@pytest.mark.parametrize("value", INVALID_REFERENCES)
def test_invalid_expected_evidence_reference(field, value):
    with pytest.raises((TypeError, ValueError)):
        replace(fixture()[1], **{field: value})


INVALID_REVISIONS = (
    0, -1, True, False, 1.0,
    "2", None, 2**63, [], {},
)


@pytest.mark.parametrize("value", INVALID_REVISIONS)
def test_invalid_inventory_revision(value):
    with pytest.raises((TypeError, ValueError)):
        snapshot(inventory_revision=value)


@pytest.mark.parametrize("value", INVALID_REVISIONS)
def test_invalid_expected_inventory_revision(value):
    with pytest.raises((TypeError, ValueError)):
        assess(expected_inventory_revision=value)


@pytest.mark.parametrize("field", (
    "expected_health_revision",
    "expected_capability_revision",
))
@pytest.mark.parametrize("value", INVALID_REVISIONS)
def test_invalid_expected_tool_revision(field, value):
    with pytest.raises((TypeError, ValueError)):
        replace(fixture()[1], **{field: value})


@pytest.mark.parametrize("value", (1, 2**63-1))
def test_revision_boundaries(value):
    result = assess(
        snapshot(inventory_revision=value),
        expected_inventory_revision=value,
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("value", (
    [], {}, set(), frozenset(), "records", True, (None,),
))
def test_invalid_observation_collection(value):
    with pytest.raises(TypeError):
        snapshot(observations=value)


@pytest.mark.parametrize("value", (
    [], {}, set(), frozenset(), "records", True, (None,),
))
def test_invalid_expected_collection(value):
    with pytest.raises(TypeError):
        assess(references=value)


def test_observation_collection_size_limit():
    bundle, reference = fixture()

    with pytest.raises(ValueError):
        snapshot(
            (bundle,)*(MAX_TOOL_INVENTORY_RECORDS+1)
        )


def test_expected_collection_size_limit():
    bundle, reference = fixture()

    with pytest.raises(ValueError):
        assess(
            references=(
                (reference,)*(MAX_TOOL_INVENTORY_RECORDS+1)
            )
        )


@pytest.mark.parametrize("value", (
    None, True, {}, [], "invalid",
))
def test_invalid_inventory_object(value):
    with pytest.raises(TypeError):
        assess_tool_inventory(
            value,
            expected_inventory_id="inventory-001",
            expected_inventory_revision=2,
            expected_references=(fixture()[1],),
            evaluated_at=NOW,
            maximum_age=timedelta(seconds=60),
        )


@pytest.mark.parametrize("value", (
    None, True, 1, "timestamp", NOW.replace(tzinfo=None),
))
def test_invalid_timestamps(value):
    with pytest.raises((TypeError, ValueError)):
        snapshot(collected_at=value)

    with pytest.raises((TypeError, ValueError)):
        assess(evaluated_at=value)


@pytest.mark.parametrize("value", (
    timedelta(0), timedelta(seconds=-1),
    timedelta(days=2), None, True, "60",
))
def test_invalid_maximum_age(value):
    with pytest.raises((TypeError, ValueError)):
        assess(maximum_age=value)


def test_maximum_age_boundary():
    bundle, reference = fixture()
    timestamp = NOW-timedelta(days=1)

    bundle = replace(
        bundle,
        health_observation=replace(
            bundle.health_observation,
            observed_at=timestamp,
        ),
        capability_observation=replace(
            bundle.capability_observation,
            observed_at=timestamp,
        ),
    )

    result = assess(
        snapshot((bundle,), collected_at=timestamp),
        (reference,),
        maximum_age=timedelta(days=1),
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


def test_timezone_normalization():
    local = timezone(timedelta(hours=5, minutes=30))

    record = snapshot(
        collected_at=NOW.astimezone(local),
    )

    assert record.collected_at == NOW
    assert record.collected_at.tzinfo is timezone.utc

    denied(assess(record))


@pytest.mark.parametrize("value", (
    True, None, 0, 1, "False", [], {},
))
def test_authority_injection_rejected(value):
    with pytest.raises(ValueError):
        snapshot(execution_authorized=value)


def test_reference_identity_mismatch():
    first, reference = fixture("first")
    second, other = fixture("second")

    with pytest.raises(ValueError):
        replace(
            reference,
            requirements=other.requirements,
        )


def test_invalid_reference_source():
    with pytest.raises(TypeError):
        replace(fixture()[1], source=None)


def test_invalid_reference_requirements():
    with pytest.raises(TypeError):
        replace(fixture()[1], requirements=None)


def test_reference_is_immutable():
    reference = fixture()[1]

    with pytest.raises(FrozenInstanceError):
        reference.expected_health_revision = 3


def test_inventory_is_immutable():
    record = snapshot()

    with pytest.raises(FrozenInstanceError):
        record.inventory_revision = 3


def test_assessment_is_immutable():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


def test_entry_is_immutable():
    entry = assess().entries[0]

    with pytest.raises(FrozenInstanceError):
        entry.tool_id = "different-tool"


def test_current_inventory_does_not_grant_authority():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


def test_complete_inventory_can_still_be_unhealthy():
    bundle, reference = fixture()

    result = assess(
        snapshot((
            alter(bundle, State.UNAVAILABLE_REFERENCE),
        )),
        (reference,),
    )

    assert result.missing_tools == ()
    assert result.unexpected_tools == ()
    assert result.state is State.UNAVAILABLE_REFERENCE

    denied(result)
