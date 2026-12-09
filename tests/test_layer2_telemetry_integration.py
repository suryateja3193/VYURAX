"""Final offline Layer 2 telemetry integration acceptance."""

import json

from dataclasses import replace
from datetime import timedelta
from itertools import product

import pytest

from backend.app.core.layer2_zones import (
    Formation,
    SECURITY_ZONES,
    DEFAULT_DENY_MATRIX,
    ReferenceDecision,
    component_matches_zone,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_telemetry import (
    TelemetrySourceKind as SourceKind,
)

from backend.app.core.layer2_telemetry_correlation import (
    TelemetryCorrelationState as CorrelationState,
    correlate_telemetry,
)

from backend.app.core.layer2_telemetry_inventory import (
    TelemetryInventoryState as InventoryState,
    assess_telemetry_inventory,
)

from backend.app.core.layer2_telemetry_continuity import (
    TelemetryContinuityState as ContinuityState,
    TelemetryAnomalyKind as AnomalyKind,
)

from test_layer2_telemetry import NOW
from test_layer2_telemetry_ingestion import encoded
from test_layer2_telemetry_inventory import pair, inventory

from test_layer2_telemetry_continuity import (
    EARLIER,
    build,
    assess as assess_history,
)


MAXIMUM_AGE = timedelta(seconds=60)


def inventory_result(bundle):
    snapshot, reference = bundle

    return assess_telemetry_inventory(
        snapshot,
        reference=reference,
        evaluated_at=NOW,
        maximum_age=MAXIMUM_AGE,
    )


def denied(result):
    for field in (
        "execution_authorized",
        "communication_authorized",
        "collection_authorized",
        "persistence_authorized",
        "source_authenticated",
        "live_telemetry_verified",
        "live_inventory_verified",
        "live_resource_ownership_verified",
        "durable_replay_protection_established",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "threat_confirmed",
    ):
        if hasattr(result, field):
            assert getattr(result, field) is False

    assert result.execution_authorized is False
    assert result.communication_authorized is False


def inventory_from_pairs(pairs, revision=2, collected_at=NOW):
    snapshot, reference = inventory()

    return (
        replace(
            snapshot,
            inventory_revision=revision,
            collected_at=collected_at,
            observations=tuple(item[0] for item in pairs),
        ),
        replace(
            reference,
            inventory_revision=revision,
            references=tuple(item[1] for item in pairs),
        ),
    )


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
@pytest.mark.parametrize("kind", tuple(SourceKind))
def test_complete_telemetry_pipeline(formation, role, zone, kind):
    options = {
        "formation": formation,
        "role": role,
        "zone": zone,
        "kind": kind,
    }

    observation, expected = pair(1, **options)

    correlated = correlate_telemetry(
        observation.payload,
        reference=expected,
        topology=observation.topology,
        membership=observation.membership,
        evaluated_at=NOW,
        maximum_age=MAXIMUM_AGE,
    )

    assert correlated.state is CorrelationState.CURRENT_REFERENCE
    assert correlated.membership is not None
    assert correlated.topology is not None
    assert correlated.membership.state.value == "CURRENT_REFERENCE"
    assert correlated.topology.state.value == "CURRENT_REFERENCE"

    event = correlated.ingestion.normalization.event

    assert event is not None
    assert event.event_id == expected.telemetry_reference.event_id
    assert event.source == expected.telemetry_reference.source
    assert event.evidence_reference == (
        expected.telemetry_reference.expected_evidence_reference
    )

    assert component_matches_zone(
        f"L2-{formation.value}-{role}",
        f"L2-{formation.value}-Z{zone:02d}",
    )

    assessed = inventory_result(
        inventory_from_pairs(((observation, expected),))
    )

    assert assessed.state is InventoryState.CURRENT_REFERENCE
    assert assessed.consistent_records == 1
    assert assessed.item_assessments[0].result == correlated

    previous = build(
        (1, 2),
        collected_at=EARLIER,
        **options,
    )

    current = build((2, 3), revision=3, **options)

    continuity = assess_history(previous, current)

    assert continuity.state is ContinuityState.ADVANCED_REFERENCE
    assert continuity.new_event_ids == ("event-3",)
    assert continuity.repeated_event_ids == ("event-2",)
    assert continuity.absent_event_ids == ("event-1",)
    assert continuity.anomalies == ()

    for result in (correlated, assessed, continuity):
        denied(result)

    assert event.execution_authorized is False

    for field in (
        "source_authenticated",
        "live_telemetry_verified",
    ):
        if hasattr(event, field):
            assert getattr(event, field) is False


ZONE_IDS = tuple(sorted(SECURITY_ZONES))


@pytest.mark.parametrize(
    "source_zone,destination_zone",
    tuple(product(ZONE_IDS, repeat=2)),
)
def test_telemetry_does_not_override_default_deny(
    source_zone, destination_zone,
):
    result = assess_history()

    assert result.state is ContinuityState.ADVANCED_REFERENCE

    entry = DEFAULT_DENY_MATRIX[(source_zone, destination_zone)]

    assert getattr(entry, "decision", entry) is ReferenceDecision.DENY

    denied(result)

    assert result.previous_inventory.communication_authorized is False
    assert result.current_inventory.execution_authorized is False


@pytest.mark.parametrize(
    "event_state,topology_state,membership_state",
    tuple(product(Verification, repeat=3)),
)
def test_cross_module_evidence_precedence(
    event_state, topology_state, membership_state,
):
    observation, expected = pair(
        1,
        verification=event_state,
    )

    observation = replace(
        observation,
        topology=replace(
            observation.topology,
            verification_state=topology_state,
        ),
        membership=replace(
            observation.membership,
            verification_state=membership_state,
        ),
    )

    result = inventory_result(
        inventory_from_pairs(((observation, expected),))
    )

    supplied = (
        event_state,
        topology_state,
        membership_state,
    )

    if Verification.REJECTED in supplied:
        required = InventoryState.REJECTED
    elif Verification.CONFLICTING in supplied:
        required = InventoryState.CONFLICTING
    elif Verification.STALE in supplied:
        required = InventoryState.STALE
    elif any(
        item is not Verification.VERIFIED
        for item in supplied
    ):
        required = InventoryState.INSUFFICIENT_EVIDENCE
    else:
        required = InventoryState.CURRENT_REFERENCE

    assert result.state is required
    assert len(result.item_assessments) == 1
    assert result.item_assessments[0].result.state.value == required.value

    denied(result)
    denied(result.item_assessments[0].result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
@pytest.mark.parametrize("missing", ("topology", "membership"))
def test_missing_resource_evidence_blocks_complete_pipeline(
    formation, role, zone, missing,
):
    observation, expected = pair(
        1,
        formation=formation,
        role=role,
        zone=zone,
    )

    observation = replace(
        observation,
        **{missing: None},
    )

    result = inventory_result(
        inventory_from_pairs(((observation, expected),))
    )

    assert result.state is InventoryState.INSUFFICIENT_EVIDENCE
    assert result.consistent_records == 0

    denied(result)


@pytest.mark.parametrize("side", ("previous", "current"))
@pytest.mark.parametrize("raw", (
    b"",
    b"{",
    b"[]",
    b"\xff",
    b'{"x":1,"x":2}',
    b"["*33+b"]"*33,
))
def test_malformed_evidence_propagates_to_continuity(side, raw):
    previous = build((1,), collected_at=EARLIER)
    current = build((2,), revision=3)

    snapshot, reference = (
        previous if side == "previous" else current
    )

    replacement = (
        replace(
            snapshot,
            observations=(
                replace(snapshot.observations[0], payload=raw),
            ),
        ),
        reference,
    )

    result = assess_history(
        replacement if side == "previous" else previous,
        replacement if side == "current" else current,
    )

    assert result.state is ContinuityState.REJECTED
    assert result.anomalies == ()
    assert result.new_event_ids == ()

    denied(result)


@pytest.mark.parametrize(
    "previous_state,current_state",
    tuple(product(Verification, repeat=2)),
)
def test_two_inventory_evidence_precedence(
    previous_state, current_state,
):
    previous = build(
        (1, 2),
        collected_at=EARLIER,
        verification=previous_state,
    )

    current = build(
        (2, 3),
        revision=3,
        verification=current_state,
    )

    result = assess_history(previous, current)

    states = (previous_state, current_state)

    if Verification.REJECTED in states:
        required = ContinuityState.REJECTED
    elif Verification.CONFLICTING in states:
        required = ContinuityState.CONFLICTING
    elif Verification.STALE in states:
        required = ContinuityState.STALE
    elif any(
        state is not Verification.VERIFIED
        for state in states
    ):
        required = ContinuityState.INSUFFICIENT_EVIDENCE
    else:
        required = ContinuityState.ADVANCED_REFERENCE

    assert result.state is required

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
@pytest.mark.parametrize("gap", (1, 10, 100))
def test_sequence_anomalies_never_authorize_response(
    formation, zone, gap,
):
    previous = build(
        (1,),
        collected_at=EARLIER,
        formation=formation,
        zone=zone,
    )

    current = build(
        (gap+2,),
        revision=3,
        formation=formation,
        zone=zone,
    )

    result = assess_history(previous, current)

    assert result.state is ContinuityState.ANOMALY_DETECTED
    assert len(result.anomalies) == 1

    anomaly = result.anomalies[0]

    assert anomaly.kind is AnomalyKind.SEQUENCE_GAP
    assert anomaly.previous_sequence == 1
    assert anomaly.current_sequence == gap+2
    assert anomaly.threat_confirmed is False
    assert anomaly.execution_authorized is False

    denied(result)


@pytest.mark.parametrize("side", ("previous", "current"))
@pytest.mark.parametrize("duplicate", ("observation", "reference"))
def test_ambiguous_inventory_never_establishes_continuity(
    side, duplicate,
):
    previous = build((1,), collected_at=EARLIER)
    current = build((2,), revision=3)

    snapshot, reference = (
        previous if side == "previous" else current
    )

    if duplicate == "observation":
        snapshot = replace(
            snapshot,
            observations=snapshot.observations*2,
        )
    else:
        reference = replace(
            reference,
            references=reference.references*2,
        )

    replacement = snapshot, reference

    result = assess_history(
        replacement if side == "previous" else previous,
        replacement if side == "current" else current,
    )

    assert result.state is ContinuityState.CONFLICTING
    assert result.anomalies == ()

    denied(result)


def test_mixed_formation_inventory_integration():
    pairs = tuple(
        pair(index, formation, role, zone, kind)
        for index, (formation, role, zone, kind) in enumerate(
            product(
                Formation,
                ("ACTIVE", "STANDBY"),
                range(1, 7),
                SourceKind,
            ),
            1,
        )
    )

    snapshot, reference = inventory_from_pairs(pairs)

    result = inventory_result((snapshot, reference))

    assert result.state is InventoryState.CURRENT_REFERENCE
    assert result.consistent_records == len(pairs)
    assert result.expected_records == len(pairs)
    assert len(result.item_assessments) == len(pairs)

    reverse = inventory_result((
        replace(
            snapshot,
            observations=tuple(reversed(snapshot.observations)),
        ),
        replace(
            reference,
            references=tuple(reversed(reference.references)),
        ),
    ))

    assert result == reverse

    denied(result)


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "communication_authorized",
    "collection_authorized",
    "persistence_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "threat_confirmed",
))
def test_continuity_authority_cannot_be_mutated(field):
    result = assess_history()

    assert getattr(result, field) is False

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


@pytest.mark.parametrize("revision", (1, 2, 3))
def test_inventory_revision_does_not_grant_authority(revision):
    snapshot, reference = inventory()

    result = inventory_result((
        replace(snapshot, inventory_revision=revision),
        reference,
    ))

    required = {
        1: InventoryState.STALE,
        2: InventoryState.CURRENT_REFERENCE,
        3: InventoryState.CONFLICTING,
    }[revision]

    assert result.state is required

    denied(result)


def test_full_pipeline_does_not_claim_live_or_durable_security():
    result = assess_history()

    assert result.state is ContinuityState.ADVANCED_REFERENCE
    assert result.source_authenticated is False
    assert result.live_telemetry_verified is False
    assert result.live_inventory_verified is False
    assert result.durable_replay_protection_established is False

    denied(result)

    for assessment in (
        result.previous_inventory,
        result.current_inventory,
    ):
        denied(assessment)

        for item in assessment.item_assessments:
            denied(item.result)


def test_independent_reference_mismatch_survives_pipeline():
    snapshot, reference = inventory()
    observation = snapshot.observations[0]

    data = json.loads(observation.payload)
    data["evidence_reference"] = "contradictory-evidence"

    snapshot = replace(
        snapshot,
        observations=(
            replace(observation, payload=encoded(data)),
        ),
    )

    result = inventory_result((snapshot, reference))

    assert result.state is InventoryState.CONFLICTING
    assert result.consistent_records == 0

    denied(result)
