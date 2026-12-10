"""Permanent offline multi-event defensive regression."""

import json

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import permutations

import pytest

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_threat_correlation import (
    CORRELATION_SCHEMA_VERSION,
    MAX_CORRELATION_EVENTS,
    MAX_CORRELATION_REVISION,
    MAX_CORRELATION_WINDOW,
    ThreatCorrelationState as State,
    ThreatCorrelationEvidence,
    ThreatCorrelationReference,
    assess_threat_correlation,
)

from test_layer2_access_policy import NOW, AGE

from test_layer2_threat_lateral import fixture as lateral_fixture

from test_layer2_threat_evidence import serialize_fixture_event


def event_pair(index=1, destination_zone=2):
    """Use the accepted corrected fixture and distinct event IDs."""

    evidence, reference = lateral_fixture(
        destination_zone=destination_zone,
    )

    network = evidence.network_evidence
    network_reference = reference.network_reference

    threat = network.threat

    event = replace(
        threat.telemetry,
        event_id=f"event-{index}",
    )

    telemetry_reference = replace(
        network_reference.threat_reference.telemetry_reference,
        event_id=event.event_id,
    )

    threat = replace(
        threat,
        threat_id=f"threat-{index}",
        telemetry=event,
    )

    threat_reference = replace(
        network_reference.threat_reference,
        threat_id=threat.threat_id,
        telemetry_reference=telemetry_reference,
    )

    correlation_reference = replace(
        network_reference.correlation_reference,
        telemetry_reference=telemetry_reference,
    )

    network = replace(
        network,
        evidence_id=f"network-{index}",
        threat=threat,
        payload=serialize_fixture_event(event),
    )

    network_reference = replace(
        network_reference,
        evidence_id=network.evidence_id,
        threat_reference=threat_reference,
        correlation_reference=correlation_reference,
    )

    evidence = replace(
        evidence,
        relationship_id=f"relationship-{index}",
        network_evidence=network,
    )

    reference = replace(
        reference,
        relationship_id=evidence.relationship_id,
        network_reference=network_reference,
    )

    return evidence, reference


def fixture(count=2, pairs=None, minimum=2):
    pairs = (
        tuple(event_pair(index+1) for index in range(count))
        if pairs is None else tuple(pairs)
    )

    evidence = ThreatCorrelationEvidence(
        correlation_id="correlation-one",
        correlation_revision=2,
        observations=tuple(pair[0] for pair in pairs),
        collected_at=NOW,
    )

    reference = ThreatCorrelationReference(
        correlation_id=evidence.correlation_id,
        expected_revision=2,
        event_references=tuple(pair[1] for pair in pairs),
        expected_collected_at=NOW,
        correlation_window=timedelta(seconds=30),
        minimum_events=minimum,
    )

    return evidence, reference


def assess(value=None, **changes):
    evidence, reference = value or fixture()

    arguments = {
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    arguments.update(changes)

    return assess_threat_correlation(
        evidence,
        **arguments,
    )


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY

    for field in (
        "execution_authorized",
        "communication_authorized",
        "source_authenticated",
        "principal_authenticated",
        "live_telemetry_verified",
        "live_topology_verified",
        "live_resource_ownership_verified",
        "communication_observed",
        "threat_confirmed",
        "lateral_movement_confirmed",
        "automatic_response_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "firewall_modification_authorized",
    ):
        assert getattr(result, field) is False

    if result.state is not State.CURRENT_REFERENCE:
        assert not result.reference_consistent
        assert result.correlated_event_ids == ()
        assert result.correlated_resource_ids == ()


@pytest.mark.parametrize("count", (
    2, 3, 4, 8, 16, 32, 64, 128,
))
def test_valid_bounded_correlation(count):
    result = assess(fixture(count))

    assert result.state is State.CURRENT_REFERENCE, result.reason_codes
    assert len(result.correlated_event_ids) == count
    assert len(result.assessments) == count

    denied(result)


@pytest.mark.parametrize("first_zone", range(1, 7))
@pytest.mark.parametrize("second_zone", range(1, 7))
def test_distinct_destination_correlations(first_zone, second_zone):
    result = assess(fixture(pairs=(
        event_pair(1, first_zone),
        event_pair(2, second_zone),
    )))

    assert result.state is State.CURRENT_REFERENCE, result.reason_codes

    denied(result)


@pytest.mark.parametrize("order", tuple(permutations(range(3))))
@pytest.mark.parametrize("reference_order", tuple(permutations(range(3))))
def test_input_order_independence(order, reference_order):
    evidence, reference = fixture(3)

    original = assess((evidence, reference))

    changed = assess((
        replace(
            evidence,
            observations=tuple(
                evidence.observations[index]
                for index in order
            ),
        ),
        replace(
            reference,
            event_references=tuple(
                reference.event_references[index]
                for index in reference_order
            ),
        ),
    ))

    assert changed == original
    assert changed.state is State.CURRENT_REFERENCE

    denied(changed)


@pytest.mark.parametrize("count", (0, 1))
def test_insufficient_distinct_events(count):
    result = assess(fixture(count))

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("minimum", (3, 4, 8, 128))
def test_minimum_event_requirement(minimum):
    result = assess(fixture(2, minimum=minimum))

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


def test_duplicate_relationship_and_event():
    evidence, reference = fixture()

    result = assess((
        replace(
            evidence,
            observations=(
                evidence.observations[0],
                evidence.observations[0],
            ),
        ),
        reference,
    ))

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_RELATIONSHIP_ID" in result.reason_codes
    assert "DUPLICATE_TELEMETRY_EVENT_ID" in result.reason_codes

    denied(result)


def test_duplicate_reference():
    evidence, reference = fixture()

    result = assess((
        evidence,
        replace(
            reference,
            event_references=(
                reference.event_references[0],
                reference.event_references[0],
            ),
        ),
    ))

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_EVENT_REFERENCE" in result.reason_codes

    denied(result)


def test_missing_referenced_event():
    evidence, reference = fixture(3)

    result = assess((
        replace(
            evidence,
            observations=evidence.observations[:2],
        ),
        reference,
    ))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert "MISSING_EVENT:relationship-3" in result.reason_codes

    denied(result)


def test_unexpected_event():
    evidence, reference = fixture(3)

    result = assess((
        evidence,
        replace(
            reference,
            event_references=reference.event_references[:2],
        ),
    ))

    assert result.state is State.CONFLICTING
    assert "UNEXPECTED_EVENT:relationship-3" in result.reason_codes

    denied(result)


def change_verification(item, declared):
    network = item.network_evidence

    return replace(
        item,
        network_evidence=replace(
            network,
            threat=replace(
                network.threat,
                verification_state=declared,
            ),
        ),
    )


def expected_state(*states):
    values = {item.value for item in states}

    for name in ("REJECTED", "CONFLICTING", "STALE"):
        if name in values:
            return State(name)

    if values != {"VERIFIED"}:
        return State.INSUFFICIENT_EVIDENCE

    return State.CURRENT_REFERENCE


@pytest.mark.parametrize("first", tuple(Verification))
@pytest.mark.parametrize("second", tuple(Verification))
@pytest.mark.parametrize("third", tuple(Verification))
def test_multi_event_precedence(first, second, third):
    evidence, reference = fixture(3)

    changed = tuple(
        change_verification(item, declared)
        for item, declared in zip(
            evidence.observations,
            (first, second, third),
        )
    )

    result = assess((
        replace(evidence, observations=changed),
        reference,
    ))

    assert result.state is expected_state(first, second, third)

    denied(result)


def test_rejection_over_missing_event():
    evidence, reference = fixture(3)

    changed = (
        change_verification(
            evidence.observations[0],
            Verification.REJECTED,
        ),
        evidence.observations[1],
    )

    result = assess((
        replace(evidence, observations=changed),
        reference,
    ))

    assert result.state is State.REJECTED
    assert "MISSING_EVENT:relationship-3" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
    (MAX_CORRELATION_REVISION, State.CONFLICTING),
))
def test_correlation_revision(revision, expected):
    evidence, reference = fixture()

    result = assess((
        replace(evidence, correlation_revision=revision),
        reference,
    ))

    assert result.state is expected

    denied(result)


def test_correlation_identity_mismatch():
    evidence, reference = fixture()

    result = assess((
        replace(evidence, correlation_id="other-correlation"),
        reference,
    ))

    assert result.state is State.CONFLICTING

    denied(result)


def test_future_collection():
    evidence, reference = fixture()
    future = NOW+timedelta(seconds=1)

    result = assess((
        replace(evidence, collected_at=future),
        replace(reference, expected_collected_at=future),
    ))

    assert result.state is State.REJECTED

    denied(result)


def test_future_reference():
    evidence, reference = fixture()

    result = assess((
        evidence,
        replace(
            reference,
            expected_collected_at=NOW+timedelta(seconds=1),
        ),
    ))

    assert result.state is State.REJECTED

    denied(result)


def test_collection_predates_member():
    evidence, reference = fixture()
    earlier = NOW-timedelta(microseconds=1)

    result = assess((
        replace(evidence, collected_at=earlier),
        replace(reference, expected_collected_at=earlier),
    ))

    assert result.state is State.CONFLICTING
    assert "CORRELATION_PREDATES_MEMBER" in result.reason_codes

    denied(result)


def test_expired_correlation():
    result = assess(
        evaluated_at=NOW+AGE+timedelta(seconds=1),
    )

    assert result.state is State.STALE

    denied(result)


@pytest.mark.parametrize("field", (
    "threat_id",
    "event_id",
    "network_id",
))
def test_duplicate_nested_identity(field):
    evidence, reference = fixture()

    first, second = evidence.observations

    first_network = first.network_evidence
    second_network = second.network_evidence

    if field == "network_id":
        second_network = replace(
            second_network,
            evidence_id=first_network.evidence_id,
        )

        reason = "DUPLICATE_NETWORK_EVIDENCE_ID"

    elif field == "threat_id":
        second_network = replace(
            second_network,
            threat=replace(
                second_network.threat,
                threat_id=first_network.threat.threat_id,
            ),
        )

        reason = "DUPLICATE_THREAT_ID"

    else:
        event = replace(
            second_network.threat.telemetry,
            event_id=first_network.threat.telemetry.event_id,
        )

        second_network = replace(
            second_network,
            threat=replace(
                second_network.threat,
                telemetry=event,
            ),
            payload=serialize_fixture_event(event),
        )

        reason = "DUPLICATE_TELEMETRY_EVENT_ID"

    changed = replace(
        second,
        network_evidence=second_network,
    )

    result = assess((
        replace(evidence, observations=(first, changed)),
        reference,
    ))

    assert result.state is State.CONFLICTING
    assert reason in result.reason_codes

    denied(result)


def test_cross_event_resource_identity_conflict():
    evidence, reference = fixture(pairs=(
        event_pair(1, 2),
        event_pair(2, 3),
    ))

    first, second = evidence.observations

    first_destination = (
        first.network_evidence.threat.destination
    )

    network = second.network_evidence

    destination = replace(
        network.threat.destination,
        resource_id=first_destination.resource_id,
    )

    changed = replace(
        second,
        network_evidence=replace(
            network,
            threat=replace(
                network.threat,
                destination=destination,
            ),
        ),
    )

    result = assess((
        replace(evidence, observations=(first, changed)),
        reference,
    ))

    assert result.state is State.CONFLICTING

    assert (
        "CROSS_EVENT_RESOURCE_BINDING_CONFLICT"
        in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("offset", (1, 2, 3, 4, 5, 10))
def test_correlation_window_exceeded(offset):
    evidence, reference = fixture()

    first, second = evidence.observations

    network = second.network_evidence
    threat = network.threat
    event = threat.telemetry

    shifted = replace(
        event,
        observed_at=event.observed_at-timedelta(seconds=offset),
    )

    changed = replace(
        second,
        network_evidence=replace(
            network,
            threat=replace(threat, telemetry=shifted),
            payload=serialize_fixture_event(shifted),
        ),
    )

    result = assess((
        replace(evidence, observations=(first, changed)),
        replace(
            reference,
            correlation_window=timedelta(microseconds=1),
        ),
    ))

    assert result.state is State.CONFLICTING
    assert "CORRELATION_WINDOW_EXCEEDED" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("value", (
    "", " ", "invalid identity",
    "x"*257, "\x00", None, True, 1,
))
def test_invalid_identity(value):
    evidence, reference = fixture()

    for item in (evidence, reference):
        with pytest.raises(ValueError):
            replace(item, correlation_id=value)


@pytest.mark.parametrize("value", (
    0, -1, True, False, None, "2",
    2.0, MAX_CORRELATION_REVISION+1,
))
def test_invalid_revision(value):
    evidence, reference = fixture()

    with pytest.raises(ValueError):
        replace(evidence, correlation_revision=value)

    with pytest.raises(ValueError):
        replace(reference, expected_revision=value)


@pytest.mark.parametrize("value", (
    0, 1, -1, True, False, None, "2", 129,
))
def test_invalid_minimum(value):
    _, reference = fixture()

    with pytest.raises(ValueError):
        replace(reference, minimum_events=value)


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(hours=1, microseconds=1),
    None, 60, "60",
))
def test_invalid_window(value):
    _, reference = fixture()

    with pytest.raises(ValueError):
        replace(reference, correlation_window=value)


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=1, microseconds=1),
    None, 60, "60",
))
def test_invalid_maximum_age(value):
    with pytest.raises(ValueError):
        assess(maximum_age=value)


@pytest.mark.parametrize("value", (
    datetime(2026, 1, 1, 12),
    None,
    "2026-01-01T12:00:00Z",
))
def test_invalid_timestamps(value):
    evidence, reference = fixture()

    with pytest.raises(ValueError):
        replace(evidence, collected_at=value)

    with pytest.raises(ValueError):
        replace(reference, expected_collected_at=value)

    with pytest.raises(ValueError):
        assess(evaluated_at=value)


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_timezone_normalization(offset):
    result = assess(
        evaluated_at=NOW.astimezone(
            timezone(timedelta(hours=offset))
        ),
    )

    assert result == assess()

    denied(result)


@pytest.mark.parametrize("value", (0, 2, True, False, None, "1"))
def test_invalid_schema(value):
    evidence, _ = fixture()

    with pytest.raises(ValueError):
        replace(evidence, schema_version=value)


@pytest.mark.parametrize("value", (
    None, [], {}, "events", 1, (None,),
))
def test_invalid_inventory(value):
    evidence, reference = fixture()

    with pytest.raises(ValueError):
        replace(evidence, observations=value)

    with pytest.raises(ValueError):
        replace(reference, event_references=value)


def test_inventory_limit():
    evidence, reference = fixture()

    with pytest.raises(ValueError):
        replace(
            evidence,
            observations=(
                evidence.observations[0],
            )*(MAX_CORRELATION_EVENTS+1),
        )

    with pytest.raises(ValueError):
        replace(
            reference,
            event_references=(
                reference.event_references[0],
            )*(MAX_CORRELATION_EVENTS+1),
        )


@pytest.mark.parametrize("value", (True, 1, 0, None, "False"))
def test_authority_injection(value):
    evidence, reference = fixture()

    for item in (evidence, reference):
        with pytest.raises(ValueError):
            replace(item, execution_authorized=value)


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "communication_authorized",
    "source_authenticated",
    "principal_authenticated",
    "live_telemetry_verified",
    "live_topology_verified",
    "live_resource_ownership_verified",
    "communication_observed",
    "threat_confirmed",
    "lateral_movement_confirmed",
    "automatic_response_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "firewall_modification_authorized",
))
def test_immutable_result_authority(field):
    result = assess()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_correlation_does_not_confirm_attack():
    result = assess()

    assert CORRELATION_SCHEMA_VERSION == 1
    assert MAX_CORRELATION_EVENTS == 128
    assert MAX_CORRELATION_WINDOW == timedelta(hours=1)
    assert result.state is State.CURRENT_REFERENCE
    assert result.reference_consistent

    denied(result)
