"""Permanent offline defensive threat-indicator regression."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_access_policy import AccessAction

from backend.app.core.layer2_telemetry import (
    TelemetryEvent,
    TelemetryReference,
    TelemetryCategory as Category,
    TelemetrySeverity as Severity,
)

from backend.app.core.layer2_threat import (
    THREAT_SCHEMA_VERSION,
    MAX_THREAT_REVISION,
    MAX_THREAT_EVIDENCE_REFERENCES,
    ThreatIndicatorKind as Indicator,
    ThreatConfidence as Confidence,
    ThreatAssessmentState as State,
    ThreatObservation,
    ThreatReference,
    assess_threat,
)

from test_layer2_access_policy import (
    NOW, AGE, endpoint,
)

from test_layer2_telemetry_correlation import (
    fixture as resource_fixture,
)


INDICATOR_CATEGORIES = (
    (Indicator.NETWORK_ACTIVITY, Category.NETWORK_FLOW),
    (Indicator.FILTER_ALERT, Category.PACKET_FILTER),
    (Indicator.INTRUSION_ALERT, Category.INTRUSION_ALERT),
    (Indicator.POLICY_ANOMALY, Category.POLICY_OBSERVATION),
    (Indicator.CROSS_ZONE_ACTIVITY, Category.NETWORK_FLOW),
    (Indicator.CROSS_FORMATION_ACTIVITY, Category.NETWORK_FLOW),
    (
        Indicator.LATERAL_MOVEMENT_INDICATOR,
        Category.INTRUSION_ALERT,
    ),
    (
        Indicator.TELEMETRY_CONTINUITY_ANOMALY,
        Category.COLLECTION_STATUS,
    ),
)


def fixture(
    *,
    source=None,
    destination=None,
    indicator=Indicator.NETWORK_ACTIVITY,
    category=Category.NETWORK_FLOW,
    severity=Severity.MEDIUM,
    confidence=Confidence.MEDIUM,
    action=AccessAction.CONNECT,
):
    source = source or endpoint(
        Formation.PRIMARY, "ACTIVE", 1,
    )

    destination = destination or endpoint(
        Formation.SECONDARY, "STANDBY", 2,
    )

    role = source.component_id.rsplit("-", 1)[-1]

    zone = int(source.zone_id.rsplit("Z", 1)[-1])

    _, _, _, correlation_reference = resource_fixture(
        formation=source.formation,
        role=role,
        zone=zone,
    )

    telemetry_reference = replace(
        correlation_reference.telemetry_reference,
        category=category,
        severity=severity,
    )

    event = TelemetryEvent(
        event_id=telemetry_reference.event_id,
        source=telemetry_reference.source,
        category=category,
        severity=severity,
        sequence=telemetry_reference.expected_sequence,
        source_revision=(
            telemetry_reference.expected_source_revision
        ),
        observed_at=NOW-timedelta(seconds=2),
        received_at=NOW-timedelta(seconds=1),
        evidence_reference=(
            telemetry_reference.expected_evidence_reference
        ),
        verification_state=Verification.VERIFIED,
    )

    observation = ThreatObservation(
        threat_id="threat-one",
        threat_revision=2,
        indicator=indicator,
        severity=severity,
        confidence=confidence,
        source=source,
        destination=destination,
        action=action,
        telemetry=event,
        observed_at=NOW,
        evidence_references=(
            event.evidence_reference,
            "threat-evidence",
        ),
        verification_state=Verification.VERIFIED,
    )

    reference = ThreatReference(
        threat_id=observation.threat_id,
        expected_revision=observation.threat_revision,
        expected_indicator=observation.indicator,
        expected_severity=observation.severity,
        expected_confidence=observation.confidence,
        expected_source=observation.source,
        expected_destination=observation.destination,
        expected_action=observation.action,
        telemetry_reference=telemetry_reference,
        expected_observed_at=observation.observed_at,
        expected_evidence_references=(
            observation.evidence_references
        ),
    )

    return observation, reference


def assess(value=None, **changes):
    observation, reference = value or fixture()

    arguments = {
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    arguments.update(changes)

    return assess_threat(
        observation,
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
        "live_resource_ownership_verified",
        "threat_confirmed",
        "lateral_movement_confirmed",
        "automatic_response_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "firewall_modification_authorized",
    ):
        assert getattr(result, field) is False


@pytest.mark.parametrize(
    "indicator,category",
    INDICATOR_CATEGORIES,
)
@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", range(1, 7))
def test_indicator_source_identity(
    indicator, category, formation, role, zone,
):
    source = endpoint(formation, role, zone)

    other = (
        Formation.SECONDARY
        if formation is Formation.PRIMARY
        else Formation.PRIMARY
    )

    destination = endpoint(other, "ACTIVE", 2)

    result = assess(fixture(
        source=source,
        destination=destination,
        indicator=indicator,
        category=category,
    ))

    assert result.state is State.CURRENT_REFERENCE
    assert result.reference_consistent is True

    denied(result)


ZONE_BINDINGS = tuple(product(Formation, range(1, 7)))


@pytest.mark.parametrize("source", ZONE_BINDINGS)
@pytest.mark.parametrize("destination", ZONE_BINDINGS)
def test_directed_zone_relationship_contract(
    source, destination,
):
    source_endpoint = endpoint(
        source[0], "ACTIVE", source[1],
    )

    destination_endpoint = endpoint(
        destination[0], "STANDBY", destination[1],
    )

    result = assess(fixture(
        source=source_endpoint,
        destination=destination_endpoint,
        indicator=Indicator.CROSS_ZONE_ACTIVITY,
    ))

    expected = (
        State.CONFLICTING
        if source_endpoint.zone_id == destination_endpoint.zone_id
        else State.CURRENT_REFERENCE
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("source", ZONE_BINDINGS)
@pytest.mark.parametrize("destination", ZONE_BINDINGS)
def test_formation_relationship_contract(
    source, destination,
):
    result = assess(fixture(
        source=endpoint(source[0], "ACTIVE", source[1]),
        destination=endpoint(
            destination[0], "STANDBY", destination[1],
        ),
        indicator=Indicator.CROSS_FORMATION_ACTIVITY,
    ))

    expected = (
        State.CONFLICTING
        if source[0] is destination[0]
        else State.CURRENT_REFERENCE
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("action", tuple(AccessAction))
@pytest.mark.parametrize("severity", tuple(Severity))
@pytest.mark.parametrize("confidence", tuple(Confidence))
def test_reported_severity_and_confidence(
    action, severity, confidence,
):
    result = assess(fixture(
        action=action,
        severity=severity,
        confidence=confidence,
    ))

    expected = (
        State.INSUFFICIENT_EVIDENCE
        if (
            severity is Severity.UNKNOWN
            or confidence is Confidence.UNKNOWN
        )
        else State.CURRENT_REFERENCE
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("declared", tuple(Verification))
@pytest.mark.parametrize("telemetry_state", tuple(Verification))
def test_independent_evidence_precedence(
    declared, telemetry_state,
):
    observation, reference = fixture()

    observation = replace(
        observation,
        verification_state=declared,
        telemetry=replace(
            observation.telemetry,
            verification_state=telemetry_state,
        ),
    )

    result = assess((observation, reference))

    states = (declared, telemetry_state)

    if Verification.REJECTED in states:
        expected = State.REJECTED

    elif Verification.CONFLICTING in states:
        expected = State.CONFLICTING

    elif Verification.STALE in states:
        expected = State.STALE

    elif any(
        item is not Verification.VERIFIED
        for item in states
    ):
        expected = State.INSUFFICIENT_EVIDENCE

    else:
        expected = State.CURRENT_REFERENCE

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
    (MAX_THREAT_REVISION, State.CONFLICTING),
))
def test_revision_consistency(revision, expected):
    observation, reference = fixture()

    result = assess((
        replace(
            observation,
            threat_revision=revision,
        ),
        reference,
    ))

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("field,value", (
    ("threat_id", "other-threat"),
    ("severity", Severity.HIGH),
    ("confidence", Confidence.HIGH),
    ("action", AccessAction.WRITE),
    ("destination", endpoint(zone=3)),
    ("evidence_references", ("other-evidence",)),
))
def test_independent_reference_mismatch(field, value):
    observation, reference = fixture()

    result = assess((
        replace(observation, **{field: value}),
        reference,
    ))

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("indicator,category", (
    (Indicator.FILTER_ALERT, Category.NETWORK_FLOW),
    (Indicator.INTRUSION_ALERT, Category.TOOL_HEALTH),
    (Indicator.POLICY_ANOMALY, Category.NETWORK_FLOW),
    (
        Indicator.TELEMETRY_CONTINUITY_ANOMALY,
        Category.INTRUSION_ALERT,
    ),
))
def test_indicator_category_conflict(indicator, category):
    result = assess(fixture(
        indicator=indicator,
        category=category,
    ))

    assert result.state is State.CONFLICTING

    assert (
        "INDICATOR_CATEGORY_MISMATCH"
        in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("indicator", (
    Indicator.CROSS_ZONE_ACTIVITY,
    Indicator.CROSS_FORMATION_ACTIVITY,
    Indicator.LATERAL_MOVEMENT_INDICATOR,
))
@pytest.mark.parametrize("missing", (
    "destination", "action", "both",
))
def test_relational_indicator_requires_evidence(
    indicator, missing,
):
    observation, reference = fixture(
        indicator=indicator,
    )

    if missing in {"destination", "both"}:
        observation = replace(
            observation,
            destination=None,
        )

        reference = replace(
            reference,
            expected_destination=None,
        )

    if missing in {"action", "both"}:
        observation = replace(
            observation,
            action=None,
        )

        reference = replace(
            reference,
            expected_action=None,
        )

    result = assess((observation, reference))

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


def test_nonrelational_indicator_without_destination():
    observation, reference = fixture()

    result = assess((
        replace(
            observation,
            destination=None,
            action=None,
        ),
        replace(
            reference,
            expected_destination=None,
            expected_action=None,
        ),
    ))

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


def test_source_binding_conflict():
    observation, reference = fixture()

    changed = endpoint(
        Formation.SECONDARY, "ACTIVE", 3,
    )

    result = assess((
        replace(observation, source=changed),
        replace(reference, expected_source=changed),
    ))

    assert result.state is State.CONFLICTING

    assert (
        "TELEMETRY_SOURCE_BINDING_MISMATCH"
        in result.reason_codes
    )

    denied(result)


def test_same_resource_lateral_movement_conflict():
    observation, reference = fixture(
        indicator=Indicator.LATERAL_MOVEMENT_INDICATOR,
    )

    result = assess((
        replace(
            observation,
            destination=observation.source,
        ),
        replace(
            reference,
            expected_destination=observation.source,
        ),
    ))

    assert result.state is State.CONFLICTING

    assert (
        "LATERAL_MOVEMENT_RESOURCE_RELATIONSHIP_MISMATCH"
        in result.reason_codes
    )

    denied(result)


def test_resource_identity_collision():
    observation, reference = fixture()

    destination = replace(
        observation.destination,
        resource_id=observation.source.resource_id,
    )

    result = assess((
        replace(observation, destination=destination),
        replace(reference, expected_destination=destination),
    ))

    assert result.state is State.CONFLICTING

    assert (
        "RESOURCE_IDENTITY_BINDING_CONFLICT"
        in result.reason_codes
    )

    denied(result)


def test_missing_telemetry_evidence_reference():
    observation, reference = fixture()

    result = assess((
        replace(
            observation,
            evidence_references=("other-evidence",),
        ),
        replace(
            reference,
            expected_evidence_references=("other-evidence",),
        ),
    ))

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


def test_future_threat_rejected():
    observation, reference = fixture()

    future = NOW+timedelta(seconds=1)

    result = assess((
        replace(observation, observed_at=future),
        replace(reference, expected_observed_at=future),
    ))

    assert result.state is State.REJECTED

    denied(result)


def test_expired_threat():
    result = assess(
        evaluated_at=NOW+AGE+timedelta(seconds=1),
    )

    assert result.state is State.STALE

    denied(result)


def test_threat_predates_receipt():
    observation, reference = fixture()

    earlier = NOW-timedelta(seconds=2)

    result = assess((
        replace(observation, observed_at=earlier),
        replace(reference, expected_observed_at=earlier),
    ))

    assert result.state is State.CONFLICTING

    assert (
        "THREAT_PREDATES_TELEMETRY_RECEIPT"
        in result.reason_codes
    )

    denied(result)


def test_rejection_precedes_identity_conflict():
    observation, reference = fixture()

    result = assess((
        replace(
            observation,
            threat_id="other-threat",
            verification_state=Verification.REJECTED,
        ),
        reference,
    ))

    assert result.state is State.REJECTED
    assert "THREAT_ID_MISMATCH" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("value", (
    "", " ", "bad identity",
    "x"*257, "\x00", None, True, 1,
))
def test_invalid_threat_identity(value):
    observation, reference = fixture()

    for record in (observation, reference):
        with pytest.raises(ValueError):
            replace(record, threat_id=value)


@pytest.mark.parametrize("value", (
    0, -1, True, False, None,
    "2", 2.0, MAX_THREAT_REVISION+1,
))
def test_invalid_revision(value):
    observation, reference = fixture()

    with pytest.raises(ValueError):
        replace(observation, threat_revision=value)

    with pytest.raises(ValueError):
        replace(reference, expected_revision=value)


@pytest.mark.parametrize("value", (
    0, 2, True, False, None, "1",
))
def test_invalid_schema(value):
    observation, _ = fixture()

    with pytest.raises(ValueError):
        replace(observation, schema_version=value)


@pytest.mark.parametrize("value", (
    None,
    [],
    (),
    ("duplicate", "duplicate"),
    ("bad reference",),
    ("x"*257,),
    tuple(
        f"reference-{index}"
        for index in range(
            MAX_THREAT_EVIDENCE_REFERENCES+1
        )
    ),
))
def test_invalid_evidence_references(value):
    observation, reference = fixture()

    with pytest.raises(ValueError):
        replace(observation, evidence_references=value)

    with pytest.raises(ValueError):
        replace(
            reference,
            expected_evidence_references=value,
        )


def test_evidence_reference_order_normalization():
    observation, reference = fixture()

    changed = replace(
        observation,
        evidence_references=tuple(
            reversed(observation.evidence_references)
        ),
    )

    assert changed == observation
    assert assess((changed, reference)) == assess()

    denied(assess((changed, reference)))


def test_maximum_valid_reference_inventory():
    observation, reference = fixture()

    evidence = (
        observation.telemetry.evidence_reference,
        *(
            f"additional-{index}"
            for index in range(
                MAX_THREAT_EVIDENCE_REFERENCES-1
            )
        ),
    )

    result = assess((
        replace(
            observation,
            evidence_references=evidence,
        ),
        replace(
            reference,
            expected_evidence_references=evidence,
        ),
    ))

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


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
    None, "2026-01-01T12:00:00Z",
))
def test_invalid_timestamps(value):
    observation, reference = fixture()

    with pytest.raises(ValueError):
        replace(observation, observed_at=value)

    with pytest.raises(ValueError):
        replace(reference, expected_observed_at=value)

    with pytest.raises(ValueError):
        assess(evaluated_at=value)


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_timezone_normalization(offset):
    alternate = timezone(timedelta(hours=offset))

    result = assess(
        evaluated_at=NOW.astimezone(alternate),
    )

    assert result == assess()

    denied(result)


@pytest.mark.parametrize("value", (
    True, 1, 0, None, "False",
))
def test_authority_injection_rejected(value):
    observation, reference = fixture()

    for record in (observation, reference):
        with pytest.raises(ValueError):
            replace(record, execution_authorized=value)


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "communication_authorized",
    "source_authenticated",
    "principal_authenticated",
    "live_telemetry_verified",
    "live_resource_ownership_verified",
    "threat_confirmed",
    "lateral_movement_confirmed",
    "automatic_response_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "firewall_modification_authorized",
))
def test_result_authority_is_immutable(field):
    result = assess()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_reported_critical_severity_is_not_confirmation():
    result = assess(fixture(
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        indicator=Indicator.LATERAL_MOVEMENT_INDICATOR,
    ))

    assert result.state is State.CURRENT_REFERENCE
    assert THREAT_SCHEMA_VERSION == 1

    denied(result)
