"""Permanent defensive network threat evidence regression."""

from dataclasses import replace
import json
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_telemetry import TelemetryCategory

from backend.app.core.layer2_telemetry_ingestion import (
    normalize_telemetry,
)

from backend.app.core.layer2_threat import (
    ThreatIndicatorKind as Indicator,
    ThreatConfidence as Confidence,
)

from backend.app.core.layer2_threat_evidence import (
    THREAT_EVIDENCE_SCHEMA_VERSION,
    MAX_EVIDENCE_REVISION,
    MAX_NETWORK_EVIDENCE_PAYLOAD_BYTES,
    NetworkThreatEvidenceState as State,
    NetworkThreatEvidence,
    NetworkThreatEvidenceReference,
    assess_network_threat_evidence,
)

from test_layer2_access_policy import NOW, AGE, endpoint

from test_layer2_threat import fixture as threat_fixture

from test_layer2_telemetry_correlation import (
    fixture as resource_fixture,
)


CATEGORY_INDICATORS = {
    TelemetryCategory.NETWORK_FLOW: Indicator.NETWORK_ACTIVITY,
    TelemetryCategory.PACKET_FILTER: Indicator.FILTER_ALERT,
    TelemetryCategory.INTRUSION_ALERT: Indicator.INTRUSION_ALERT,
    TelemetryCategory.POLICY_OBSERVATION: Indicator.POLICY_ANOMALY,
    TelemetryCategory.COLLECTION_STATUS:
        Indicator.TELEMETRY_CONTINUITY_ANOMALY,
}


def serialize_fixture_event(event):
    """Serialize a synthetic event using the accepted JSON contract."""

    origin = event.source
    tool = origin.tool_identity

    document = {
        "schema_version": event.schema_version,
        "execution_authorized": False,
        "event_id": event.event_id,
        "source": {
            "source_id": origin.source_id,
            "source_kind": origin.source_kind.value,
            "zone_id": origin.zone_id,
            "stream_id": origin.stream_id,
            "tool_identity": {
                "tool_id": tool.tool_id,
                "tool_name": tool.tool_name,
                "formation": tool.formation.value,
                "component_id": tool.component_id,
                "function": tool.function.value,
            },
        },
        "category": event.category.value,
        "severity": event.severity.value,
        "sequence": event.sequence,
        "source_revision": event.source_revision,
        "observed_at": event.observed_at.isoformat(),
        "received_at": event.received_at.isoformat(),
        "evidence_reference": event.evidence_reference,
        "verification_state": event.verification_state.value,
    }

    return json.dumps(
        document,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def fixture(
    formation=Formation.PRIMARY,
    role="ACTIVE",
    zone=1,
):
    original_event, topology, membership, correlation_reference = (
        resource_fixture(
            formation=formation,
            role=role,
            zone=zone,
        )
    )

    original_event = replace(
        original_event,
        observed_at=NOW-timedelta(seconds=2),
        received_at=NOW-timedelta(seconds=1),
    )

    topology = replace(
        topology,
        observed_at=NOW-timedelta(seconds=3),
    )

    membership = replace(
        membership,
        observed_at=NOW-timedelta(seconds=3),
    )

    correlation_reference = replace(
        correlation_reference,
        expected_topology=topology,
    )

    payload = serialize_fixture_event(original_event)

    normalized = normalize_telemetry(
        payload,
        expected_source=(
            correlation_reference.telemetry_reference.source
        ),
    )

    event = normalized.event

    assert event is not None, normalized.reason_codes
    assert event == original_event
    assert event.category in CATEGORY_INDICATORS

    source = replace(
        endpoint(formation, role, zone),
        resource_id=topology.resource_id,
    )

    threat, threat_reference = threat_fixture(
        source=source,
        indicator=CATEGORY_INDICATORS[event.category],
        category=event.category,
        severity=event.severity,
        confidence=Confidence.MEDIUM,
    )

    # Use the actual normalized telemetry event instead
    # of assuming identical fixture timestamps or identity.

    threat = replace(
        threat,
        telemetry=event,
        evidence_references=(
            event.evidence_reference,
            "network-threat-evidence",
        ),
    )

    threat_reference = replace(
        threat_reference,
        telemetry_reference=(
            correlation_reference.telemetry_reference
        ),
        expected_evidence_references=(
            threat.evidence_references
        ),
    )

    evidence = NetworkThreatEvidence(
        evidence_id="evidence-one",
        evidence_revision=2,
        threat=threat,
        payload=payload,
        topology=topology,
        membership=membership,
        collected_at=NOW,
    )

    reference = NetworkThreatEvidenceReference(
        evidence_id=evidence.evidence_id,
        expected_revision=evidence.evidence_revision,
        threat_reference=threat_reference,
        correlation_reference=correlation_reference,
        expected_collected_at=evidence.collected_at,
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

    return assess_network_threat_evidence(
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
        "threat_confirmed",
        "lateral_movement_confirmed",
        "automatic_response_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "firewall_modification_authorized",
    ):
        assert getattr(result, field) is False

    if result.state is not State.CURRENT_REFERENCE:
        assert result.resource_id is None
        assert result.reference_consistent is False


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", range(1, 7))
def test_complete_source_evidence_binding(
    formation, role, zone,
):
    value = fixture(formation, role, zone)

    result = assess(value)

    assert result.state is State.CURRENT_REFERENCE
    assert result.reference_consistent
    assert result.resource_id == value[0].threat.source.resource_id
    assert result.correlation is not None

    assert (
        result.correlation.ingestion.normalization.event
        == value[0].threat.telemetry
    )

    denied(result)


@pytest.mark.parametrize("field", (
    "payload", "topology", "membership",
))
def test_missing_required_evidence(field):
    evidence, reference = fixture()

    result = assess((
        replace(evidence, **{field: None}),
        reference,
    ))

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("payload", (
    b"",
    b"not-json",
    b"{",
    b"[]",
    b"null",
    b"{}",
    b"\xff",
))
def test_invalid_supplied_payload(payload):
    evidence, reference = fixture()

    result = assess((
        replace(evidence, payload=payload),
        reference,
    ))

    assert result.state is State.REJECTED

    denied(result)


@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
    (MAX_EVIDENCE_REVISION, State.CONFLICTING),
))
def test_evidence_revision(revision, expected):
    evidence, reference = fixture()

    result = assess((
        replace(evidence, evidence_revision=revision),
        reference,
    ))

    assert result.state is expected

    denied(result)


def test_evidence_identity_conflict():
    evidence, reference = fixture()

    result = assess((
        replace(evidence, evidence_id="different-evidence"),
        reference,
    ))

    assert result.state is State.CONFLICTING
    assert "EVIDENCE_ID_MISMATCH" in result.reason_codes

    denied(result)


def test_independent_telemetry_reference_conflict():
    evidence, reference = fixture()

    changed = replace(
        reference.correlation_reference,
        telemetry_reference=replace(
            reference.correlation_reference.telemetry_reference,
            event_id="different-event",
        ),
    )

    result = assess((
        evidence,
        replace(reference, correlation_reference=changed),
    ))

    assert result.state is State.CONFLICTING

    assert (
        "INDEPENDENT_TELEMETRY_REFERENCE_CONFLICT"
        in result.reason_codes
    )

    denied(result)


def test_source_resource_identity_mismatch():
    evidence, reference = fixture()

    changed_source = replace(
        evidence.threat.source,
        resource_id="different-resource",
    )

    result = assess((
        replace(
            evidence,
            threat=replace(
                evidence.threat,
                source=changed_source,
            ),
        ),
        replace(
            reference,
            threat_reference=replace(
                reference.threat_reference,
                expected_source=changed_source,
            ),
        ),
    ))

    assert result.state is State.CONFLICTING

    assert (
        "THREAT_SOURCE_REFERENCE_MISMATCH"
        in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("channel", (
    "topology", "membership",
))
def test_independent_resource_binding_mismatch(channel):
    evidence, reference = fixture()

    changed = replace(
        getattr(evidence, channel),
        resource_id="unrelated-resource",
    )

    result = assess((
        replace(evidence, **{channel: changed}),
        reference,
    ))

    assert result.state is State.CONFLICTING

    denied(result)


def test_normalized_event_timestamp_mismatch():
    evidence, reference = fixture()

    event = evidence.threat.telemetry

    changed = replace(
        event,
        observed_at=event.observed_at-timedelta(microseconds=1),
    )

    result = assess((
        replace(
            evidence,
            threat=replace(
                evidence.threat,
                telemetry=changed,
            ),
        ),
        reference,
    ))

    assert result.state is State.CONFLICTING

    assert (
        "NORMALIZED_EVENT_CONTENT_MISMATCH"
        in result.reason_codes
    )

    denied(result)


def expected_state(*declared):
    states = {item.value for item in declared}

    if "REJECTED" in states:
        return State.REJECTED

    if "CONFLICTING" in states:
        return State.CONFLICTING

    if "STALE" in states:
        return State.STALE

    if states != {"VERIFIED"}:
        return State.INSUFFICIENT_EVIDENCE

    return State.CURRENT_REFERENCE


@pytest.mark.parametrize("threat_state", tuple(Verification))
@pytest.mark.parametrize("topology_state", tuple(Verification))
@pytest.mark.parametrize("membership_state", tuple(Verification))
def test_independent_evidence_precedence(
    threat_state, topology_state, membership_state,
):
    evidence, reference = fixture()

    evidence = replace(
        evidence,
        threat=replace(
            evidence.threat,
            verification_state=threat_state,
        ),
        topology=replace(
            evidence.topology,
            verification_state=topology_state,
        ),
        membership=replace(
            evidence.membership,
            verification_state=membership_state,
        ),
    )

    result = assess((evidence, reference))

    assert result.state is expected_state(
        threat_state,
        topology_state,
        membership_state,
    )

    denied(result)


@pytest.mark.parametrize("channel", (
    "topology", "membership",
))
@pytest.mark.parametrize("declared", tuple(Verification))
def test_missing_payload_preserves_declared_rejection(
    channel, declared,
):
    evidence, reference = fixture()

    changed = replace(
        getattr(evidence, channel),
        verification_state=declared,
    )

    result = assess((
        replace(
            evidence,
            payload=None,
            **{channel: changed},
        ),
        reference,
    ))

    expected = {
        "REJECTED": State.REJECTED,
        "CONFLICTING": State.CONFLICTING,
        "STALE": State.STALE,
    }.get(
        declared.value,
        State.INSUFFICIENT_EVIDENCE,
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("declared", tuple(Verification))
def test_rejected_payload_precedence(declared):
    evidence, reference = fixture()

    result = assess((
        replace(
            evidence,
            payload=b"invalid-json",
            threat=replace(
                evidence.threat,
                verification_state=declared,
            ),
        ),
        reference,
    ))

    assert result.state is State.REJECTED

    denied(result)


def test_future_collection_rejected():
    evidence, reference = fixture()

    future = NOW+timedelta(seconds=1)

    result = assess((
        replace(evidence, collected_at=future),
        replace(reference, expected_collected_at=future),
    ))

    assert result.state is State.REJECTED

    denied(result)


def test_future_reference_rejected():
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


def test_collection_predates_threat():
    evidence, reference = fixture()

    earlier = NOW-timedelta(microseconds=1)

    result = assess((
        replace(evidence, collected_at=earlier),
        replace(reference, expected_collected_at=earlier),
    ))

    assert result.state is State.CONFLICTING
    assert "EVIDENCE_PREDATES_THREAT" in result.reason_codes

    denied(result)


def test_collection_timestamp_reference_mismatch():
    evidence, reference = fixture()

    result = assess((
        evidence,
        replace(
            reference,
            expected_collected_at=NOW-timedelta(seconds=1),
        ),
    ))

    assert result.state is State.CONFLICTING
    assert "COLLECTION_TIME_MISMATCH" in result.reason_codes

    denied(result)


def test_expired_network_evidence():
    result = assess(
        evaluated_at=NOW+AGE+timedelta(seconds=1),
    )

    assert result.state is State.STALE

    denied(result)


@pytest.mark.parametrize("channel", (
    "topology", "membership",
))
def test_future_resource_observation(channel):
    evidence, reference = fixture()

    changed = replace(
        getattr(evidence, channel),
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess((
        replace(evidence, **{channel: changed}),
        reference,
    ))

    assert result.state is State.REJECTED

    denied(result)


@pytest.mark.parametrize("value", (
    "", " ", "bad identity",
    "x"*257, "\x00", None, True, 1,
))
def test_invalid_evidence_identity(value):
    evidence, reference = fixture()

    for record in (evidence, reference):
        with pytest.raises(ValueError):
            replace(record, evidence_id=value)


@pytest.mark.parametrize("value", (
    0, -1, True, False, None, "2",
    2.0, MAX_EVIDENCE_REVISION+1,
))
def test_invalid_evidence_revision(value):
    evidence, reference = fixture()

    with pytest.raises(ValueError):
        replace(evidence, evidence_revision=value)

    with pytest.raises(ValueError):
        replace(reference, expected_revision=value)


@pytest.mark.parametrize("value", (
    0, 2, True, False, None, "1",
))
def test_invalid_evidence_schema(value):
    evidence, _ = fixture()

    with pytest.raises(ValueError):
        replace(evidence, schema_version=value)


@pytest.mark.parametrize("value", (
    "payload",
    bytearray(b"payload"),
    {},
    True,
    1,
    b"x"*(MAX_NETWORK_EVIDENCE_PAYLOAD_BYTES+1),
))
def test_invalid_payload_contract(value):
    evidence, _ = fixture()

    with pytest.raises(ValueError):
        replace(evidence, payload=value)


def test_exact_payload_size_boundary():
    evidence, _ = fixture()

    bounded = replace(
        evidence,
        payload=b"x"*MAX_NETWORK_EVIDENCE_PAYLOAD_BYTES,
    )

    assert len(bounded.payload) == 32768

    with pytest.raises(ValueError):
        replace(
            evidence,
            payload=b"x"*32769,
        )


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


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=1, microseconds=1),
    None, 60, "60",
))
def test_invalid_maximum_age(value):
    with pytest.raises(ValueError):
        assess(maximum_age=value)


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_timezone_normalization(offset):
    evidence, reference = fixture()

    alternate = timezone(timedelta(hours=offset))

    result = assess((
        replace(
            evidence,
            collected_at=NOW.astimezone(alternate),
        ),
        replace(
            reference,
            expected_collected_at=NOW.astimezone(alternate),
        ),
    ), evaluated_at=NOW.astimezone(alternate))

    assert result == assess()

    denied(result)


@pytest.mark.parametrize("value", (
    True, 1, 0, None, "False",
))
def test_authority_injection_rejected(value):
    evidence, reference = fixture()

    for record in (evidence, reference):
        with pytest.raises(ValueError):
            replace(record, execution_authorized=value)


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "communication_authorized",
    "source_authenticated",
    "principal_authenticated",
    "live_telemetry_verified",
    "live_topology_verified",
    "live_resource_ownership_verified",
    "threat_confirmed",
    "lateral_movement_confirmed",
    "automatic_response_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "firewall_modification_authorized",
))
def test_result_authority_immutability(field):
    result = assess()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_consistent_evidence_does_not_confirm_threat():
    result = assess()

    assert THREAT_EVIDENCE_SCHEMA_VERSION == 1
    assert result.state is State.CURRENT_REFERENCE
    assert result.reference_consistent
    assert result.threat_assessment.reference_consistent
    assert result.correlation is not None

    denied(result)
