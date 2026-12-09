"""Synthetic security telemetry contract regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import Formation

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_tool_health import (
    ToolIdentity,
    ToolFunction,
)

from backend.app.core.layer2_telemetry import (
    TELEMETRY_SCHEMA_VERSION,
    MAX_TELEMETRY_SEQUENCE,
    TelemetrySourceKind as SourceKind,
    TelemetryCategory as Category,
    TelemetrySeverity as Severity,
    TelemetryAssessmentState as State,
    TelemetrySourceIdentity,
    TelemetryEvent,
    TelemetryReference,
    assess_telemetry,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)


def source(
    formation=Formation.PRIMARY,
    role="ACTIVE",
    zone=1,
    kind=SourceKind.SYNTHETIC_FIXTURE,
    function=ToolFunction.PACKET_FILTERING,
):
    identity = ToolIdentity(
        tool_id="tool-one",
        tool_name="synthetic-tool",
        formation=formation,
        component_id=f"L2-{formation.value}-{role}",
        function=function,
    )

    return TelemetrySourceIdentity(
        source_id="source-one",
        source_kind=kind,
        tool_identity=identity,
        zone_id=f"L2-{formation.value}-Z{zone:02d}",
        stream_id="stream-one",
    )


def event(**changes):
    values = {
        "event_id": "event-one",
        "source": source(),
        "category": Category.NETWORK_FLOW,
        "severity": Severity.INFORMATIONAL,
        "sequence": 2,
        "source_revision": 2,
        "observed_at": NOW,
        "received_at": NOW,
        "evidence_reference": "evidence-one",
        "verification_state": Verification.VERIFIED,
    }

    values.update(changes)

    return TelemetryEvent(**values)


def reference(record=None, **changes):
    if record is None:
        record = event()

    values = {
        "source": record.source,
        "event_id": record.event_id,
        "category": record.category,
        "severity": record.severity,
        "expected_sequence": record.sequence,
        "expected_source_revision": record.source_revision,
        "expected_evidence_reference": record.evidence_reference,
    }

    values.update(changes)

    return TelemetryReference(**values)


def assess(record=None, expected=None, **changes):
    if record is None:
        record = event()

    if expected is None:
        expected = reference()

    values = {
        "reference": expected,
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    values.update(changes)

    return assess_telemetry(record, **values)


def denied(result):
    assert result.execution_authorized is False
    assert result.communication_authorized is False
    assert result.collection_authorized is False
    assert result.source_authenticated is False
    assert result.live_telemetry_verified is False
    assert result.automatic_recovery_authorized is False
    assert result.automatic_failover_authorized is False
    assert result.threat_confirmed is False


def test_current_reference():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
@pytest.mark.parametrize("kind", tuple(SourceKind))
def test_all_source_formation_zone_bindings(
    formation, role, zone, kind,
):
    supplied = source(
        formation=formation,
        role=role,
        zone=zone,
        kind=kind,
    )

    record = event(source=supplied)
    result = assess(record, reference(record))

    assert result.state is State.CURRENT_REFERENCE
    assert supplied.formation == formation
    assert supplied.source_authenticated is False
    assert supplied.collection_authorized is False

    denied(result)


@pytest.mark.parametrize("function", tuple(ToolFunction))
def test_tool_function_reference_binding(function):
    record = event(source=source(function=function))

    result = assess(record, reference(record))

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
def test_cross_formation_zone_binding_rejected(formation, zone):
    other = next(
        item for item in Formation
        if item is not formation
    )

    with pytest.raises(ValueError):
        replace(
            source(formation=formation),
            zone_id=f"L2-{other.value}-Z{zone:02d}",
        )


@pytest.mark.parametrize(
    "category,severity",
    tuple(product(Category, Severity)),
)
def test_complete_category_severity_matrix(category, severity):
    record = event(category=category, severity=severity)

    result = assess(record, reference(record))

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("verification", tuple(Verification))
def test_evidence_verification_states(verification):
    result = assess(event(verification_state=verification))

    expected = {
        Verification.VERIFIED: State.CURRENT_REFERENCE,
        Verification.REJECTED: State.REJECTED,
        Verification.CONFLICTING: State.CONFLICTING,
        Verification.STALE: State.STALE,
    }.get(
        verification,
        State.INSUFFICIENT_EVIDENCE,
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize(
    "sequence,revision",
    tuple(product((1, 2, 3), repeat=2)),
)
@pytest.mark.parametrize("verification", tuple(Verification))
def test_revision_sequence_verification_precedence(
    sequence, revision, verification,
):
    result = assess(event(
        sequence=sequence,
        source_revision=revision,
        verification_state=verification,
    ))

    if verification is Verification.REJECTED:
        expected = State.REJECTED

    elif (
        verification is Verification.CONFLICTING
        or 3 in (sequence, revision)
    ):
        expected = State.CONFLICTING

    elif (
        verification is Verification.STALE
        or 1 in (sequence, revision)
    ):
        expected = State.STALE

    elif verification is not Verification.VERIFIED:
        expected = State.INSUFFICIENT_EVIDENCE

    else:
        expected = State.CURRENT_REFERENCE

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("seconds", (0, 1, 59, 60, 61, 3600))
def test_observation_freshness(seconds):
    record = event(
        observed_at=NOW-timedelta(seconds=seconds),
    )

    result = assess(record)

    expected = (
        State.CURRENT_REFERENCE
        if seconds <= 60
        else State.STALE
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("seconds", (1, 60, 86400))
def test_future_observation_rejected(seconds):
    future = NOW+timedelta(seconds=seconds)

    result = assess(event(
        observed_at=future,
        received_at=future,
    ))

    assert result.state is State.REJECTED

    denied(result)


@pytest.mark.parametrize("seconds", (1, 60, 86400))
def test_future_receipt_rejected(seconds):
    result = assess(event(
        received_at=NOW+timedelta(seconds=seconds),
    ))

    assert result.state is State.REJECTED

    denied(result)


def test_receipt_before_observation_rejected():
    with pytest.raises(ValueError):
        event(received_at=NOW-timedelta(seconds=1))


@pytest.mark.parametrize("field,value,reason", (
    (
        "event_id",
        "unexpected-event",
        "EVENT_ID_MISMATCH",
    ),
    (
        "category",
        Category.INTRUSION_ALERT,
        "EVENT_CATEGORY_MISMATCH",
    ),
    (
        "severity",
        Severity.CRITICAL,
        "EVENT_SEVERITY_MISMATCH",
    ),
    (
        "evidence_reference",
        "unexpected-evidence",
        "EVIDENCE_REFERENCE_MISMATCH",
    ),
))
def test_independent_reference_mismatch(field, value, reason):
    result = assess(event(**{field: value}))

    assert result.state is State.CONFLICTING
    assert reason in result.reason_codes

    denied(result)


@pytest.mark.parametrize("field,value", (
    ("source_id", "different-source"),
    ("stream_id", "different-stream"),
    ("zone_id", "L2-PRIMARY-Z02"),
    ("source_kind", SourceKind.SUPPLIED_RECORD),
))
def test_source_binding_mismatch(field, value):
    record = event(
        source=replace(source(), **{field: value}),
    )

    result = assess(record)

    assert result.state is State.CONFLICTING
    assert "SOURCE_IDENTITY_MISMATCH" in result.reason_codes

    denied(result)


def test_cross_formation_reference_mismatch():
    result = assess(event(
        source=source(formation=Formation.SECONDARY),
    ))

    assert result.state is State.CONFLICTING

    denied(result)


INVALID_REFERENCES = (
    "", " ", "two words", "line\nbreak",
    "\x00", "é", "a"*257,
    None, True, 1, [], {},
)


@pytest.mark.parametrize(
    "field",
    ("source_id", "stream_id", "zone_id"),
)
@pytest.mark.parametrize("value", INVALID_REFERENCES)
def test_invalid_source_reference(field, value):
    with pytest.raises((TypeError, ValueError)):
        replace(source(), **{field: value})


@pytest.mark.parametrize(
    "field",
    ("event_id", "evidence_reference"),
)
@pytest.mark.parametrize("value", INVALID_REFERENCES)
def test_invalid_event_reference(field, value):
    with pytest.raises((TypeError, ValueError)):
        event(**{field: value})


@pytest.mark.parametrize(
    "field",
    ("event_id", "expected_evidence_reference"),
)
@pytest.mark.parametrize("value", INVALID_REFERENCES)
def test_invalid_expected_reference(field, value):
    with pytest.raises((TypeError, ValueError)):
        reference(**{field: value})


INVALID_COUNTERS = (
    0, -1, True, False,
    1.0, "2", None,
    2**63, [], {},
)


@pytest.mark.parametrize(
    "field",
    ("sequence", "source_revision"),
)
@pytest.mark.parametrize("value", INVALID_COUNTERS)
def test_invalid_event_counter(field, value):
    with pytest.raises((TypeError, ValueError)):
        event(**{field: value})


@pytest.mark.parametrize(
    "field",
    ("expected_sequence", "expected_source_revision"),
)
@pytest.mark.parametrize("value", INVALID_COUNTERS)
def test_invalid_reference_counter(field, value):
    with pytest.raises((TypeError, ValueError)):
        reference(**{field: value})


@pytest.mark.parametrize(
    "value",
    (1, MAX_TELEMETRY_SEQUENCE),
)
def test_counter_boundaries(value):
    record = event(
        sequence=value,
        source_revision=value,
    )

    result = assess(record, reference(record))

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("value", (
    True, False, 0, 2, "1", 1.0, None, [], {},
))
def test_unsupported_schema_version(value):
    with pytest.raises(ValueError):
        event(schema_version=value)


def test_schema_version():
    assert event().schema_version == TELEMETRY_SCHEMA_VERSION == 1


@pytest.mark.parametrize("value", (
    True, None, 0, 1, "False", [], {},
))
def test_execution_authority_injection(value):
    with pytest.raises(ValueError):
        event(execution_authorized=value)


@pytest.mark.parametrize("field,value", (
    ("category", "NETWORK_FLOW"),
    ("category", None),
    ("severity", "HIGH"),
    ("severity", True),
    ("verification_state", "VERIFIED"),
    ("source", {}),
))
def test_invalid_event_types(field, value):
    with pytest.raises(TypeError):
        event(**{field: value})


@pytest.mark.parametrize("field,value", (
    ("source_kind", "SYNTHETIC_FIXTURE"),
    ("source_kind", None),
    ("tool_identity", {}),
    ("tool_identity", None),
))
def test_invalid_source_types(field, value):
    with pytest.raises(TypeError):
        replace(source(), **{field: value})


@pytest.mark.parametrize("field", (
    "observed_at",
    "received_at",
))
@pytest.mark.parametrize("value", (
    None, True, 1, "timestamp", NOW.replace(tzinfo=None),
))
def test_invalid_event_timestamp(field, value):
    with pytest.raises((TypeError, ValueError)):
        event(**{field: value})


@pytest.mark.parametrize("value", (
    None, True, 1, "timestamp", NOW.replace(tzinfo=None),
))
def test_invalid_evaluation_timestamp(value):
    with pytest.raises((TypeError, ValueError)):
        assess(evaluated_at=value)


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=2),
    None, True, "60",
))
def test_invalid_maximum_age(value):
    with pytest.raises((TypeError, ValueError)):
        assess(maximum_age=value)


def test_maximum_age_boundary():
    record = event(
        observed_at=NOW-timedelta(days=1),
    )

    result = assess(
        record,
        maximum_age=timedelta(days=1),
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


def test_timezone_normalization():
    local = timezone(timedelta(hours=5, minutes=30))

    record = event(
        observed_at=NOW.astimezone(local),
        received_at=NOW.astimezone(local),
    )

    assert record.observed_at == NOW
    assert record.received_at == NOW
    assert record.observed_at.tzinfo is timezone.utc

    denied(assess(record))


def test_source_immutable():
    record = source()

    with pytest.raises(FrozenInstanceError):
        record.source_id = "replacement"


def test_event_immutable():
    record = event()

    with pytest.raises(FrozenInstanceError):
        record.sequence = 3


def test_reference_immutable():
    expected = reference()

    with pytest.raises(FrozenInstanceError):
        expected.expected_sequence = 3


def test_assessment_immutable():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


def test_critical_severity_does_not_confirm_threat():
    record = event(
        category=Category.INTRUSION_ALERT,
        severity=Severity.CRITICAL,
    )

    result = assess(record, reference(record))

    assert result.state is State.CURRENT_REFERENCE
    assert record.execution_authorized is False
    assert record.live_telemetry_verified is False

    denied(result)


def test_default_deny_reference_preserved():
    from backend.app.core.layer2_zones import (
        DEFAULT_DENY_MATRIX,
        ReferenceDecision,
    )

    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert len(DEFAULT_DENY_MATRIX) == 144

    for entry in DEFAULT_DENY_MATRIX.values():
        decision = getattr(entry, "decision", entry)
        assert decision is ReferenceDecision.DENY

    denied(result)
