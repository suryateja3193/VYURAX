"""Offline security-event and alert contract regression."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_security_event import (
    EVENT_SCHEMA_VERSION,
    MAX_EVENT_REVISION,
    MAX_EVENT_IDENTITIES,
    MAX_EVENT_REASONS,
    MAX_EVENT_VALIDITY,
    SecurityEventKind as Kind,
    EventEvidenceState as Evidence,
    AlertPurpose as Purpose,
    EventReferenceState as State,
    SecurityEventRecord,
    SecurityAlertRecord,
    SecurityEventReference,
    assess_security_event,
    event_kind,
    alert_purpose,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
AGE = timedelta(seconds=60)

AUTHORITY_FIELDS = (
    "source_authenticated",
    "threat_confirmed",
    "lateral_movement_confirmed",
    "execution_authorized",
    "automatic_response_authorized",
    "communication_authorized",
    "firewall_modification_authorized",
    "quarantine_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "durable_persistence_verified",
    "delivery_verified",
)

EXPECTED_KINDS = (
    Kind.THREAT_REVIEW,
    Kind.EVIDENCE_INSUFFICIENT,
    Kind.EVIDENCE_STALE,
    Kind.EVIDENCE_CONFLICT,
    Kind.EVIDENCE_REJECTED,
)

EXPECTED_PURPOSES = (
    Purpose.HUMAN_SECURITY_REVIEW,
    Purpose.EVIDENCE_COLLECTION,
    Purpose.EVIDENCE_REFRESH,
    Purpose.EVIDENCE_RECONCILIATION,
    Purpose.REJECTED_EVIDENCE_REVIEW,
)


def fixture(state=Evidence.CURRENT_REFERENCE):
    current = state is Evidence.CURRENT_REFERENCE

    event = SecurityEventRecord(
        event_id="security-event-one",
        event_revision=1,
        review_id="review-one",
        review_revision=2,
        correlation_id="correlation-one",
        kind=event_kind(state),
        evidence_state=state,
        observed_at=NOW-timedelta(seconds=1),
        recorded_at=NOW,
        valid_until=(
            NOW+timedelta(seconds=30)
            if current else None
        ),
        reason_codes=("REFERENCE_REVIEW",),
        evidence_event_ids=(
            ("event-1", "event-2")
            if current else ()
        ),
        resource_ids=(
            ("resource-one",)
            if current else ()
        ),
    )

    alert = SecurityAlertRecord(
        alert_id="alert-one",
        alert_revision=1,
        event_id=event.event_id,
        event_revision=event.event_revision,
        purpose=alert_purpose(state),
        created_at=NOW,
    )

    return event, alert, SecurityEventReference(event, alert)


def assess(value=None, **changes):
    event, alert, reference = value or fixture()

    arguments = {
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    arguments.update(changes)

    return assess_security_event(
        event,
        alert,
        **arguments,
    )


def denied(record):
    assert record.reference_decision is ReferenceDecision.DENY
    assert record.human_review_required is True

    for field in AUTHORITY_FIELDS:
        assert getattr(record, field) is False


@pytest.mark.parametrize(
    "state,kind,purpose",
    tuple(zip(Evidence, EXPECTED_KINDS, EXPECTED_PURPOSES)),
)
def test_explicit_state_mapping(state, kind, purpose):
    assert event_kind(state) is kind
    assert alert_purpose(state) is purpose


@pytest.mark.parametrize("state", tuple(Evidence))
def test_valid_reference_contract(state):
    event, alert, reference = fixture(state)

    result = assess((event, alert, reference))

    assert result.state is State.CURRENT_REFERENCE
    assert result.event_id == event.event_id
    assert result.alert_id == alert.alert_id
    assert result.reference_consistent

    for record in (event, alert, reference, result):
        denied(record)


@pytest.mark.parametrize("state", tuple(Evidence))
@pytest.mark.parametrize("kind", tuple(Kind))
def test_event_kind_state_consistency(state, kind):
    event, _, _ = fixture(state)

    if kind is event_kind(state):
        assert replace(event, kind=kind) == event
    else:
        with pytest.raises(ValueError):
            replace(event, kind=kind)


@pytest.mark.parametrize("state", tuple(Evidence))
@pytest.mark.parametrize("purpose", tuple(Purpose))
def test_alert_purpose_consistency(state, purpose):
    event, alert, _ = fixture(state)

    changed = replace(alert, purpose=purpose)

    result = assess((
        event,
        changed,
        SecurityEventReference(event, changed),
    ))

    expected = (
        State.CURRENT_REFERENCE
        if purpose is alert_purpose(state)
        else State.CONFLICTING
    )

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize("state", tuple(Evidence))
@pytest.mark.parametrize("missing", (
    "event", "alert", "both",
))
def test_missing_records(state, missing):
    event, alert, reference = fixture(state)

    result = assess((
        None if missing in {"event", "both"} else event,
        None if missing in {"alert", "both"} else alert,
        reference,
    ))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.event_id is None
    assert result.alert_id is None
    denied(result)


@pytest.mark.parametrize("field", (
    "event_id", "review_id", "correlation_id",
))
@pytest.mark.parametrize("value", (
    "", " ", "invalid identity",
    "\x00", "x"*257, None, True, 1,
))
def test_invalid_event_identity(field, value):
    event, _, _ = fixture()

    with pytest.raises(ValueError):
        replace(event, **{field: value})


@pytest.mark.parametrize("field", (
    "alert_id", "event_id",
))
@pytest.mark.parametrize("value", (
    "", " ", "\x00", "x"*257, None, True, 1,
))
def test_invalid_alert_identity(field, value):
    _, alert, _ = fixture()

    with pytest.raises(ValueError):
        replace(alert, **{field: value})


@pytest.mark.parametrize("value", (
    0, -1, True, False, None, "1",
    1.0, MAX_EVENT_REVISION+1,
))
def test_invalid_revisions(value):
    event, alert, _ = fixture()

    for record, field in (
        (event, "event_revision"),
        (event, "review_revision"),
        (alert, "alert_revision"),
        (alert, "event_revision"),
    ):
        with pytest.raises(ValueError):
            replace(record, **{field: value})


@pytest.mark.parametrize("value", (
    0, 2, True, False, None, "1",
))
def test_invalid_schema(value):
    event, alert, _ = fixture()

    for record in (event, alert):
        with pytest.raises(ValueError):
            replace(record, schema_version=value)


@pytest.mark.parametrize("value", (
    None, [], {}, "identity", 1,
    ("duplicate", "duplicate"),
    ("",),
    ("invalid identity",),
))
@pytest.mark.parametrize("field", (
    "reason_codes", "evidence_event_ids", "resource_ids",
))
def test_invalid_inventories(field, value):
    event, _, _ = fixture()

    with pytest.raises(ValueError):
        replace(event, **{field: value})


@pytest.mark.parametrize("field,maximum", (
    ("reason_codes", MAX_EVENT_REASONS),
    ("evidence_event_ids", MAX_EVENT_IDENTITIES),
    ("resource_ids", MAX_EVENT_IDENTITIES),
))
def test_inventory_bounds(field, maximum):
    event, _, _ = fixture()

    values = tuple(f"identity-{index}" for index in range(maximum))

    changed = replace(event, **{field: values})

    assert len(getattr(changed, field)) == maximum

    with pytest.raises(ValueError):
        replace(event, **{
            field: values+("overflow",),
        })


def test_inventory_order_normalization():
    event, _, _ = fixture()

    assert replace(
        event,
        evidence_event_ids=("event-2", "event-1"),
    ) == event


@pytest.mark.parametrize("state", tuple(
    state for state in Evidence
    if state is not Evidence.CURRENT_REFERENCE
))
@pytest.mark.parametrize("field,value", (
    ("evidence_event_ids", ("event-1", "event-2")),
    ("resource_ids", ("resource-one",)),
    ("valid_until", NOW+timedelta(seconds=30)),
))
def test_invalid_evidence_cannot_claim_reviewable_inventory(
    state, field, value,
):
    event, _, _ = fixture(state)

    with pytest.raises(ValueError):
        replace(event, **{field: value})


@pytest.mark.parametrize("field,value", (
    ("reason_codes", ()),
    ("evidence_event_ids", ()),
    ("evidence_event_ids", ("one-event",)),
    ("resource_ids", ()),
    ("valid_until", None),
    ("valid_until", NOW),
    ("valid_until", NOW-timedelta(seconds=1)),
    ("valid_until", NOW+MAX_EVENT_VALIDITY),
))
def test_current_evidence_requirements(field, value):
    event, _, _ = fixture()

    with pytest.raises(ValueError):
        replace(event, **{field: value})


@pytest.mark.parametrize("seconds,expected", (
    (0, State.CURRENT_REFERENCE),
    (1, State.CURRENT_REFERENCE),
    (29, State.CURRENT_REFERENCE),
    (30, State.STALE),
    (31, State.STALE),
    (61, State.STALE),
))
def test_reference_expiration(seconds, expected):
    result = assess(
        evaluated_at=NOW+timedelta(seconds=seconds),
    )

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize("state", tuple(Evidence))
def test_future_reference_rejected(state):
    result = assess(
        fixture(state),
        evaluated_at=NOW-timedelta(seconds=1),
    )

    assert result.state is State.REJECTED
    denied(result)


def test_event_chronology():
    event, _, _ = fixture()

    with pytest.raises(ValueError):
        replace(
            event,
            observed_at=NOW+timedelta(seconds=1),
        )


def test_alert_predates_event():
    event, alert, _ = fixture()

    changed = replace(
        alert,
        created_at=NOW-timedelta(seconds=1),
    )

    result = assess((
        event,
        changed,
        SecurityEventReference(event, changed),
    ))

    assert result.state is State.CONFLICTING
    assert "ALERT_PREDATES_EVENT" in result.reason_codes
    denied(result)


@pytest.mark.parametrize("field,value", (
    ("event_id", "other-event"),
    ("event_revision", 2),
    ("review_id", "other-review"),
    ("review_revision", 3),
    ("correlation_id", "other-correlation"),
    ("reason_codes", ("OTHER_REASON",)),
    ("resource_ids", ("other-resource",)),
    ("evidence_event_ids", ("event-1", "event-3")),
))
def test_independent_event_reference(field, value):
    event, alert, reference = fixture()

    result = assess((
        replace(event, **{field: value}),
        alert,
        reference,
    ))

    assert result.state is State.CONFLICTING
    assert "EVENT_REFERENCE_MISMATCH" in result.reason_codes
    denied(result)


@pytest.mark.parametrize("field,value", (
    ("alert_id", "other-alert"),
    ("alert_revision", 2),
    ("event_id", "other-event"),
    ("event_revision", 2),
    ("purpose", Purpose.EVIDENCE_REFRESH),
))
def test_independent_alert_reference(field, value):
    event, alert, reference = fixture()

    result = assess((
        event,
        replace(alert, **{field: value}),
        reference,
    ))

    assert result.state is State.CONFLICTING
    denied(result)


def test_rejection_precedes_conflict():
    event, alert, reference = fixture()

    changed = replace(
        alert,
        event_id="different-event",
        created_at=NOW+timedelta(seconds=1),
    )

    result = assess((event, changed, reference))

    assert result.state is State.REJECTED
    assert "ALERT_FROM_FUTURE" in result.reason_codes
    assert "EVENT_ID_MISMATCH" in result.reason_codes
    denied(result)


def test_conflict_precedes_stale():
    event, alert, reference = fixture()

    result = assess(
        (
            event,
            replace(alert, alert_id="different-alert"),
            reference,
        ),
        evaluated_at=NOW+timedelta(seconds=31),
    )

    assert result.state is State.CONFLICTING
    assert "REVIEW_VALIDITY_EXPIRED" in result.reason_codes
    denied(result)


def test_stale_precedes_missing_evidence():
    _, alert, reference = fixture()

    result = assess(
        (None, alert, reference),
        evaluated_at=NOW+timedelta(seconds=31),
    )

    assert result.state is State.STALE
    assert "MISSING_EVENT" in result.reason_codes
    denied(result)


@pytest.mark.parametrize("value", (
    datetime(2026, 1, 1, 12),
    None,
    "2026-01-01T12:00:00Z",
))
def test_invalid_timestamps(value):
    event, alert, _ = fixture()

    for record, field in (
        (event, "observed_at"),
        (event, "recorded_at"),
        (alert, "created_at"),
    ):
        with pytest.raises(ValueError):
            replace(record, **{field: value})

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
    event, alert, reference = fixture()

    zone = timezone(timedelta(hours=offset))

    changed_event = replace(
        event,
        observed_at=event.observed_at.astimezone(zone),
        recorded_at=event.recorded_at.astimezone(zone),
        valid_until=event.valid_until.astimezone(zone),
    )

    changed_alert = replace(
        alert,
        created_at=alert.created_at.astimezone(zone),
    )

    assert changed_event == event
    assert changed_alert == alert

    assert assess(
        (changed_event, changed_alert, reference),
        evaluated_at=NOW.astimezone(zone),
    ) == assess()


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", (
    "event", "alert", "reference", "assessment",
))
def test_immutable_authority_boundary(field, kind):
    event, alert, reference = fixture()

    record = {
        "event": event,
        "alert": alert,
        "reference": reference,
        "assessment": assess(),
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(record, field, True)

    assert getattr(record, field) is False


@pytest.mark.parametrize("state", tuple(Evidence))
def test_no_security_claim_from_reference_consistency(state):
    event, alert, reference = fixture(state)
    result = assess((event, alert, reference))

    assert result.reference_consistent
    assert EVENT_SCHEMA_VERSION == 1

    for record in (event, alert, reference, result):
        denied(record)
