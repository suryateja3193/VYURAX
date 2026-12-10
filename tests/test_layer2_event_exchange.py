"""Offline exchange-reference safeguard regression."""

import sqlite3

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.event_exchange import EventExchange

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
)

from backend.app.core.layer2_security_event import (
    EventEvidenceState as Evidence,
    SecurityEventReference,
)

from backend.app.core.layer2_event_persistence import (
    SecurityEventPersistence,
    PersistenceIntegrityError,
)

from backend.app.core.layer2_alert_lifecycle import (
    AlertLifecycleState as LifecycleState,
    binding_from_stored_event,
    open_alert,
)

from backend.app.core.layer2_event_exchange import (
    EXCHANGE_SCHEMA_VERSION,
    ExchangeRoute,
    ExchangeReference,
    ExchangeAssessmentState as State,
    prepare_exchange_handoff,
    revalidate_exchange_handoff,
)

from test_layer2_event_persistence import records, NOW

from test_layer2_alert_lifecycle import advance


AGE = timedelta(seconds=60)

AUTHORITY_FIELDS = (
    "execution_authorized",
    "communication_authorized",
    "source_authenticated",
    "analyst_authenticated",
    "threat_confirmed",
    "automatic_response_authorized",
    "firewall_modification_authorized",
    "quarantine_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "delivery_verified",
    "signature_verified",
    "replay_protection_verified",
    "lifecycle_persistence_verified",
    "operational_route_verified",
)


@pytest.fixture
def repository(tmp_path):
    with closing(
        sqlite3.connect(tmp_path / "exchange.sqlite3")
    ) as connection:
        repo = SecurityEventPersistence(connection)
        repo.initialize()
        yield repo


def fixture(
    repository,
    formation=Formation.PRIMARY,
    role="ACTIVE",
    evidence=Evidence.CURRENT_REFERENCE,
    lifecycle_state=LifecycleState.OPEN,
):
    event, alert = records(evidence)

    inserted = repository.store(event, alert)

    lifecycle = open_alert(
        repository,
        binding=binding_from_stored_event(inserted.record),
        opened_at=NOW,
    )

    for target in (
        LifecycleState.ACKNOWLEDGED,
        LifecycleState.UNDER_REVIEW,
        LifecycleState.CLOSED,
    ):
        if lifecycle.state is lifecycle_state:
            break

        lifecycle = advance(repository, lifecycle, target)

    target = (
        Formation.SECONDARY
        if formation is Formation.PRIMARY
        else Formation.PRIMARY
    )

    route = ExchangeRoute(
        formation,
        target,
        f"L2-{formation.value}-{role}",
    )

    reference = ExchangeReference(
        route,
        SecurityEventReference(event, alert),
        lifecycle,
    )

    return {
        "route": route,
        "lifecycle": lifecycle,
        "reference": reference,
        "evaluated_at": NOW+timedelta(seconds=5),
        "maximum_age": AGE,
    }


def prepare(repository, value=None, **changes):
    arguments = dict(value or fixture(repository))
    arguments.update(changes)

    return prepare_exchange_handoff(
        repository, **arguments,
    )


def revalidate(repository, handoff, value, **changes):
    arguments = dict(value)
    arguments.update(changes)

    return revalidate_exchange_handoff(
        handoff, repository, **arguments,
    )


def denied(record):
    assert record.reference_decision is ReferenceDecision.DENY
    assert record.human_review_required is True

    for name in AUTHORITY_FIELDS:
        assert getattr(record, name) is False


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("lifecycle_state", tuple(LifecycleState))
def test_formation_lifecycle_matrix(
    repository, formation, role, lifecycle_state,
):
    value = fixture(
        repository, formation, role,
        lifecycle_state=lifecycle_state,
    )

    result = prepare(repository, value)

    if lifecycle_state is LifecycleState.CLOSED:
        assert result.state is State.REJECTED
        assert result.handoff is None
        assert "CLOSED_ALERT" in result.reason_codes

    else:
        assert result.state is State.CURRENT_REFERENCE
        handoff = result.handoff

        assert handoff.route == value["route"]
        assert handoff.binding == value["lifecycle"].binding
        assert handoff.lifecycle_revision == value["lifecycle"].revision
        assert handoff.valid_until == NOW+timedelta(seconds=30)

        denied(handoff)

        assert revalidate(
            repository, handoff, value
        ).handoff == handoff

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("evidence", tuple(Evidence))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
def test_evidence_state_exchange_scope(
    repository, formation, evidence, role,
):
    value = fixture(repository, formation, role, evidence)
    result = prepare(repository, value)

    if evidence is Evidence.CURRENT_REFERENCE:
        assert result.reference_consistent

    else:
        assert result.state is State.REJECTED
        assert result.handoff is None
        assert "NONCURRENT_THREAT_EVIDENCE" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
def test_same_formation_rejected(formation):
    with pytest.raises(ValueError):
        ExchangeRoute(
            formation,
            formation,
            f"L2-{formation.value}-ACTIVE",
        )


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("component", (
    "L1-PRIMARY-ACTIVE",
    "L3-SECONDARY-STANDBY",
    "unknown-component",
    "",
    None,
    True,
))
def test_invalid_source_component(formation, component):
    target = (
        Formation.SECONDARY
        if formation is Formation.PRIMARY
        else Formation.PRIMARY
    )

    with pytest.raises(ValueError):
        ExchangeRoute(formation, target, component)


@pytest.mark.parametrize("formation", tuple(Formation))
def test_opposite_component_binding_rejected(formation):
    target = (
        Formation.SECONDARY
        if formation is Formation.PRIMARY
        else Formation.PRIMARY
    )

    with pytest.raises(ValueError):
        ExchangeRoute(
            formation, target,
            f"L2-{target.value}-ACTIVE",
        )


@pytest.mark.parametrize("value", (
    None, True, "PRIMARY", "primary", 1,
))
def test_strict_formation_type(value):
    with pytest.raises(ValueError):
        ExchangeRoute(
            value,
            Formation.SECONDARY,
            "L2-PRIMARY-ACTIVE",
        )


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
def test_existing_exchange_route_format(
    repository, formation, role,
):
    value = fixture(repository, formation, role)
    result = prepare(repository, value)
    handoff = result.handoff

    payload = handoff.reference_payload()

    assert payload["source_formation"] == formation.value.lower()

    assert payload["source_formation"] in (
        EventExchange.VALID_FORMATIONS
    )

    assert payload["target_formation"] in (
        EventExchange.VALID_FORMATIONS
    )

    assert payload["source_formation"] != payload["target_formation"]
    assert payload["layer_id"] == 2
    assert payload["execution_authorized"] is False
    assert payload["communication_authorized"] is False
    assert "signature" not in payload

    payload["reference"]["binding"]["event_id"] = "tampered"

    assert handoff.reference_payload() != payload

    denied(handoff)


@pytest.mark.parametrize("seconds,expected", (
    (0, State.CURRENT_REFERENCE),
    (1, State.CURRENT_REFERENCE),
    (5, State.CURRENT_REFERENCE),
    (29, State.CURRENT_REFERENCE),
    (30, State.STALE),
    (31, State.STALE),
    (60, State.STALE),
    (61, State.STALE),
))
def test_event_expiration(repository, seconds, expected):
    value = fixture(repository)

    result = prepare(
        repository,
        value,
        evaluated_at=NOW+timedelta(seconds=seconds),
    )

    assert result.state is expected

    if expected is not State.CURRENT_REFERENCE:
        assert result.handoff is None

    denied(result)


@pytest.mark.parametrize("seconds", (1, 2, 5, 10, 20, 25))
def test_requested_handoff_expiry(repository, seconds):
    value = fixture(repository)

    result = prepare(
        repository, value,
        requested_validity=timedelta(seconds=seconds),
    )

    assert result.handoff.valid_until == (
        value["evaluated_at"]+timedelta(seconds=seconds)
    )


@pytest.mark.parametrize("seconds", (26, 30, 60, 300))
def test_handoff_cannot_extend_event_validity(repository, seconds):
    value = fixture(repository)

    result = prepare(
        repository, value,
        requested_validity=timedelta(seconds=seconds),
    )

    assert result.handoff.valid_until == NOW+timedelta(seconds=30)


@pytest.mark.parametrize("seconds,expected", (
    (5, State.CURRENT_REFERENCE),
    (6, State.CURRENT_REFERENCE),
    (9, State.CURRENT_REFERENCE),
    (10, State.STALE),
    (11, State.STALE),
))
def test_revalidation_does_not_extend_expiration(
    repository, seconds, expected,
):
    value = fixture(repository)

    original = prepare(
        repository, value,
        requested_validity=timedelta(seconds=5),
    ).handoff

    result = revalidate(
        repository, original, value,
        evaluated_at=NOW+timedelta(seconds=seconds),
    )

    assert result.state is expected

    if expected is State.CURRENT_REFERENCE:
        assert result.handoff == original
    else:
        assert result.handoff is None


@pytest.mark.parametrize("value", (
    timedelta(0), timedelta(seconds=-1),
    timedelta(seconds=301), None, True, "30",
))
def test_invalid_requested_validity(repository, value):
    arguments = fixture(repository)

    with pytest.raises(ValueError):
        prepare(
            repository, arguments,
            requested_validity=value,
        )


@pytest.mark.parametrize("value", (
    timedelta(0), timedelta(seconds=-1),
    timedelta(days=2), None, True, "60",
))
def test_invalid_maximum_age(repository, value):
    arguments = fixture(repository)

    with pytest.raises(ValueError):
        prepare(
            repository, arguments,
            maximum_age=value,
        )


@pytest.mark.parametrize("value", (
    None, "2026-01-01",
    datetime(2026, 1, 1, 12),
))
def test_invalid_evaluation_time(repository, value):
    arguments = fixture(repository)

    with pytest.raises(ValueError):
        prepare(
            repository, arguments,
            evaluated_at=value,
        )


def test_future_lifecycle_rejected(repository):
    value = fixture(
        repository,
        lifecycle_state=LifecycleState.UNDER_REVIEW,
    )

    result = prepare(
        repository, value,
        evaluated_at=NOW,
    )

    assert result.state is State.REJECTED
    assert "FUTURE_LIFECYCLE_EVIDENCE" in result.reason_codes


def test_route_reference_conflict(repository):
    value = fixture(repository)

    changed = replace(
        value["route"],
        source_component_id="L2-PRIMARY-STANDBY",
    )

    result = prepare(repository, value, route=changed)

    assert result.state is State.CONFLICTING
    assert "ROUTE_REFERENCE_MISMATCH" in result.reason_codes


def test_lifecycle_reference_conflict(repository):
    value = fixture(repository)

    changed = advance(
        repository,
        value["lifecycle"],
        LifecycleState.ACKNOWLEDGED,
    )

    result = prepare(
        repository, value, lifecycle=changed,
    )

    assert result.state is State.CONFLICTING


@pytest.mark.parametrize("revision", (2, 3, 8, 100))
def test_superseded_event_rejected(repository, revision):
    value = fixture(repository)
    original = prepare(repository, value).handoff

    repository.store(*records(revision=revision))

    result = revalidate(repository, original, value)

    assert result.state in (State.CONFLICTING, State.STALE)
    assert result.handoff is None
    assert "SUPERSEDED_EVENT_REVISION" in result.reason_codes


def test_missing_persisted_event(repository):
    value = fixture(repository)

    event, alert = records()

    event = replace(event, event_id="missing-event")
    alert = replace(alert, event_id="missing-event")

    reference = replace(
        value["reference"],
        event_reference=SecurityEventReference(event, alert),
    )

    result = prepare(
        repository, value, reference=reference,
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.handoff is None
    assert "PERSISTED_EVENT_MISSING" in result.reason_codes


@pytest.mark.parametrize("field,value", (
    ("payload_sha256", "0"*64),
    ("alert_id", "different-alert"),
))
def test_persisted_binding_conflict(repository, field, value):
    arguments = fixture(repository)

    changed = replace(
        arguments["lifecycle"],
        binding=replace(
            arguments["lifecycle"].binding,
            **{field: value},
        ),
    )

    reference = replace(
        arguments["reference"],
        lifecycle_reference=changed,
    )

    result = prepare(
        repository, arguments,
        lifecycle=changed, reference=reference,
    )

    assert result.state is State.CONFLICTING
    assert result.handoff is None


@pytest.mark.parametrize("field,value", (
    ("handoff_id", "different-handoff"),
    ("lifecycle_revision", 2),
    ("lifecycle_fingerprint", "0"*64),
))
def test_handoff_tampering_detected(repository, field, value):
    arguments = fixture(repository)
    original = prepare(repository, arguments).handoff

    changed = replace(original, **{field: value})

    result = revalidate(repository, changed, arguments)

    assert result.state is State.CONFLICTING
    assert result.handoff is None


def test_extended_handoff_validity_rejected(repository):
    arguments = fixture(repository)
    original = prepare(repository, arguments).handoff

    changed = replace(
        original,
        valid_until=NOW+timedelta(seconds=31),
    )

    result = revalidate(repository, changed, arguments)

    assert result.state is State.CONFLICTING


def test_future_handoff_rejected(repository):
    arguments = fixture(repository)
    original = prepare(repository, arguments).handoff

    changed = replace(
        original,
        prepared_at=NOW+timedelta(seconds=6),
    )

    result = revalidate(repository, changed, arguments)

    assert result.state is State.REJECTED


def test_handoff_predates_evidence(repository):
    arguments = fixture(repository)
    original = prepare(repository, arguments).handoff

    changed = replace(
        original,
        prepared_at=NOW-timedelta(seconds=1),
    )

    result = revalidate(repository, changed, arguments)

    assert result.state is State.REJECTED


def test_lifecycle_revision_invalidates_handoff(repository):
    arguments = fixture(repository)
    original = prepare(repository, arguments).handoff

    changed = advance(
        repository,
        arguments["lifecycle"],
        LifecycleState.ACKNOWLEDGED,
    )

    reference = replace(
        arguments["reference"],
        lifecycle_reference=changed,
    )

    result = revalidate(
        repository, original, arguments,
        lifecycle=changed, reference=reference,
    )

    assert result.state is State.CONFLICTING


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_timezone_normalization(repository, offset):
    arguments = fixture(repository)
    original = prepare(repository, arguments)

    zone = timezone(timedelta(hours=offset))

    result = prepare(
        repository, arguments,
        evaluated_at=arguments["evaluated_at"].astimezone(zone),
    )

    assert original == result


def test_stable_handoff_identity(repository):
    arguments = fixture(repository)
    first = prepare(repository, arguments).handoff

    later = prepare(
        repository, arguments,
        evaluated_at=NOW+timedelta(seconds=6),
    ).handoff

    assert first.handoff_id == later.handoff_id
    assert first != later


def test_route_changes_handoff_identity(repository):
    arguments = fixture(repository)
    first = prepare(repository, arguments).handoff

    changed = replace(
        arguments["route"],
        source_component_id="L2-PRIMARY-STANDBY",
    )

    reference = replace(
        arguments["reference"], route=changed,
    )

    second = prepare(
        repository, arguments,
        route=changed, reference=reference,
    ).handoff

    assert first.handoff_id != second.handoff_id


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", (
    "route", "reference", "handoff", "assessment",
))
def test_immutable_authority(repository, field, kind):
    arguments = fixture(repository)
    result = prepare(repository, arguments)

    value = {
        "route": arguments["route"],
        "reference": arguments["reference"],
        "handoff": result.handoff,
        "assessment": result,
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(value, field, True)

    assert getattr(value, field) is False


def test_repository_integrity_failure_propagates(
    repository, monkeypatch,
):
    arguments = fixture(repository)

    def corrupt(*args, **kwargs):
        raise PersistenceIntegrityError(
            "Synthetic persistence integrity failure"
        )

    monkeypatch.setattr(repository, "retrieve", corrupt)

    with pytest.raises(PersistenceIntegrityError):
        prepare(repository, arguments)


def test_no_delivery_or_signing(repository, monkeypatch):
    def prohibited(*args, **kwargs):
        raise AssertionError("Unexpected event delivery")

    monkeypatch.setattr(
        EventExchange, "deliver", prohibited,
    )

    arguments = fixture(repository)
    result = prepare(repository, arguments)

    assert result.reference_consistent
    assert EXCHANGE_SCHEMA_VERSION == 1

    denied(result)
    denied(result.handoff)


def test_preparation_does_not_modify_event(repository):
    arguments = fixture(repository)
    event_id = arguments["lifecycle"].binding.event_id
    before = repository.retrieve(event_id)

    result = prepare(repository, arguments)

    assert result.reference_consistent
    assert repository.retrieve(event_id) == before
    assert result.lifecycle_persistence_verified is False
