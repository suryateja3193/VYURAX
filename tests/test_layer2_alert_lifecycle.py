"""Offline alert lifecycle and durable-event integration tests."""

import sqlite3

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_security_event import (
    EventEvidenceState as Evidence,
)

from backend.app.core.layer2_event_persistence import (
    SecurityEventPersistence,
    PersistenceDisposition,
    PersistenceIntegrityError,
)

from backend.app.core.layer2_alert_lifecycle import (
    LIFECYCLE_SCHEMA_VERSION,
    AlertBinding,
    AlertLifecycle,
    AlertLifecycleState as State,
    AlertReviewDisposition as Review,
    AlertTransition,
    TransitionDisposition as Disposition,
    apply_alert_transition,
    binding_from_stored_event,
    open_alert,
)

from test_layer2_event_persistence import records, NOW

from test_layer2_event_conversion import prepare


AUTHORITY_FIELDS = (
    "execution_authorized",
    "analyst_authenticated",
    "threat_confirmed",
    "remediation_verified",
    "automatic_response_authorized",
    "lifecycle_persistence_verified",
    "delivery_verified",
)


@pytest.fixture
def repository(tmp_path):
    with closing(
        sqlite3.connect(tmp_path / "lifecycle.sqlite3")
    ) as connection:
        repo = SecurityEventPersistence(connection)
        repo.initialize()
        yield repo


def opened(repository, state=Evidence.CURRENT_REFERENCE):
    stored = repository.store(*records(state))

    assert stored.disposition is PersistenceDisposition.INSERTED

    binding = binding_from_stored_event(stored.record)

    return open_alert(
        repository,
        binding=binding,
        opened_at=NOW,
    )


def request(lifecycle, target=State.ACKNOWLEDGED, **changes):
    arguments = {
        "transition_id": f"transition-{lifecycle.revision}",
        "binding": lifecycle.binding,
        "expected_revision": lifecycle.revision,
        "target_state": target,
        "reviewer_reference": "synthetic-reviewer",
        "requested_at": NOW+timedelta(
            seconds=lifecycle.revision
        ),
        "reason_code": "REFERENCE_REVIEW",
        "review_disposition": (
            Review.REVIEW_COMPLETED
            if target is State.CLOSED else None
        ),
    }

    arguments.update(changes)

    return AlertTransition(**arguments)


def apply(repository, lifecycle, transition, **changes):
    arguments = {
        "reference": lifecycle,
        "repository": repository,
        "evaluated_at": NOW+timedelta(seconds=10),
    }

    arguments.update(changes)

    return apply_alert_transition(
        lifecycle,
        transition,
        **arguments,
    )


def denied(record):
    assert record.reference_decision is ReferenceDecision.DENY
    assert record.human_review_required is True

    for field in AUTHORITY_FIELDS:
        assert getattr(record, field) is False


def advance(repository, lifecycle, target):
    result = apply(
        repository,
        lifecycle,
        request(lifecycle, target),
    )

    assert result.disposition is Disposition.APPLIED
    return result.lifecycle


def at_state(repository, target, evidence=Evidence.CURRENT_REFERENCE):
    lifecycle = opened(repository, evidence)

    for state in (
        State.ACKNOWLEDGED,
        State.UNDER_REVIEW,
        State.CLOSED,
    ):
        if lifecycle.state is target:
            break

        lifecycle = advance(repository, lifecycle, state)

    assert lifecycle.state is target
    return lifecycle


@pytest.mark.parametrize("evidence", tuple(Evidence))
def test_open_reference(repository, evidence):
    lifecycle = opened(repository, evidence)

    assert lifecycle.state is State.OPEN
    assert lifecycle.revision == 1
    assert lifecycle.history == ()
    assert lifecycle.updated_at == NOW
    assert LIFECYCLE_SCHEMA_VERSION == 1

    denied(lifecycle)
    denied(lifecycle.binding)


@pytest.mark.parametrize("evidence", tuple(Evidence))
@pytest.mark.parametrize("initial", tuple(State))
@pytest.mark.parametrize("target", tuple(State))
def test_complete_transition_matrix(
    repository, evidence, initial, target,
):
    lifecycle = at_state(
        repository,
        initial,
        evidence,
    )

    transition = request(lifecycle, target)

    expected_next = {
        State.OPEN: State.ACKNOWLEDGED,
        State.ACKNOWLEDGED: State.UNDER_REVIEW,
        State.UNDER_REVIEW: State.CLOSED,
        State.CLOSED: None,
    }[initial]

    result = apply(
        repository,
        lifecycle,
        transition,
    )

    if target is expected_next:
        assert result.disposition is Disposition.APPLIED
        assert result.lifecycle.state is target
        assert result.lifecycle.revision == lifecycle.revision+1
        assert result.lifecycle.history == (
            lifecycle.history+(transition,)
        )
    else:
        assert result.disposition is Disposition.REJECTED
        assert result.lifecycle == lifecycle

    assert lifecycle.state is initial

    denied(result)
    denied(result.lifecycle)
    denied(transition)


@pytest.mark.parametrize("evidence", tuple(Evidence))
@pytest.mark.parametrize("disposition", tuple(Review))
def test_full_lifecycle(repository, evidence, disposition):
    lifecycle = at_state(
        repository,
        State.UNDER_REVIEW,
        evidence,
    )

    transition = request(
        lifecycle,
        State.CLOSED,
        review_disposition=disposition,
    )

    result = apply(
        repository,
        lifecycle,
        transition,
    )

    assert result.disposition is Disposition.APPLIED
    assert result.lifecycle.state is State.CLOSED
    assert result.lifecycle.revision == 4
    assert len(result.lifecycle.history) == 3

    assert result.lifecycle.history[-1].review_disposition is disposition

    denied(result)
    denied(result.lifecycle)


@pytest.mark.parametrize("evidence", tuple(Evidence))
@pytest.mark.parametrize("position", (0, 1, 2))
def test_exact_historical_replay(repository, evidence, position):
    lifecycle = at_state(
        repository,
        State.CLOSED,
        evidence,
    )

    result = apply(
        repository,
        lifecycle,
        lifecycle.history[position],
    )

    assert result.disposition is Disposition.DUPLICATE
    assert result.lifecycle == lifecycle
    assert len(result.lifecycle.history) == 3

    denied(result)


@pytest.mark.parametrize("position", (0, 1, 2))
@pytest.mark.parametrize("field,value", (
    ("reason_code", "DIFFERENT_REASON"),
    ("reviewer_reference", "different-reviewer"),
    ("expected_revision", 9),
    ("requested_at", NOW+timedelta(seconds=8)),
))
def test_transition_identity_conflict(
    repository, position, field, value,
):
    lifecycle = at_state(repository, State.CLOSED)

    changed = replace(
        lifecycle.history[position],
        **{field: value},
    )

    result = apply(repository, lifecycle, changed)

    assert result.disposition is Disposition.CONFLICTING
    assert result.lifecycle == lifecycle
    assert result.reason_code == "TRANSITION_ID_PAYLOAD_CONFLICT"


@pytest.mark.parametrize("initial", (
    State.ACKNOWLEDGED,
    State.UNDER_REVIEW,
    State.CLOSED,
))
def test_stale_lifecycle_revision(repository, initial):
    lifecycle = at_state(repository, initial)

    transition = request(
        lifecycle,
        expected_revision=lifecycle.revision-1,
    )

    result = apply(repository, lifecycle, transition)

    assert result.disposition is Disposition.STALE
    assert result.lifecycle == lifecycle


@pytest.mark.parametrize("initial", tuple(State))
def test_future_lifecycle_revision(repository, initial):
    lifecycle = at_state(repository, initial)

    transition = request(
        lifecycle,
        expected_revision=lifecycle.revision+1,
    )

    result = apply(repository, lifecycle, transition)

    assert result.disposition is Disposition.CONFLICTING
    assert result.lifecycle == lifecycle


@pytest.mark.parametrize("field,value", (
    ("event_id", "different-event"),
    ("alert_id", "different-alert"),
    ("payload_sha256", "0"*64),
))
def test_transition_binding_conflict(repository, field, value):
    lifecycle = opened(repository)

    transition = request(
        lifecycle,
        binding=replace(
            lifecycle.binding,
            **{field: value},
        ),
    )

    result = apply(repository, lifecycle, transition)

    assert result.disposition is Disposition.CONFLICTING
    assert result.lifecycle == lifecycle


def test_independent_lifecycle_reference(repository):
    lifecycle = opened(repository)
    transition = request(lifecycle)

    result = apply(
        repository,
        lifecycle,
        transition,
        reference=replace(
            lifecycle,
            opened_at=NOW-timedelta(seconds=1),
        ),
    )

    assert result.disposition is Disposition.CONFLICTING
    assert result.reason_code == "LIFECYCLE_REFERENCE_MISMATCH"


@pytest.mark.parametrize("evidence", tuple(Evidence))
@pytest.mark.parametrize("revision", (2, 8, 100))
def test_superseded_event_revision(
    repository, evidence, revision,
):
    lifecycle = opened(repository, evidence)

    inserted = repository.store(
        *records(evidence, revision)
    )

    assert inserted.disposition is PersistenceDisposition.INSERTED

    result = apply(
        repository,
        lifecycle,
        request(lifecycle),
    )

    assert result.disposition is Disposition.SUPERSEDED_EVENT
    assert result.lifecycle == lifecycle

    denied(result)


def test_missing_persisted_event(repository):
    lifecycle = opened(repository)

    changed = replace(
        lifecycle,
        binding=replace(
            lifecycle.binding,
            event_id="missing-event",
        ),
    )

    result = apply(
        repository,
        changed,
        request(changed),
    )

    assert result.disposition is Disposition.MISSING_EVENT
    assert result.lifecycle == changed


@pytest.mark.parametrize("field,value", (
    ("payload_sha256", "0"*64),
    ("alert_id", "unexpected-alert"),
))
def test_persisted_binding_mismatch(repository, field, value):
    lifecycle = opened(repository)

    changed = replace(
        lifecycle,
        binding=replace(
            lifecycle.binding,
            **{field: value},
        ),
    )

    result = apply(
        repository,
        changed,
        request(changed),
    )

    assert result.disposition is Disposition.CONFLICTING


def test_cannot_open_unpersisted_alert(repository):
    lifecycle = opened(repository)

    changed = replace(
        lifecycle.binding,
        event_id="missing-event",
    )

    with pytest.raises(ValueError):
        open_alert(
            repository,
            binding=changed,
            opened_at=NOW,
        )


def test_cannot_open_superseded_alert(repository):
    lifecycle = opened(repository)

    repository.store(*records(revision=2))

    with pytest.raises(ValueError):
        open_alert(
            repository,
            binding=lifecycle.binding,
            opened_at=NOW,
        )


def test_cannot_open_before_alert_creation(repository):
    lifecycle = opened(repository)

    with pytest.raises(ValueError):
        open_alert(
            repository,
            binding=lifecycle.binding,
            opened_at=NOW-timedelta(seconds=1),
        )


def test_future_transition_rejected(repository):
    lifecycle = opened(repository)

    transition = request(
        lifecycle,
        requested_at=NOW+timedelta(seconds=11),
    )

    result = apply(repository, lifecycle, transition)

    assert result.disposition is Disposition.REJECTED
    assert result.lifecycle == lifecycle


def test_backward_transition_time(repository):
    lifecycle = at_state(repository, State.ACKNOWLEDGED)

    transition = request(
        lifecycle,
        State.UNDER_REVIEW,
        requested_at=NOW,
    )

    result = apply(repository, lifecycle, transition)

    assert result.disposition is Disposition.REJECTED


def test_future_lifecycle_rejected(repository):
    lifecycle = opened(repository)

    result = apply(
        repository,
        lifecycle,
        request(lifecycle),
        evaluated_at=NOW-timedelta(seconds=1),
    )

    assert result.disposition is Disposition.REJECTED


@pytest.mark.parametrize("field", (
    "transition_id",
    "reviewer_reference",
    "reason_code",
))
@pytest.mark.parametrize("value", (
    "", " ", "invalid identity", "\x00",
    "x"*257, None, True, 1,
))
def test_invalid_transition_identity(repository, field, value):
    lifecycle = opened(repository)

    with pytest.raises(ValueError):
        request(lifecycle, **{field: value})


@pytest.mark.parametrize("revision", (
    0, -1, True, False, None, "1", 1.0, 2**63,
))
def test_invalid_transition_revision(repository, revision):
    lifecycle = opened(repository)

    with pytest.raises(ValueError):
        request(lifecycle, expected_revision=revision)


@pytest.mark.parametrize("target", (
    None, "CLOSED", True, 1,
))
def test_invalid_target_state(repository, target):
    lifecycle = opened(repository)

    with pytest.raises(ValueError):
        request(lifecycle, target_state=target)


@pytest.mark.parametrize("state", (
    State.OPEN,
    State.ACKNOWLEDGED,
    State.UNDER_REVIEW,
))
@pytest.mark.parametrize("review", tuple(Review))
def test_premature_review_disposition(repository, state, review):
    lifecycle = opened(repository)

    with pytest.raises(ValueError):
        request(
            lifecycle,
            state,
            review_disposition=review,
        )


@pytest.mark.parametrize("value", (
    None, True, "REVIEW_COMPLETED",
))
def test_closure_requires_review_disposition(repository, value):
    lifecycle = opened(repository)

    with pytest.raises(ValueError):
        request(
            lifecycle,
            State.CLOSED,
            review_disposition=value,
        )


@pytest.mark.parametrize("value", (
    datetime(2026, 1, 1, 12),
    None,
    "2026-01-01",
))
def test_invalid_timestamps(repository, value):
    lifecycle = opened(repository)

    with pytest.raises(ValueError):
        request(lifecycle, requested_at=value)

    with pytest.raises(ValueError):
        replace(lifecycle, opened_at=value)

    with pytest.raises(ValueError):
        apply(
            repository,
            lifecycle,
            request(lifecycle),
            evaluated_at=value,
        )


@pytest.mark.parametrize("value", (
    0, 2, True, False, None, "1",
))
def test_invalid_lifecycle_schema(repository, value):
    lifecycle = opened(repository)

    with pytest.raises(ValueError):
        replace(lifecycle, schema_version=value)


@pytest.mark.parametrize("value", (
    "", "0"*63, "0"*65,
    "G"*64, "A"*64, None, True,
))
def test_invalid_binding_fingerprint(repository, value):
    lifecycle = opened(repository)

    with pytest.raises(ValueError):
        replace(
            lifecycle.binding,
            payload_sha256=value,
        )


def test_binding_revision_mismatch(repository):
    lifecycle = opened(repository)

    with pytest.raises(ValueError):
        replace(lifecycle.binding, alert_revision=2)


def test_invalid_history_order(repository):
    lifecycle = at_state(repository, State.CLOSED)

    with pytest.raises(ValueError):
        replace(
            lifecycle,
            history=tuple(reversed(lifecycle.history)),
        )


def test_duplicate_history_identity(repository):
    lifecycle = at_state(repository, State.CLOSED)

    changed = replace(
        lifecycle.history[1],
        transition_id=lifecycle.history[0].transition_id,
    )

    with pytest.raises(ValueError):
        replace(
            lifecycle,
            history=(
                lifecycle.history[0],
                changed,
                lifecycle.history[2],
            ),
        )


def test_history_revision_gap(repository):
    lifecycle = at_state(repository, State.CLOSED)

    changed = replace(
        lifecycle.history[1],
        expected_revision=7,
    )

    with pytest.raises(ValueError):
        replace(
            lifecycle,
            history=(
                lifecycle.history[0],
                changed,
                lifecycle.history[2],
            ),
        )


def test_history_binding_mismatch(repository):
    lifecycle = at_state(repository, State.CLOSED)

    changed = replace(
        lifecycle.history[0],
        binding=replace(
            lifecycle.binding,
            alert_id="different-alert",
        ),
    )

    with pytest.raises(ValueError):
        replace(
            lifecycle,
            history=(changed,)+lifecycle.history[1:],
        )


def test_history_chronology_mismatch(repository):
    lifecycle = at_state(repository, State.CLOSED)

    changed = replace(
        lifecycle.history[1],
        requested_at=NOW,
    )

    with pytest.raises(ValueError):
        replace(
            lifecycle,
            history=(
                lifecycle.history[0],
                changed,
                lifecycle.history[2],
            ),
        )


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_timezone_normalization(repository, offset):
    lifecycle = opened(repository)
    transition = request(lifecycle)
    zone = timezone(timedelta(hours=offset))

    changed = replace(
        transition,
        requested_at=transition.requested_at.astimezone(zone),
    )

    assert changed == transition

    assert apply(
        repository,
        lifecycle,
        changed,
        evaluated_at=(
            NOW+timedelta(seconds=10)
        ).astimezone(zone),
    ) == apply(repository, lifecycle, transition)


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", (
    "binding", "lifecycle", "transition", "result",
))
def test_immutable_authority(repository, field, kind):
    lifecycle = opened(repository)
    transition = request(lifecycle)
    result = apply(repository, lifecycle, transition)

    value = {
        "binding": lifecycle.binding,
        "lifecycle": lifecycle,
        "transition": transition,
        "result": result,
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(value, field, True)

    assert getattr(value, field) is False


@pytest.mark.parametrize("evidence", tuple(Evidence))
def test_duplicate_event_does_not_change_history(repository, evidence):
    lifecycle = opened(repository, evidence)

    lifecycle = advance(
        repository,
        lifecycle,
        State.ACKNOWLEDGED,
    )

    duplicate = repository.store(*records(evidence))

    assert duplicate.disposition is PersistenceDisposition.DUPLICATE

    assert (
        binding_from_stored_event(duplicate.record)
        == lifecycle.binding
    )

    result = apply(
        repository,
        lifecycle,
        lifecycle.history[0],
    )

    assert result.disposition is Disposition.DUPLICATE
    assert result.lifecycle == lifecycle


def test_conversion_persistence_lifecycle_integration(repository):
    prepared = prepare()

    inserted = repository.store(
        prepared.event,
        prepared.alert,
    )

    lifecycle = open_alert(
        repository,
        binding=binding_from_stored_event(inserted.record),
        opened_at=prepared.alert.created_at,
    )

    for target in (
        State.ACKNOWLEDGED,
        State.UNDER_REVIEW,
        State.CLOSED,
    ):
        lifecycle = advance(repository, lifecycle, target)

    assert lifecycle.state is State.CLOSED

    assert repository.retrieve(
        prepared.event.event_id
    ) == inserted.record

    denied(lifecycle)


def test_integrity_failure_propagates(repository, monkeypatch):
    lifecycle = opened(repository)

    def corrupt(*args, **kwargs):
        raise PersistenceIntegrityError(
            "Synthetic integrity failure"
        )

    monkeypatch.setattr(repository, "retrieve", corrupt)

    with pytest.raises(PersistenceIntegrityError):
        apply(
            repository,
            lifecycle,
            request(lifecycle),
        )


def test_lifecycle_reference_is_not_durable_compare_and_swap(repository):
    lifecycle = opened(repository)

    first = request(lifecycle)

    second = replace(
        first,
        transition_id="other-transition",
        reviewer_reference="other-reviewer",
    )

    one = apply(repository, lifecycle, first)
    two = apply(repository, lifecycle, second)

    assert one.disposition is Disposition.APPLIED
    assert two.disposition is Disposition.APPLIED
    assert one.lifecycle != two.lifecycle

    assert one.lifecycle.lifecycle_persistence_verified is False
    assert two.lifecycle.lifecycle_persistence_verified is False
