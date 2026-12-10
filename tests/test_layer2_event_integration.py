"""Final Major Step 9 offline integration regression."""

import sqlite3

from contextlib import closing
from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.event_exchange import EventExchange
from backend.app.core.event_manager import EventManager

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
    PersistenceDisposition,
)

from backend.app.core.layer2_alert_lifecycle import (
    AlertLifecycleState,
    TransitionDisposition,
    binding_from_stored_event,
    open_alert,
)

from backend.app.core.layer2_event_exchange import (
    ExchangeRoute,
    ExchangeReference,
    ExchangeAssessmentState,
    prepare_exchange_handoff,
    revalidate_exchange_handoff,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from test_layer2_access_policy import NOW, AGE

from test_layer2_event_conversion import (
    prepare as convert,
    with_verifications,
)

from test_layer2_alert_lifecycle import (
    request,
    apply,
)


def route_for(formation, role):
    target = (
        Formation.SECONDARY
        if formation is Formation.PRIMARY
        else Formation.PRIMARY
    )

    return ExchangeRoute(
        formation,
        target,
        f"L2-{formation.value}-{role}",
    )


def no_authority(value):
    assert value.execution_authorized is False
    assert value.reference_decision is ReferenceDecision.DENY
    assert value.human_review_required is True


def advance_to(repository, lifecycle, target):
    for state in (
        AlertLifecycleState.ACKNOWLEDGED,
        AlertLifecycleState.UNDER_REVIEW,
        AlertLifecycleState.CLOSED,
    ):
        if lifecycle.state is target:
            break

        transition = request(lifecycle, state)
        result = apply(repository, lifecycle, transition)

        assert result.disposition is TransitionDisposition.APPLIED

        no_authority(result)

        lifecycle = result.lifecycle

    assert lifecycle.state is target
    return lifecycle


@pytest.mark.parametrize("first", tuple(Verification))
@pytest.mark.parametrize("second", tuple(Verification))
@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize(
    "lifecycle_state", tuple(AlertLifecycleState)
)
def test_complete_event_alert_exchange_pipeline(
    tmp_path, first, second, formation, role, lifecycle_state,
):
    path = tmp_path / "integration.sqlite3"

    prepared = convert(
        with_verifications((first, second))
    )

    event, alert = prepared.event, prepared.alert

    no_authority(prepared)

    with closing(sqlite3.connect(path)) as connection:
        repository = SecurityEventPersistence(connection)
        repository.initialize()

        inserted = repository.store(event, alert)

        assert (
            inserted.disposition
            is PersistenceDisposition.INSERTED
        )

        no_authority(inserted)
        no_authority(inserted.record)

        fingerprint = inserted.record.payload_sha256

    with closing(sqlite3.connect(path)) as connection:
        repository = SecurityEventPersistence(connection)

        stored = repository.retrieve(event.event_id)

        assert stored.event == event
        assert stored.alert == alert
        assert stored.payload_sha256 == fingerprint

        duplicate = repository.store(event, alert)

        assert (
            duplicate.disposition
            is PersistenceDisposition.DUPLICATE
        )

        assert duplicate.record == stored

        lifecycle = open_alert(
            repository,
            binding=binding_from_stored_event(stored),
            opened_at=NOW,
        )

        lifecycle = advance_to(
            repository,
            lifecycle,
            lifecycle_state,
        )

        route = route_for(formation, role)

        reference = ExchangeReference(
            route,
            SecurityEventReference(event, alert),
            lifecycle,
        )

        arguments = {
            "route": route,
            "lifecycle": lifecycle,
            "reference": reference,
            "evaluated_at": NOW+timedelta(seconds=5),
            "maximum_age": AGE,
        }

        result = prepare_exchange_handoff(
            repository, **arguments
        )

        eligible = (
            event.evidence_state is Evidence.CURRENT_REFERENCE
            and lifecycle_state is not AlertLifecycleState.CLOSED
        )

        if eligible:
            assert result.reference_consistent
            assert result.handoff is not None

            handoff = result.handoff

            assert handoff.binding.payload_sha256 == fingerprint
            assert handoff.lifecycle_revision == lifecycle.revision
            assert handoff.valid_until <= event.valid_until

            payload = handoff.reference_payload()

            assert payload["layer_id"] == 2
            assert payload["source_formation"] == (
                formation.value.lower()
            )

            assert payload["target_formation"] in (
                EventExchange.VALID_FORMATIONS
            )

            assert payload["source_formation"] != (
                payload["target_formation"]
            )

            assert payload["communication_authorized"] is False
            assert payload["execution_authorized"] is False
            assert handoff.delivery_verified is False
            assert handoff.signature_verified is False

            no_authority(handoff)

            revalidated = revalidate_exchange_handoff(
                handoff, repository, **arguments
            )

            assert revalidated.handoff == handoff

        else:
            assert (
                result.state
                is ExchangeAssessmentState.REJECTED
            )

            assert result.handoff is None

        for transition in lifecycle.history:
            replay = apply(
                repository, lifecycle, transition
            )

            assert (
                replay.disposition
                is TransitionDisposition.DUPLICATE
            )

            assert replay.lifecycle == lifecycle

        assert repository.retrieve(event.event_id) == stored
        assert result.communication_authorized is False
        assert result.delivery_verified is False
        assert result.threat_confirmed is False

        no_authority(result)
        no_authority(lifecycle)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("seconds", (5, 6, 10, 29, 30, 31, 60))
def test_pipeline_freshness(tmp_path, formation, role, seconds):
    prepared = convert()

    with closing(
        sqlite3.connect(tmp_path / "freshness.sqlite3")
    ) as connection:
        repository = SecurityEventPersistence(connection)
        repository.initialize()

        stored = repository.store(
            prepared.event, prepared.alert
        ).record

        lifecycle = open_alert(
            repository,
            binding=binding_from_stored_event(stored),
            opened_at=NOW,
        )

        route = route_for(formation, role)

        reference = ExchangeReference(
            route,
            SecurityEventReference(
                prepared.event, prepared.alert
            ),
            lifecycle,
        )

        result = prepare_exchange_handoff(
            repository,
            route=route,
            lifecycle=lifecycle,
            reference=reference,
            evaluated_at=NOW+timedelta(seconds=seconds),
            maximum_age=AGE,
        )

        if seconds < 30:
            assert result.reference_consistent
        else:
            assert result.state is ExchangeAssessmentState.STALE
            assert result.handoff is None

        no_authority(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("field,value", (
    ("handoff_id", "different-handoff"),
    ("lifecycle_revision", 2),
    ("lifecycle_fingerprint", "0"*64),
))
def test_pipeline_handoff_integrity(
    tmp_path, formation, role, field, value,
):
    prepared = convert()

    with closing(
        sqlite3.connect(tmp_path / "integrity.sqlite3")
    ) as connection:
        repository = SecurityEventPersistence(connection)
        repository.initialize()

        stored = repository.store(
            prepared.event, prepared.alert
        ).record

        lifecycle = open_alert(
            repository,
            binding=binding_from_stored_event(stored),
            opened_at=NOW,
        )

        route = route_for(formation, role)

        arguments = {
            "route": route,
            "lifecycle": lifecycle,
            "reference": ExchangeReference(
                route,
                SecurityEventReference(
                    prepared.event, prepared.alert
                ),
                lifecycle,
            ),
            "evaluated_at": NOW+timedelta(seconds=5),
            "maximum_age": AGE,
        }

        handoff = prepare_exchange_handoff(
            repository, **arguments
        ).handoff

        changed = replace(
            handoff, **{field: value}
        )

        result = revalidate_exchange_handoff(
            changed, repository, **arguments
        )

        assert result.state is ExchangeAssessmentState.CONFLICTING
        assert result.handoff is None

        no_authority(result)


@pytest.mark.parametrize("formation", tuple(Formation))
def test_no_legacy_signing_or_delivery(
    tmp_path, formation, monkeypatch,
):
    def prohibited(*args, **kwargs):
        raise AssertionError("Unexpected operational action")

    monkeypatch.setattr(
        EventManager, "create_event", prohibited
    )

    monkeypatch.setattr(
        EventManager, "receive_event", prohibited
    )

    monkeypatch.setattr(
        EventExchange, "deliver", prohibited
    )

    prepared = convert()

    with closing(
        sqlite3.connect(tmp_path / "offline.sqlite3")
    ) as connection:
        repository = SecurityEventPersistence(connection)
        repository.initialize()

        stored = repository.store(
            prepared.event, prepared.alert
        ).record

        lifecycle = open_alert(
            repository,
            binding=binding_from_stored_event(stored),
            opened_at=NOW,
        )

        route = route_for(formation, "ACTIVE")

        result = prepare_exchange_handoff(
            repository,
            route=route,
            lifecycle=lifecycle,
            reference=ExchangeReference(
                route,
                SecurityEventReference(
                    prepared.event, prepared.alert
                ),
                lifecycle,
            ),
            evaluated_at=NOW+timedelta(seconds=5),
            maximum_age=AGE,
        )

        assert result.reference_consistent
        assert result.communication_authorized is False
        assert result.delivery_verified is False

        no_authority(result)
