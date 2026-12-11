from dataclasses import FrozenInstanceError, replace
from datetime import timedelta, timezone
from pathlib import Path
import runpy

import pytest

from backend.app.core.layer3_identity_telemetry import (
    IdentityTelemetryEvent,
    IdentityEventCategory as C,
    IdentityEventOutcome as V,
    TelemetryAvailability as A,
    IdentityResolution as I,
    ProcessingOutcome as O,
    ProcessingReason as R,
    TelemetryEnvelope,
    IdentityTelemetryBatch,
    MAX_EVENTS,
    event_fingerprint,
    process_identity_telemetry,
)


H = runpy.run_path(
    str(Path(__file__).with_name("test_layer3_session_credentials.py"))
)

NOW = H["NOW"]
KEY = H["KEY"]
inventory_at = H["H"]["inventory_at"]


def event(inventory, **changes):
    return replace(
        IdentityTelemetryEvent(
            "event-1",
            "origin-1",
            KEY,
            "correlation-1",
            C.AUTHENTICATION,
            V.OBSERVED,
            inventory.revision,
            NOW - timedelta(seconds=10),
            NOW,
            "observation-1",
        ),
        **changes,
    )


def envelope(item):
    return TelemetryEnvelope(
        item,
        event_fingerprint(item),
    )


def batch(*items):
    return IdentityTelemetryBatch(
        A.AVAILABLE,
        tuple(envelope(item) for item in items),
    )


def run(inventory, value, at=NOW):
    return process_identity_telemetry(value, inventory, at)


def assert_restricted(result):
    for name in (
        "source_provenance_authenticated",
        "event_provenance_authenticated",
        "source_signature_verified",
        "external_identity_verified",
        "threat_absence_established",
        "threat_classification_performed",
        "runtime_persistence_performed",
        "event_delivery_performed",
        "operationally_authorized",
        "operational_execution_authorized",
    ):
        assert getattr(result, name) is False

    assert result.human_review_required is True


def assert_rejected(result, reason):
    assert result.outcome is O.REJECTED
    assert result.availability is A.UNKNOWN
    assert result.reason is reason
    assert result.observations == ()
    assert result.duplicates == 0
    assert result.rejected_event_reference is not None
    assert_restricted(result)


@pytest.mark.parametrize("category", list(C))
@pytest.mark.parametrize("outcome", list(V))
def test_all_reference_telemetry_categories_and_outcomes(category, outcome):
    inventory = inventory_at()

    item = event(
        inventory,
        category=category,
        outcome=outcome,
    )

    result = run(inventory, batch(item))

    assert result.outcome is O.REFERENCE_ACCEPTED
    assert result.availability is A.AVAILABLE
    assert result.reason is R.REFERENCE_ONLY
    assert len(result.observations) == 1
    assert result.observations[0].event == item
    assert result.observations[0].sha256 == event_fingerprint(item)
    assert result.observations[0].identity_resolution is I.KNOWN_REFERENCE
    assert_restricted(result)


@pytest.mark.parametrize(
    "availability,reason",
    [
        (A.UNKNOWN, R.NO_OBSERVATIONS),
        (A.UNAVAILABLE, R.SOURCE_UNAVAILABLE),
    ],
)
def test_absent_telemetry_never_establishes_threat_absence(
    availability, reason
):
    inventory = inventory_at()

    result = run(
        inventory,
        IdentityTelemetryBatch(availability),
    )

    assert result.outcome is O.NO_TELEMETRY
    assert result.availability is availability
    assert result.reason is reason
    assert result.observations == ()
    assert_restricted(result)


@pytest.mark.parametrize(
    "category,outcome",
    [
        (C.AUTHENTICATION, V.FAILED),
        (C.AUTHORIZATION, V.DENIED),
    ],
)
def test_unknown_identity_failure_observation_preserved(category, outcome):
    inventory = inventory_at()

    unknown = replace(KEY, identity_id="unknown-identity")

    item = event(
        inventory,
        subject=unknown,
        category=category,
        outcome=outcome,
    )

    result = run(inventory, batch(item))

    assert result.outcome is O.REFERENCE_ACCEPTED
    assert result.observations[0].identity_resolution is I.UNKNOWN_REFERENCE
    assert result.observations[0].event.subject == unknown
    assert_restricted(result)


def test_empty_available_telemetry_rejected():
    with pytest.raises(ValueError):
        IdentityTelemetryBatch(A.AVAILABLE)


@pytest.mark.parametrize("availability", [A.UNKNOWN, A.UNAVAILABLE])
def test_absent_telemetry_cannot_contain_events(availability):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        IdentityTelemetryBatch(
            availability,
            (envelope(event(inventory)),),
        )


def test_exact_duplicate_is_idempotent_within_batch():
    inventory = inventory_at()
    item = event(inventory)

    result = run(inventory, batch(item, item, item))

    assert result.outcome is O.REFERENCE_ACCEPTED
    assert len(result.observations) == 1
    assert result.duplicates == 2
    assert_restricted(result)


def test_equal_event_id_from_distinct_origins_is_separate():
    inventory = inventory_at()
    first = event(inventory)

    second = replace(
        first,
        origin_reference="origin-2",
    )

    result = run(inventory, batch(first, second))

    assert result.outcome is O.REFERENCE_ACCEPTED
    assert len(result.observations) == 2
    assert result.duplicates == 0
    assert_restricted(result)


@pytest.mark.parametrize(
    "changes",
    [
        {"correlation_reference": "other-correlation"},
        {"evidence_reference": "other-evidence"},
        {"category": C.SESSION},
        {"outcome": V.DENIED},
        {"subject": replace(KEY, identity_id="other-identity")},
        {"occurred_at": NOW - timedelta(seconds=11)},
        {"observed_at": NOW - timedelta(seconds=1)},
    ],
)
def test_conflicting_event_identity_rejects_complete_batch(changes):
    inventory = inventory_at()
    first = event(inventory)
    second = replace(first, **changes)

    assert_rejected(
        run(inventory, batch(first, second)),
        R.CONFLICTING_EVENT_ID,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("event_id", "different-event"),
        ("origin_reference", "different-origin"),
        ("correlation_reference", "different-correlation"),
        ("evidence_reference", "different-evidence"),
        ("category", C.LIFECYCLE),
        ("outcome", V.CHANGED),
        ("subject", replace(KEY, identity_id="different-identity")),
        ("occurred_at", NOW - timedelta(seconds=11)),
        ("observed_at", NOW - timedelta(seconds=1)),
    ],
)
def test_integrity_covers_event_metadata(field, value):
    inventory = inventory_at()
    original = event(inventory)

    altered = replace(original, **{field: value})

    assert event_fingerprint(original) != event_fingerprint(altered)

    value = IdentityTelemetryBatch(
        A.AVAILABLE,
        (
            TelemetryEnvelope(
                altered,
                event_fingerprint(original),
            ),
        ),
    )

    assert_rejected(
        run(inventory, value),
        R.INTEGRITY_MISMATCH,
    )


def test_inventory_revision_is_included_in_integrity():
    inventory = inventory_at()
    original = event(inventory)

    changed = replace(
        original,
        inventory_revision=inventory.revision + 1,
    )

    assert event_fingerprint(original) != event_fingerprint(changed)


def test_timezone_equivalent_events_have_same_fingerprint():
    inventory = inventory_at()
    original = event(inventory)

    offset = timezone(timedelta(hours=5, minutes=30))

    equivalent = replace(
        original,
        occurred_at=original.occurred_at.astimezone(offset),
        observed_at=original.observed_at.astimezone(offset),
    )

    assert event_fingerprint(original) == event_fingerprint(equivalent)


def test_duplicate_timezone_equivalent_observation():
    inventory = inventory_at()
    original = event(inventory)

    offset = timezone(timedelta(hours=-4))

    equivalent = replace(
        original,
        occurred_at=original.occurred_at.astimezone(offset),
        observed_at=original.observed_at.astimezone(offset),
    )

    result = run(inventory, batch(original, equivalent))

    assert result.outcome is O.REFERENCE_ACCEPTED
    assert result.duplicates == 1
    assert len(result.observations) == 1


@pytest.mark.parametrize("offset", [-1, 1])
def test_inventory_revision_binding(offset):
    inventory = inventory_at()

    item = event(
        inventory,
        inventory_revision=inventory.revision + offset,
    )

    assert_rejected(
        run(inventory, batch(item)),
        R.INVENTORY_REVISION_MISMATCH,
    )


@pytest.mark.parametrize("seconds", [299, 300, 301])
def test_freshness_boundary(seconds):
    inventory = inventory_at()
    observed = NOW - timedelta(seconds=seconds)

    item = event(
        inventory,
        occurred_at=observed,
        observed_at=observed,
    )

    result = run(inventory, batch(item))

    if seconds < 300:
        assert result.outcome is O.REFERENCE_ACCEPTED
        assert_restricted(result)
    else:
        assert_rejected(result, R.STALE_OBSERVATION)


def test_fresh_observation_does_not_refresh_old_occurrence():
    inventory = inventory_at()

    item = event(
        inventory,
        occurred_at=NOW - timedelta(seconds=301),
        observed_at=NOW,
    )

    assert_rejected(
        run(inventory, batch(item)),
        R.STALE_OBSERVATION,
    )


def test_future_observation_rejected():
    inventory = inventory_at()

    item = event(
        inventory,
        observed_at=NOW + timedelta(seconds=1),
    )

    assert_rejected(
        run(inventory, batch(item)),
        R.FUTURE_OBSERVATION,
    )


def test_future_occurrence_rejected():
    inventory = inventory_at()
    future = NOW + timedelta(seconds=1)

    item = event(
        inventory,
        occurred_at=future,
        observed_at=future,
    )

    assert_rejected(
        run(inventory, batch(item)),
        R.FUTURE_OBSERVATION,
    )


def test_integrity_mismatch_does_not_publish_partial_batch():
    inventory = inventory_at()

    first = event(inventory)
    second = event(inventory, event_id="event-2")

    value = IdentityTelemetryBatch(
        A.AVAILABLE,
        (
            envelope(first),
            TelemetryEnvelope(second, "0" * 64),
        ),
    )

    result = run(inventory, value)

    assert_rejected(result, R.INTEGRITY_MISMATCH)
    assert result.rejected_event_reference == "event-2"


def test_stale_event_does_not_publish_partial_batch():
    inventory = inventory_at()

    first = event(inventory)

    second = event(
        inventory,
        event_id="event-2",
        occurred_at=NOW - timedelta(seconds=301),
    )

    assert_rejected(
        run(inventory, batch(first, second)),
        R.STALE_OBSERVATION,
    )


def test_correlation_preserved_without_merging_distinct_events():
    inventory = inventory_at()

    first = event(
        inventory,
        category=C.AUTHENTICATION,
    )

    second = event(
        inventory,
        event_id="event-2",
        category=C.AUTHORIZATION,
    )

    result = run(inventory, batch(first, second))

    assert result.outcome is O.REFERENCE_ACCEPTED

    assert [
        item.event for item in result.observations
    ] == [first, second]

    assert all(
        item.event.correlation_reference == "correlation-1"
        for item in result.observations
    )


@pytest.mark.parametrize(
    "field",
    [
        "event_id",
        "origin_reference",
        "correlation_reference",
        "evidence_reference",
    ],
)
@pytest.mark.parametrize(
    "invalid",
    [
        None, True, 1, "", "*", "contains space",
        "control\nvalue", "x" * 129,
    ],
)
def test_invalid_reference_fields(field, invalid):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        event(inventory, **{field: invalid})


@pytest.mark.parametrize(
    "invalid",
    [None, True, 0, -1, "1", 2**63],
)
def test_invalid_inventory_revision(invalid):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        event(inventory, inventory_revision=invalid)


@pytest.mark.parametrize(
    "invalid",
    [None, True, 1, {}, "AUTHENTICATION"],
)
def test_invalid_event_category(invalid):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        event(inventory, category=invalid)


@pytest.mark.parametrize(
    "invalid",
    [None, True, 1, {}, "DENIED"],
)
def test_invalid_event_outcome(invalid):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        event(inventory, outcome=invalid)


@pytest.mark.parametrize("invalid", [None, True, {}, "identity"])
def test_invalid_subject_reference(invalid):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        event(inventory, subject=invalid)


@pytest.mark.parametrize("field", ["occurred_at", "observed_at"])
def test_naive_event_timestamp_rejected(field):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        event(
            inventory,
            **{field: NOW.replace(tzinfo=None)},
        )


def test_naive_evaluation_timestamp_rejected():
    inventory = inventory_at()

    with pytest.raises(ValueError):
        run(
            inventory,
            batch(event(inventory)),
            NOW.replace(tzinfo=None),
        )


def test_observation_cannot_precede_occurrence():
    inventory = inventory_at()

    with pytest.raises(ValueError):
        event(
            inventory,
            observed_at=NOW - timedelta(seconds=11),
        )


@pytest.mark.parametrize(
    "invalid",
    [
        None, True, 1, "", "a" * 63,
        "a" * 65, "g" * 64, "A" * 64,
    ],
)
def test_invalid_integrity_digest(invalid):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        TelemetryEnvelope(event(inventory), invalid)


@pytest.mark.parametrize("invalid", [None, True, {}, [], "event"])
def test_invalid_event_envelope(invalid):
    with pytest.raises(ValueError):
        TelemetryEnvelope(invalid, "a" * 64)


@pytest.mark.parametrize("invalid", [None, True, {}, [], "events"])
def test_invalid_batch_collection(invalid):
    with pytest.raises(ValueError):
        IdentityTelemetryBatch(A.AVAILABLE, invalid)


@pytest.mark.parametrize("invalid", [None, True, {}, "AVAILABLE"])
def test_invalid_availability(invalid):
    with pytest.raises(ValueError):
        IdentityTelemetryBatch(invalid)


def test_batch_size_boundary():
    inventory = inventory_at()

    items = tuple(
        event(inventory, event_id=f"event-{index}")
        for index in range(MAX_EVENTS)
    )

    result = run(inventory, batch(*items))

    assert result.outcome is O.REFERENCE_ACCEPTED
    assert len(result.observations) == MAX_EVENTS


def test_batch_limit_cannot_be_exceeded():
    inventory = inventory_at()
    item = envelope(event(inventory))

    with pytest.raises(ValueError):
        IdentityTelemetryBatch(
            A.AVAILABLE,
            (item,) * (MAX_EVENTS + 1),
        )


def test_invalid_batch_member():
    with pytest.raises(ValueError):
        IdentityTelemetryBatch(A.AVAILABLE, (None,))


@pytest.mark.parametrize("invalid", [None, True, {}, "batch"])
def test_invalid_processing_input(invalid):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        run(inventory, invalid)


def test_event_is_immutable():
    inventory = inventory_at()
    item = event(inventory)

    with pytest.raises(FrozenInstanceError):
        item.outcome = V.SUCCEEDED


def test_result_is_immutable():
    inventory = inventory_at()

    result = run(inventory, batch(event(inventory)))

    with pytest.raises(FrozenInstanceError):
        result.operational_execution_authorized = True


def test_input_inventory_is_not_modified():
    inventory = inventory_at()
    initial_revision = inventory.revision

    item = event(inventory)

    result = run(inventory, batch(item))

    assert result.outcome is O.REFERENCE_ACCEPTED
    assert inventory.revision == initial_revision


def test_reference_schema_has_no_raw_secret_payload_fields():
    inventory = inventory_at()
    item = event(inventory)

    for name in (
        "password",
        "token",
        "secret",
        "private_key",
        "credential_material",
        "payload",
        "raw_log",
        "command",
    ):
        assert not hasattr(item, name)


def test_digest_matching_is_not_source_authentication():
    inventory = inventory_at()
    item = event(inventory)

    result = run(inventory, batch(item))

    assert result.outcome is O.REFERENCE_ACCEPTED
    assert result.observations[0].sha256 == event_fingerprint(item)
    assert_restricted(result)


def test_processing_does_not_claim_cross_invocation_replay_protection():
    inventory = inventory_at()
    item = event(inventory)

    first = run(inventory, batch(item))
    second = run(inventory, batch(item))

    assert first == second
    assert first.duplicates == second.duplicates == 0

    assert_restricted(first)
    assert_restricted(second)
