from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from pathlib import Path
import runpy

import pytest

from backend.app.core import layer3_identity_threats as engine

from backend.app.core.layer3_identity_threats import (
    IdentityThreatCategory as T,
    ClassificationStatus as S,
    EvidenceUncertainty as U,
    IdentityThreatIndicator,
    classify_identity_threats,
)

from backend.app.core.layer3_identity_telemetry import (
    IdentityEventCategory as C,
    IdentityEventOutcome as V,
    IdentityResolution as I,
    IdentityTelemetryBatch,
    TelemetryAvailability as A,
    TelemetryEnvelope,
    ProcessingReason as R,
    event_fingerprint,
    process_identity_telemetry,
)


H = runpy.run_path(
    str(Path(__file__).with_name("test_layer3_identity_telemetry.py"))
)

NOW = H["NOW"]
KEY = H["KEY"]
inventory_at = H["inventory_at"]
event = H["event"]
batch = H["batch"]


EXPECTED = {
    C.AUTHENTICATION: T.SUSPICIOUS_AUTHENTICATION,
    C.PRIVILEGE: T.PRIVILEGE_MISUSE_INDICATOR,
    C.POLICY_VALIDATION: T.POLICY_CONFLICT_INDICATOR,
    C.LIFECYCLE: T.INVALID_LIFECYCLE_TRANSITION_INDICATOR,
    C.SESSION: T.SESSION_ANOMALY,
}


def run(inventory, value, at=NOW):
    return classify_identity_threats(value, inventory, at)


def assert_restricted(result):
    for name in (
        "source_provenance_authenticated",
        "external_identity_verified",
        "malicious_intent_established",
        "compromise_confirmed",
        "threat_absence_established",
        "runtime_persistence_performed",
        "event_delivery_performed",
        "remediation_authorized",
        "operationally_authorized",
        "operational_execution_authorized",
    ):
        assert getattr(result, name) is False

    assert result.human_review_required is True

    for indicator in result.indicators:
        assert indicator.uncertainty is U.UNAUTHENTICATED_REFERENCE
        assert indicator.malicious_intent_established is False
        assert indicator.confirmed_threat is False
        assert indicator.operational_execution_authorized is False
        assert indicator.human_review_required is True


@pytest.mark.parametrize("category", list(C))
@pytest.mark.parametrize("outcome", list(V))
def test_classification_matrix(category, outcome):
    inventory = inventory_at()

    item = event(
        inventory,
        category=category,
        outcome=outcome,
    )

    result = run(inventory, batch(item))

    expected = (
        EXPECTED.get(category)
        if outcome in (V.FAILED, V.DENIED)
        else None
    )

    assert result.telemetry_availability is A.AVAILABLE
    assert result.telemetry_reason is R.REFERENCE_ONLY
    assert len(result.observations) == 1
    assert result.observations[0].event == item
    assert result.observations[0].sha256 == event_fingerprint(item)

    if expected is None:
        assert result.status is S.NO_RECOGNIZED_INDICATORS
        assert result.indicators == ()
    else:
        assert result.status is S.INDICATORS_PRESENT
        assert len(result.indicators) == 1
        assert result.indicators[0].category is expected
        assert result.indicators[0].supporting_observation.event == item

    assert_restricted(result)


@pytest.mark.parametrize(
    "availability,expected",
    [
        (A.UNKNOWN, S.TELEMETRY_UNKNOWN),
        (A.UNAVAILABLE, S.TELEMETRY_UNAVAILABLE),
    ],
)
def test_missing_telemetry_is_not_threat_absence(availability, expected):
    inventory = inventory_at()

    result = run(
        inventory,
        IdentityTelemetryBatch(availability),
    )

    assert result.status is expected
    assert result.telemetry_availability is availability
    assert result.indicators == ()
    assert result.observations == ()
    assert_restricted(result)


def test_all_five_indicator_categories_are_distinct():
    inventory = inventory_at()

    items = tuple(
        event(
            inventory,
            event_id=f"event-{index}",
            category=category,
            outcome=V.FAILED,
        )
        for index, category in enumerate(EXPECTED)
    )

    result = run(inventory, batch(*items))

    assert result.status is S.INDICATORS_PRESENT
    assert len(result.indicators) == 5

    assert {
        indicator.category for indicator in result.indicators
    } == set(T)

    assert tuple(
        indicator.supporting_observation.event
        for indicator in result.indicators
    ) == items

    assert_restricted(result)


@pytest.mark.parametrize("category", list(EXPECTED))
def test_unknown_subject_does_not_become_verified_identity(category):
    inventory = inventory_at()
    unknown = replace(KEY, identity_id="unknown-identity")

    item = event(
        inventory,
        subject=unknown,
        category=category,
        outcome=V.FAILED,
    )

    result = run(inventory, batch(item))

    assert result.status is S.INDICATORS_PRESENT

    observation = result.indicators[0].supporting_observation

    assert observation.identity_resolution is I.UNKNOWN_REFERENCE
    assert observation.event.subject == unknown
    assert_restricted(result)


def test_generic_authorization_denial_is_not_policy_conflict():
    inventory = inventory_at()

    item = event(
        inventory,
        category=C.AUTHORIZATION,
        outcome=V.DENIED,
    )

    result = run(inventory, batch(item))

    assert result.status is S.NO_RECOGNIZED_INDICATORS
    assert len(result.observations) == 1
    assert result.indicators == ()
    assert_restricted(result)


@pytest.mark.parametrize("category", list(EXPECTED))
def test_duplicates_do_not_inflate_indicator_count(category):
    inventory = inventory_at()

    item = event(
        inventory,
        category=category,
        outcome=V.FAILED,
    )

    result = run(inventory, batch(item, item, item))

    assert result.status is S.INDICATORS_PRESENT
    assert len(result.indicators) == 1
    assert len(result.observations) == 1
    assert result.duplicates == 2
    assert_restricted(result)


def test_distinct_origin_events_remain_distinct():
    inventory = inventory_at()

    first = event(inventory, outcome=V.FAILED)

    second = replace(first, origin_reference="origin-2")

    result = run(inventory, batch(first, second))

    assert len(result.indicators) == 2
    assert result.duplicates == 0
    assert_restricted(result)


def test_mixed_indicator_and_nonindicator_observations():
    inventory = inventory_at()

    first = event(inventory, outcome=V.FAILED)

    second = event(
        inventory,
        event_id="event-2",
        category=C.SESSION,
        outcome=V.SUCCEEDED,
    )

    result = run(inventory, batch(first, second))

    assert result.status is S.INDICATORS_PRESENT
    assert len(result.indicators) == 1
    assert len(result.observations) == 2
    assert_restricted(result)


def test_supporting_metadata_is_preserved():
    inventory = inventory_at()

    item = event(
        inventory,
        outcome=V.FAILED,
        origin_reference="origin-2",
        correlation_reference="correlation-2",
        evidence_reference="evidence-2",
    )

    result = run(inventory, batch(item))

    support = result.indicators[0].supporting_observation

    assert support.event == item
    assert support.sha256 == event_fingerprint(item)
    assert support.event.correlation_reference == "correlation-2"
    assert support.event.evidence_reference == "evidence-2"
    assert support.event.origin_reference == "origin-2"
    assert support.event.inventory_revision == inventory.revision

    assert_restricted(result)


def assert_rejected(result, reason):
    assert result.status is S.TELEMETRY_REJECTED
    assert result.telemetry_availability is A.UNKNOWN
    assert result.telemetry_reason is reason
    assert result.indicators == ()
    assert result.observations == ()
    assert result.rejected_event_reference is not None
    assert_restricted(result)


def test_integrity_mismatch_rejected_before_classification():
    inventory = inventory_at()

    item = event(inventory, outcome=V.FAILED)

    value = IdentityTelemetryBatch(
        A.AVAILABLE,
        (TelemetryEnvelope(item, "0" * 64),),
    )

    assert_rejected(
        run(inventory, value),
        R.INTEGRITY_MISMATCH,
    )


def test_tampered_batch_never_returns_partial_indicators():
    inventory = inventory_at()

    first = event(inventory, outcome=V.FAILED)

    second = event(
        inventory,
        event_id="event-2",
        outcome=V.FAILED,
    )

    value = IdentityTelemetryBatch(
        A.AVAILABLE,
        (
            TelemetryEnvelope(first, event_fingerprint(first)),
            TelemetryEnvelope(second, "0" * 64),
        ),
    )

    result = run(inventory, value)

    assert_rejected(result, R.INTEGRITY_MISMATCH)
    assert result.rejected_event_reference == "event-2"


@pytest.mark.parametrize("seconds", [299, 300, 301])
def test_freshness_boundary(seconds):
    inventory = inventory_at()
    observed = NOW - timedelta(seconds=seconds)

    item = event(
        inventory,
        outcome=V.FAILED,
        occurred_at=observed,
        observed_at=observed,
    )

    result = run(inventory, batch(item))

    if seconds < 300:
        assert result.status is S.INDICATORS_PRESENT
        assert_restricted(result)
    else:
        assert_rejected(result, R.STALE_OBSERVATION)


def test_future_observation_rejected():
    inventory = inventory_at()

    item = event(
        inventory,
        outcome=V.FAILED,
        observed_at=NOW + timedelta(seconds=1),
    )

    assert_rejected(
        run(inventory, batch(item)),
        R.FUTURE_OBSERVATION,
    )


@pytest.mark.parametrize("offset", [-1, 1])
def test_inventory_revision_mismatch_rejected(offset):
    inventory = inventory_at()

    item = event(
        inventory,
        outcome=V.FAILED,
        inventory_revision=inventory.revision + offset,
    )

    assert_rejected(
        run(inventory, batch(item)),
        R.INVENTORY_REVISION_MISMATCH,
    )


def test_conflicting_event_identity_rejected():
    inventory = inventory_at()

    first = event(inventory, outcome=V.FAILED)
    second = replace(first, outcome=V.SUCCEEDED)

    assert_rejected(
        run(inventory, batch(first, second)),
        R.CONFLICTING_EVENT_ID,
    )


def test_processed_telemetry_cannot_bypass_revalidation():
    inventory = inventory_at()

    value = batch(event(inventory, outcome=V.FAILED))

    processed = process_identity_telemetry(
        value,
        inventory,
        NOW,
    )

    with pytest.raises(ValueError):
        run(inventory, processed)


@pytest.mark.parametrize(
    "invalid",
    [None, True, 1, {}, [], "batch"],
)
def test_invalid_classifier_inputs(invalid):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        run(inventory, invalid)


def test_naive_evaluation_timestamp_rejected():
    inventory = inventory_at()

    with pytest.raises(ValueError):
        run(
            inventory,
            batch(event(inventory)),
            NOW.replace(tzinfo=None),
        )


@pytest.mark.parametrize(
    "flag",
    [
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
        "human_review_required",
    ],
)
def test_upstream_restriction_mismatch_fails_closed(monkeypatch, flag):
    inventory = inventory_at()

    value = batch(event(inventory, outcome=V.FAILED))

    upstream = process_identity_telemetry(
        value,
        inventory,
        NOW,
    )

    object.__setattr__(
        upstream,
        flag,
        False if flag == "human_review_required" else True,
    )

    monkeypatch.setattr(
        engine,
        "process_identity_telemetry",
        lambda *args: upstream,
    )

    result = run(inventory, value)

    assert result.status is S.UPSTREAM_RESTRICTION_MISMATCH
    assert result.telemetry_availability is A.UNKNOWN
    assert result.indicators == ()
    assert result.observations == ()
    assert_restricted(result)


def test_indicator_category_cannot_contradict_evidence():
    inventory = inventory_at()

    result = run(
        inventory,
        batch(event(inventory, outcome=V.FAILED)),
    )

    observation = result.observations[0]

    with pytest.raises(ValueError):
        IdentityThreatIndicator(
            T.SESSION_ANOMALY,
            observation,
        )


def test_nonindicator_observation_cannot_construct_indicator():
    inventory = inventory_at()

    result = run(
        inventory,
        batch(event(inventory, outcome=V.SUCCEEDED)),
    )

    with pytest.raises(ValueError):
        IdentityThreatIndicator(
            T.SUSPICIOUS_AUTHENTICATION,
            result.observations[0],
        )


@pytest.mark.parametrize("invalid", [None, True, {}, "indicator"])
def test_invalid_indicator_category(invalid):
    inventory = inventory_at()

    result = run(
        inventory,
        batch(event(inventory, outcome=V.FAILED)),
    )

    with pytest.raises(ValueError):
        IdentityThreatIndicator(
            invalid,
            result.observations[0],
        )


@pytest.mark.parametrize("invalid", [None, True, {}, "observation"])
def test_invalid_supporting_observation(invalid):
    with pytest.raises(ValueError):
        IdentityThreatIndicator(
            T.SUSPICIOUS_AUTHENTICATION,
            invalid,
        )


def test_assessment_is_immutable():
    inventory = inventory_at()

    result = run(
        inventory,
        batch(event(inventory, outcome=V.FAILED)),
    )

    with pytest.raises(FrozenInstanceError):
        result.operational_execution_authorized = True


def test_indicator_is_immutable():
    inventory = inventory_at()

    result = run(
        inventory,
        batch(event(inventory, outcome=V.FAILED)),
    )

    with pytest.raises(FrozenInstanceError):
        result.indicators[0].confirmed_threat = True


def test_deterministic_reference_classification():
    inventory = inventory_at()

    value = batch(event(inventory, outcome=V.FAILED))

    first = run(inventory, value)
    second = run(inventory, value)

    assert first == second
    assert_restricted(first)
    assert_restricted(second)


def test_inventory_is_not_modified():
    inventory = inventory_at()

    revision = inventory.revision
    entries = inventory.entries

    run(
        inventory,
        batch(event(inventory, outcome=V.FAILED)),
    )

    assert inventory.revision == revision
    assert inventory.entries == entries


def test_no_credential_or_action_payload():
    inventory = inventory_at()

    result = run(
        inventory,
        batch(event(inventory, outcome=V.FAILED)),
    )

    for target in (result, result.indicators[0]):
        for attribute in (
            "password",
            "token",
            "private_key",
            "credential_material",
            "command",
            "execution_adapter",
        ):
            assert not hasattr(target, attribute)


def test_assessment_does_not_authorize_remediation():
    inventory = inventory_at()

    result = run(
        inventory,
        batch(event(inventory, outcome=V.FAILED)),
    )

    assert result.status is S.INDICATORS_PRESENT
    assert_restricted(result)
