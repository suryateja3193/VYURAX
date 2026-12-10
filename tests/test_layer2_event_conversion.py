"""Threat review to security-event integration regression."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import permutations

import pytest

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_threat_response import (
    assess_threat_review,
)

from backend.app.core.layer2_security_event import (
    EventEvidenceState as Evidence,
    EventReferenceState as State,
    SecurityEventKind as Kind,
    AlertPurpose as Purpose,
    SecurityEventReference,
    assess_security_event,
)

from backend.app.core.layer2_event_conversion import (
    CONVERSION_SCHEMA_VERSION,
    prepare_security_event,
)

from test_layer2_access_policy import NOW, AGE

from test_layer2_threat_response import (
    fixture as review_fixture,
)

from test_layer2_threat_correlation import (
    change_verification,
)


AUTHORITY_FIELDS = (
    "execution_authorized",
    "source_authenticated",
    "principal_authenticated",
    "threat_confirmed",
    "lateral_movement_confirmed",
    "automatic_response_authorized",
    "communication_authorized",
    "firewall_modification_authorized",
    "quarantine_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "trusted_event_issuance_verified",
    "durable_persistence_verified",
    "delivery_verified",
    "replay_protection_verified",
)


EXPECTED_MAPPING = {
    Evidence.CURRENT_REFERENCE: (
        Kind.THREAT_REVIEW,
        Purpose.HUMAN_SECURITY_REVIEW,
    ),
    Evidence.INSUFFICIENT_EVIDENCE: (
        Kind.EVIDENCE_INSUFFICIENT,
        Purpose.EVIDENCE_COLLECTION,
    ),
    Evidence.STALE: (
        Kind.EVIDENCE_STALE,
        Purpose.EVIDENCE_REFRESH,
    ),
    Evidence.CONFLICTING: (
        Kind.EVIDENCE_CONFLICT,
        Purpose.EVIDENCE_RECONCILIATION,
    ),
    Evidence.REJECTED: (
        Kind.EVIDENCE_REJECTED,
        Purpose.REJECTED_EVIDENCE_REVIEW,
    ),
}


def prepare(value=None, **changes):
    evidence, reference = value or review_fixture()

    arguments = {
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    arguments.update(changes)

    return prepare_security_event(
        evidence, **arguments
    )


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for field in AUTHORITY_FIELDS:
        assert getattr(result, field) is False

    for record in (result.event, result.alert):
        assert record.reference_decision is ReferenceDecision.DENY
        assert record.execution_authorized is False
        assert record.human_review_required is True
        assert record.threat_confirmed is False
        assert record.durable_persistence_verified is False
        assert record.delivery_verified is False

    if result.event.evidence_state is not Evidence.CURRENT_REFERENCE:
        assert result.event.valid_until is None
        assert result.event.evidence_event_ids == ()
        assert result.event.resource_ids == ()


def expected_state(*states):
    values = {item.value for item in states}

    for name in ("REJECTED", "CONFLICTING", "STALE"):
        if name in values:
            return Evidence(name)

    if values != {"VERIFIED"}:
        return Evidence.INSUFFICIENT_EVIDENCE

    return Evidence.CURRENT_REFERENCE


def with_verifications(states):
    evidence, reference = review_fixture(len(states))

    observations = tuple(
        change_verification(item, state)
        for item, state in zip(
            evidence.correlation.observations,
            states,
        )
    )

    return (
        replace(
            evidence,
            correlation=replace(
                evidence.correlation,
                observations=observations,
            ),
        ),
        reference,
    )


@pytest.mark.parametrize("count", (
    2, 3, 4, 8, 16, 32, 64, 128,
))
def test_current_review_conversion(count):
    value = review_fixture(count)
    evidence, reference = value

    result = prepare(value)

    expected = assess_threat_review(
        evidence,
        reference=reference,
        evaluated_at=NOW,
        maximum_age=AGE,
    )

    assert result.assessment == expected
    assert result.event.evidence_state is Evidence.CURRENT_REFERENCE
    assert result.event.kind is Kind.THREAT_REVIEW
    assert result.alert.purpose is Purpose.HUMAN_SECURITY_REVIEW

    assert result.event.review_id == evidence.review_id
    assert result.event.correlation_id == evidence.correlation.correlation_id
    assert result.event.valid_until == expected.valid_until
    assert result.event.evidence_event_ids == tuple(
        sorted(expected.reviewable_event_ids)
    )
    assert result.event.resource_ids == tuple(
        sorted(expected.reviewable_resource_ids)
    )
    assert len(result.event.evidence_event_ids) == count
    assert result.alert.event_id == result.event.event_id
    assert result.alert.event_revision == result.event.event_revision

    denied(result)


@pytest.mark.parametrize("first", tuple(Verification))
@pytest.mark.parametrize("second", tuple(Verification))
@pytest.mark.parametrize("third", tuple(Verification))
def test_independent_evidence_state_conversion(
    first, second, third,
):
    value = with_verifications((first, second, third))
    result = prepare(value)
    expected = expected_state(first, second, third)

    assert result.event.evidence_state is expected
    assert result.event.kind is EXPECTED_MAPPING[expected][0]
    assert result.alert.purpose is EXPECTED_MAPPING[expected][1]

    assert result.event.reason_codes == tuple(
        sorted(result.assessment.reason_codes)
    )

    denied(result)


@pytest.mark.parametrize("count", (0, 1))
def test_missing_distinct_events(count):
    result = prepare(review_fixture(count))

    assert result.event.evidence_state is Evidence.INSUFFICIENT_EVIDENCE
    assert result.alert.purpose is Purpose.EVIDENCE_COLLECTION

    denied(result)


@pytest.mark.parametrize("minimum", (3, 4, 8, 128))
def test_minimum_event_requirement(minimum):
    result = prepare(
        review_fixture(2, minimum=minimum)
    )

    assert result.event.evidence_state is Evidence.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("seconds,expected", (
    (0, Evidence.CURRENT_REFERENCE),
    (1, Evidence.CURRENT_REFERENCE),
    (10, Evidence.CURRENT_REFERENCE),
    (29, Evidence.CURRENT_REFERENCE),
    (30, Evidence.STALE),
    (31, Evidence.STALE),
    (61, Evidence.STALE),
))
def test_review_expiration_propagation(seconds, expected):
    evaluated = NOW+timedelta(seconds=seconds)

    result = prepare(evaluated_at=evaluated)

    assert result.event.evidence_state is expected
    assert result.event.recorded_at == evaluated
    assert result.event.observed_at == evaluated
    assert result.alert.created_at == evaluated

    if expected is Evidence.CURRENT_REFERENCE:
        assert result.event.valid_until == NOW+timedelta(seconds=30)

    denied(result)


@pytest.mark.parametrize("revision", (
    1, 2, 3, 8, 2**63-1,
))
def test_revision_preservation(revision):
    evidence, reference = review_fixture()

    value = (
        replace(evidence, review_revision=revision),
        replace(reference, expected_revision=revision),
    )

    result = prepare(value)

    assert result.event.event_revision == revision
    assert result.event.review_revision == revision
    assert result.alert.alert_revision == revision
    assert result.alert.event_revision == revision

    denied(result)


@pytest.mark.parametrize("revision", (1, 2, 3, 8))
def test_stable_logical_identity_across_revisions(revision):
    evidence, reference = review_fixture()
    original = prepare((evidence, reference))

    changed = prepare((
        replace(evidence, review_revision=revision),
        replace(reference, expected_revision=revision),
    ))

    assert changed.event.event_id == original.event.event_id
    assert changed.alert.alert_id == original.alert.alert_id

    denied(changed)


@pytest.mark.parametrize("review_id", (
    "review-two",
    "review-three",
    "review-with-special:identity",
    "x"*256,
))
def test_distinct_review_identity(review_id):
    evidence, reference = review_fixture()
    original = prepare((evidence, reference))

    changed = prepare((
        replace(evidence, review_id=review_id),
        replace(reference, review_id=review_id),
    ))

    assert changed.event.event_id != original.event.event_id
    assert changed.alert.alert_id != original.alert.alert_id
    assert changed.event.review_id == review_id
    assert changed.event.event_id != changed.alert.alert_id

    denied(changed)


@pytest.mark.parametrize("order", tuple(permutations(range(3))))
@pytest.mark.parametrize("reference_order", tuple(permutations(range(3))))
def test_deterministic_conversion_order(order, reference_order):
    evidence, reference = review_fixture(3)
    original = prepare((evidence, reference))

    changed = (
        replace(
            evidence,
            correlation=replace(
                evidence.correlation,
                observations=tuple(
                    evidence.correlation.observations[index]
                    for index in order
                ),
            ),
        ),
        replace(
            reference,
            correlation_reference=replace(
                reference.correlation_reference,
                event_references=tuple(
                    reference.correlation_reference
                    .event_references[index]
                    for index in reference_order
                ),
            ),
        ),
    )

    assert prepare(changed) == original

    denied(original)


@pytest.mark.parametrize("declared", tuple(Verification))
def test_generated_event_alert_binding(declared):
    result = prepare(
        with_verifications((declared, Verification.VERIFIED))
    )

    # This is a synthetic structural round-trip test.
    # It does not establish an independently trusted reference.

    reference = SecurityEventReference(
        result.event,
        result.alert,
    )

    assessed = assess_security_event(
        result.event,
        result.alert,
        reference=reference,
        evaluated_at=NOW,
        maximum_age=AGE,
    )

    assert assessed.state is State.CURRENT_REFERENCE
    assert assessed.execution_authorized is False
    assert assessed.source_authenticated is False

    denied(result)


@pytest.mark.parametrize("field,value", (
    ("event_id", "other-event"),
    ("event_revision", 3),
    ("alert_id", "other-alert"),
    ("alert_revision", 3),
    ("purpose", Purpose.EVIDENCE_REFRESH),
))
def test_alert_reference_tampering_detected(field, value):
    result = prepare()

    reference = SecurityEventReference(
        result.event,
        result.alert,
    )

    changed = replace(
        result.alert,
        **{field: value},
    )

    assessed = assess_security_event(
        result.event,
        changed,
        reference=reference,
        evaluated_at=NOW,
        maximum_age=AGE,
    )

    assert assessed.state is State.CONFLICTING
    assert assessed.execution_authorized is False


def test_same_identity_revision_different_assessment_time():
    first = prepare()

    second = prepare(
        evaluated_at=NOW+timedelta(seconds=1),
    )

    assert first.event.event_id == second.event.event_id
    assert first.event.event_revision == second.event.event_revision
    assert first.event != second.event

    # Persistence must detect and reconcile this condition.
    # Stable identity alone is not durable idempotency.


def test_conflicting_review_reference_conversion():
    evidence, reference = review_fixture()

    result = prepare((
        evidence,
        replace(reference, review_id="different-review"),
    ))

    assert result.event.evidence_state is Evidence.CONFLICTING
    assert result.alert.purpose is Purpose.EVIDENCE_RECONCILIATION

    denied(result)


def test_future_review_conversion():
    evidence, reference = review_fixture()
    future = NOW+timedelta(seconds=1)

    result = prepare((
        replace(evidence, collected_at=future),
        replace(reference, expected_collected_at=future),
    ))

    assert result.event.evidence_state is Evidence.REJECTED
    assert result.alert.purpose is Purpose.REJECTED_EVIDENCE_REVIEW

    denied(result)


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_timezone_normalization(offset):
    zone = timezone(timedelta(hours=offset))

    result = prepare(
        evaluated_at=NOW.astimezone(zone),
    )

    assert result == prepare()


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=1, microseconds=1),
    None, 60, "60",
))
def test_invalid_maximum_age(value):
    with pytest.raises(ValueError):
        prepare(maximum_age=value)


@pytest.mark.parametrize("value", (
    None, "2026-01-01", datetime(2026, 1, 1, 12),
))
def test_invalid_evaluation_timestamp(value):
    with pytest.raises(ValueError):
        prepare(evaluated_at=value)


@pytest.mark.parametrize("value", (
    None, {}, [], "review", True,
))
def test_invalid_review_contract(value):
    _, reference = review_fixture()

    with pytest.raises(TypeError):
        prepare_security_event(
            value,
            reference=reference,
            evaluated_at=NOW,
            maximum_age=AGE,
        )


def test_caller_assessment_not_accepted_as_evidence():
    evidence, reference = review_fixture()
    prepared = prepare((evidence, reference))

    with pytest.raises(TypeError):
        prepare_security_event(
            prepared.assessment,
            reference=reference,
            evaluated_at=NOW,
            maximum_age=AGE,
        )


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
def test_immutable_conversion_authority(field):
    result = prepare()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_conversion_does_not_establish_confirmed_incident():
    result = prepare()

    assert CONVERSION_SCHEMA_VERSION == 1
    assert result.event.evidence_state is Evidence.CURRENT_REFERENCE

    denied(result)
