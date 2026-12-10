"""Permanent defensive review and response safeguard tests."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import permutations

import pytest

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_threat_response import (
    RESPONSE_SCHEMA_VERSION,
    MAX_RESPONSE_REVISION,
    MAX_RESPONSE_VALIDITY,
    ThreatReviewState as State,
    ReviewRecommendation as Recommendation,
    ThreatReviewEvidence,
    ThreatReviewReference,
    assess_threat_review,
    revalidate_threat_review,
)

from test_layer2_access_policy import NOW, AGE

from test_layer2_threat_correlation import (
    fixture as correlation_fixture,
    change_verification,
)


def fixture(count=2, minimum=2):
    correlation, reference = correlation_fixture(
        count=count,
        minimum=minimum,
    )

    return (
        ThreatReviewEvidence(
            review_id="review-one",
            review_revision=2,
            correlation=correlation,
            collected_at=NOW,
        ),
        ThreatReviewReference(
            review_id="review-one",
            expected_revision=2,
            correlation_reference=reference,
            expected_collected_at=NOW,
            validity=timedelta(seconds=30),
        ),
    )


def assess(value=None, **changes):
    evidence, reference = value or fixture()

    arguments = {
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    arguments.update(changes)

    return assess_threat_review(
        evidence,
        **arguments,
    )


def revalidate(assessment, value=None, **changes):
    evidence, reference = value or fixture()

    arguments = {
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    arguments.update(changes)

    return revalidate_threat_review(
        assessment,
        evidence,
        **arguments,
    )


AUTHORITY_FIELDS = (
    "execution_authorized",
    "communication_authorized",
    "source_authenticated",
    "principal_authenticated",
    "live_telemetry_verified",
    "live_topology_verified",
    "live_resource_ownership_verified",
    "communication_observed",
    "threat_confirmed",
    "lateral_movement_confirmed",
    "automatic_response_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "firewall_modification_authorized",
    "quarantine_authorized",
    "operational_action_performed",
)


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for field in AUTHORITY_FIELDS:
        assert getattr(result, field) is False

    assert Recommendation.PRESERVE_EVIDENCE in result.recommendations

    if result.state is not State.CURRENT_REFERENCE:
        assert not result.reference_consistent
        assert result.valid_until is None
        assert result.reviewable_event_ids == ()
        assert result.reviewable_resource_ids == ()


@pytest.mark.parametrize("count", (
    2, 3, 4, 8, 16, 32, 64, 128,
))
def test_valid_review_inventory(count):
    result = assess(fixture(count))

    assert result.state is State.CURRENT_REFERENCE, result.reason_codes
    assert result.reference_consistent
    assert len(result.reviewable_event_ids) == count
    assert result.valid_until == NOW+timedelta(seconds=30)

    assert result.recommendations == (
        Recommendation.PRESERVE_EVIDENCE,
        Recommendation.HUMAN_SECURITY_REVIEW,
    )

    denied(result)


@pytest.mark.parametrize("count", (0, 1))
def test_insufficient_evidence(count):
    result = assess(fixture(count))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert Recommendation.COLLECT_ADDITIONAL_EVIDENCE in result.recommendations

    denied(result)


def expected_state(*states):
    values = {item.value for item in states}

    for name in ("REJECTED", "CONFLICTING", "STALE"):
        if name in values:
            return State(name)

    if values != {"VERIFIED"}:
        return State.INSUFFICIENT_EVIDENCE

    return State.CURRENT_REFERENCE


EXPECTED_RECOMMENDATION = {
    State.CURRENT_REFERENCE:
        Recommendation.HUMAN_SECURITY_REVIEW,
    State.INSUFFICIENT_EVIDENCE:
        Recommendation.COLLECT_ADDITIONAL_EVIDENCE,
    State.STALE:
        Recommendation.REFRESH_EVIDENCE,
    State.CONFLICTING:
        Recommendation.RECONCILE_CONFLICTING_EVIDENCE,
    State.REJECTED:
        Recommendation.REVIEW_REJECTED_EVIDENCE,
}


@pytest.mark.parametrize("first", tuple(Verification))
@pytest.mark.parametrize("second", tuple(Verification))
@pytest.mark.parametrize("third", tuple(Verification))
def test_independent_evidence_precedence(first, second, third):
    evidence, reference = fixture(3)

    observations = tuple(
        change_verification(item, state)
        for item, state in zip(
            evidence.correlation.observations,
            (first, second, third),
        )
    )

    result = assess((
        replace(
            evidence,
            correlation=replace(
                evidence.correlation,
                observations=observations,
            ),
        ),
        reference,
    ))

    expected = expected_state(first, second, third)

    assert result.state is expected, result.reason_codes
    assert result.recommendations == (
        Recommendation.PRESERVE_EVIDENCE,
        EXPECTED_RECOMMENDATION[expected],
    )

    denied(result)


@pytest.mark.parametrize("order", tuple(permutations(range(3))))
@pytest.mark.parametrize("reference_order", tuple(permutations(range(3))))
def test_valid_review_order_independence(order, reference_order):
    evidence, reference = fixture(3)

    expected = assess((evidence, reference))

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

    assert assess(changed) == expected
    assert revalidate(expected, changed)

    denied(expected)


@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
    (MAX_RESPONSE_REVISION, State.CONFLICTING),
))
def test_review_revision(revision, expected):
    evidence, reference = fixture()

    result = assess((
        replace(evidence, review_revision=revision),
        reference,
    ))

    assert result.state is expected

    denied(result)


def test_review_identity_mismatch():
    evidence, reference = fixture()

    result = assess((
        replace(evidence, review_id="other-review"),
        reference,
    ))

    assert result.state is State.CONFLICTING

    denied(result)


def test_future_review():
    evidence, reference = fixture()
    future = NOW+timedelta(seconds=1)

    result = assess((
        replace(evidence, collected_at=future),
        replace(reference, expected_collected_at=future),
    ))

    assert result.state is State.REJECTED

    denied(result)


def test_future_reference():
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


def test_collection_predates_correlation():
    evidence, reference = fixture()
    earlier = NOW-timedelta(microseconds=1)

    result = assess((
        replace(evidence, collected_at=earlier),
        replace(reference, expected_collected_at=earlier),
    ))

    assert result.state is State.CONFLICTING

    assert (
        "REVIEW_PREDATES_CORRELATION"
        in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("seconds,expected", (
    (0, State.CURRENT_REFERENCE),
    (1, State.CURRENT_REFERENCE),
    (29, State.CURRENT_REFERENCE),
    (30, State.STALE),
    (31, State.STALE),
    (61, State.STALE),
))
def test_review_validity_boundary(seconds, expected):
    result = assess(
        evaluated_at=NOW+timedelta(seconds=seconds),
    )

    assert result.state is expected

    denied(result)


def test_expiry_bounded_by_underlying_evidence():
    evidence, reference = fixture()

    result = assess((
        evidence,
        replace(reference, validity=MAX_RESPONSE_VALIDITY),
    ))

    assert result.state is State.CURRENT_REFERENCE
    assert result.valid_until <= NOW+AGE

    for observation in evidence.correlation.observations:
        network = observation.network_evidence

        assert result.valid_until <= (
            network.threat.telemetry.observed_at+AGE
        )

        assert result.valid_until <= (
            network.topology.observed_at+AGE
        )

        assert result.valid_until <= (
            network.membership.observed_at+AGE
        )

    denied(result)


@pytest.mark.parametrize("seconds,expected", (
    (-1, False),
    (0, True),
    (1, True),
    (10, True),
    (29, True),
    (30, False),
    (31, False),
    (61, False),
))
def test_review_revalidation_time_boundary(seconds, expected):
    result = assess()

    assert revalidate(
        result,
        evaluated_at=NOW+timedelta(seconds=seconds),
    ) is expected


@pytest.mark.parametrize("field,value", (
    ("review_id", "different-review"),
    ("reason_codes", ("FORGED_REASON",)),
    ("recommendations", ()),
    ("reviewable_event_ids", ("forged-event",)),
    ("reviewable_resource_ids", ("forged-resource",)),
    ("valid_until", NOW+timedelta(minutes=10)),
    ("assessed_at", NOW-timedelta(seconds=1)),
    ("state", State.REJECTED),
))
def test_modified_assessment_not_revalidated(field, value):
    original = assess()
    changed = replace(original, **{field: value})

    assert not revalidate(changed)


@pytest.mark.parametrize("state", (
    Verification.REJECTED,
    Verification.CONFLICTING,
    Verification.STALE,
    Verification.UNKNOWN,
    Verification.UNVERIFIED,
))
def test_evidence_degradation_blocks_revalidation(state):
    value = fixture()
    evidence, reference = value
    original = assess(value)

    observations = evidence.correlation.observations

    changed = replace(
        evidence,
        correlation=replace(
            evidence.correlation,
            observations=(
                change_verification(observations[0], state),
                *observations[1:],
            ),
        ),
    )

    assert not revalidate(
        original,
        (changed, reference),
    )

    denied(assess((changed, reference)))


@pytest.mark.parametrize("minimum", (3, 4, 8, 128))
def test_minimum_evidence_requirement(minimum):
    result = assess(fixture(2, minimum=minimum))

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


def test_changed_correlation_reference_blocks_revalidation():
    evidence, reference = fixture()
    original = assess((evidence, reference))

    changed = replace(
        reference,
        correlation_reference=replace(
            reference.correlation_reference,
            expected_revision=3,
        ),
    )

    assert not revalidate(
        original,
        (evidence, changed),
    )


@pytest.mark.parametrize("value", (
    "", " ", "invalid identity",
    "x"*257, "\x00", None, True, 1,
))
def test_invalid_review_identity(value):
    evidence, reference = fixture()

    for record in (evidence, reference):
        with pytest.raises(ValueError):
            replace(record, review_id=value)


@pytest.mark.parametrize("value", (
    0, -1, True, False, None, "2",
    2.0, MAX_RESPONSE_REVISION+1,
))
def test_invalid_review_revision(value):
    evidence, reference = fixture()

    with pytest.raises(ValueError):
        replace(evidence, review_revision=value)

    with pytest.raises(ValueError):
        replace(reference, expected_revision=value)


@pytest.mark.parametrize("value", (
    0, 2, True, False, None, "1",
))
def test_invalid_review_schema(value):
    evidence, _ = fixture()

    with pytest.raises(ValueError):
        replace(evidence, schema_version=value)


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(minutes=5, microseconds=1),
    None, 30, "30",
))
def test_invalid_review_validity(value):
    _, reference = fixture()

    with pytest.raises(ValueError):
        replace(reference, validity=value)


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
    None,
    "2026-01-01T12:00:00Z",
))
def test_invalid_review_timestamps(value):
    evidence, reference = fixture()

    with pytest.raises(ValueError):
        replace(evidence, collected_at=value)

    with pytest.raises(ValueError):
        replace(reference, expected_collected_at=value)

    with pytest.raises(ValueError):
        assess(evaluated_at=value)


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_timezone_normalization(offset):
    evaluated = NOW.astimezone(
        timezone(timedelta(hours=offset))
    )

    assert assess(evaluated_at=evaluated) == assess()
    assert revalidate(assess(), evaluated_at=evaluated)


@pytest.mark.parametrize("value", (
    None, {}, [], "correlation", True, 1,
))
def test_invalid_correlation_contracts(value):
    evidence, reference = fixture()

    with pytest.raises(ValueError):
        replace(evidence, correlation=value)

    with pytest.raises(ValueError):
        replace(reference, correlation_reference=value)


@pytest.mark.parametrize("value", (
    True, 1, 0, None, "False",
))
def test_authority_injection_rejected(value):
    evidence, reference = fixture()

    for record in (evidence, reference):
        with pytest.raises(ValueError):
            replace(record, execution_authorized=value)


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
def test_immutable_response_authority(field):
    result = assess()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_recommendation_does_not_establish_attack_confirmation():
    result = assess()

    assert RESPONSE_SCHEMA_VERSION == 1
    assert MAX_RESPONSE_VALIDITY == timedelta(minutes=5)
    assert result.reference_consistent
    assert result.human_review_required

    denied(result)
