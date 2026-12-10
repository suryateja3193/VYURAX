"""Major Step 8 offline threat integration acceptance."""

from dataclasses import replace
from datetime import timedelta
from itertools import product

import pytest

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_access_policy import AccessAction

from backend.app.core.layer2_threat_lateral import (
    ResourceRelationship,
    assess_lateral_movement,
)

from backend.app.core.layer2_threat_evidence import (
    assess_network_threat_evidence,
)

from backend.app.core.layer2_threat_correlation import (
    assess_threat_correlation,
)

from backend.app.core.layer2_threat_response import (
    ThreatReviewState as State,
    ReviewRecommendation as Recommendation,
    assess_threat_review,
    revalidate_threat_review,
)

from test_layer2_access_policy import NOW, AGE

from test_layer2_threat_lateral import (
    fixture as lateral_fixture,
)

from test_layer2_threat_correlation import (
    event_pair,
    fixture as correlation_fixture,
    change_verification,
)

from test_layer2_threat_response import (
    fixture as review_fixture,
    assess as review_assess,
    revalidate as review_revalidate,
    denied,
)


ZONE_BINDINGS = tuple(product(Formation, range(1, 7)))


@pytest.mark.parametrize("source", ZONE_BINDINGS)
@pytest.mark.parametrize("destination", ZONE_BINDINGS)
@pytest.mark.parametrize("action", tuple(AccessAction))
def test_network_lateral_pipeline(source, destination, action):
    evidence, reference = lateral_fixture(
        source_formation=source[0],
        source_zone=source[1],
        destination_formation=destination[0],
        destination_zone=destination[1],
        action=action,
    )

    network = assess_network_threat_evidence(
        evidence.network_evidence,
        reference=reference.network_reference,
        evaluated_at=NOW,
        maximum_age=AGE,
    )

    lateral = assess_lateral_movement(
        evidence,
        reference=reference,
        evaluated_at=NOW,
        maximum_age=AGE,
    )

    assert network.state.value == "CURRENT_REFERENCE"
    assert lateral.state.value == "CURRENT_REFERENCE"
    assert lateral.network == network
    assert lateral.reference_consistent
    assert lateral.reference_decision is ReferenceDecision.DENY

    if source[0] != destination[0]:
        expected = ResourceRelationship.CROSS_FORMATION

    elif source[1] != destination[1]:
        expected = ResourceRelationship.CROSS_ZONE

    else:
        expected = ResourceRelationship.SAME_ZONE

    assert lateral.relationship is expected
    assert lateral.execution_authorized is False
    assert lateral.communication_observed is False
    assert lateral.threat_confirmed is False
    assert lateral.lateral_movement_confirmed is False
    assert lateral.automatic_response_authorized is False


def review_from_pairs(pairs):
    correlation, correlation_reference = correlation_fixture(
        pairs=pairs,
    )

    review, reference = review_fixture()

    return (
        replace(review, correlation=correlation),
        replace(
            reference,
            correlation_reference=correlation_reference,
        ),
    )


@pytest.mark.parametrize("first_zone", range(1, 7))
@pytest.mark.parametrize("second_zone", range(1, 7))
@pytest.mark.parametrize("offset", (0, 1, 10, 29))
def test_complete_threat_review_pipeline(
    first_zone, second_zone, offset,
):
    pairs = (
        event_pair(1, first_zone),
        event_pair(2, second_zone),
    )

    evidence, reference = review_from_pairs(pairs)

    evaluated = NOW+timedelta(seconds=offset)

    correlation = assess_threat_correlation(
        evidence.correlation,
        reference=reference.correlation_reference,
        evaluated_at=evaluated,
        maximum_age=AGE,
    )

    review = assess_threat_review(
        evidence,
        reference=reference,
        evaluated_at=evaluated,
        maximum_age=AGE,
    )

    assert correlation.state.value == "CURRENT_REFERENCE"
    assert review.state is State.CURRENT_REFERENCE
    assert review.correlation == correlation

    assert review.reviewable_event_ids == (
        "event-1", "event-2",
    )

    assert review.reviewable_event_ids == (
        correlation.correlated_event_ids
    )

    assert review.reviewable_resource_ids == (
        correlation.correlated_resource_ids
    )

    assert len(correlation.assessments) == 2

    for assessment, pair in zip(
        correlation.assessments, pairs,
    ):
        lateral = assess_lateral_movement(
            pair[0],
            reference=pair[1],
            evaluated_at=evaluated,
            maximum_age=AGE,
        )

        assert assessment == lateral
        assert lateral.reference_consistent

    assert review.recommendations == (
        Recommendation.PRESERVE_EVIDENCE,
        Recommendation.HUMAN_SECURITY_REVIEW,
    )

    assert revalidate_threat_review(
        review,
        evidence,
        reference=reference,
        evaluated_at=evaluated,
        maximum_age=AGE,
    )

    denied(review)


def expected_state(*states):
    values = {item.value for item in states}

    for name in ("REJECTED", "CONFLICTING", "STALE"):
        if name in values:
            return State(name)

    if values != {"VERIFIED"}:
        return State.INSUFFICIENT_EVIDENCE

    return State.CURRENT_REFERENCE


@pytest.mark.parametrize("first", tuple(Verification))
@pytest.mark.parametrize("second", tuple(Verification))
@pytest.mark.parametrize("third", tuple(Verification))
def test_complete_pipeline_evidence_precedence(
    first, second, third,
):
    evidence, reference = review_fixture(3)

    original = review_assess((evidence, reference))

    observations = tuple(
        change_verification(item, state)
        for item, state in zip(
            evidence.correlation.observations,
            (first, second, third),
        )
    )

    changed = replace(
        evidence,
        correlation=replace(
            evidence.correlation,
            observations=observations,
        ),
    )

    result = review_assess((changed, reference))

    expected = expected_state(first, second, third)

    assert result.state is expected
    assert result.correlation.state.value == expected.value

    assert review_revalidate(
        original,
        (changed, reference),
    ) is (expected is State.CURRENT_REFERENCE)

    denied(result)


@pytest.mark.parametrize("channel", (
    "topology", "membership",
))
@pytest.mark.parametrize("declared", tuple(Verification))
def test_destination_evidence_propagation(channel, declared):
    evidence, reference = review_fixture()

    original = review_assess((evidence, reference))

    first, second = evidence.correlation.observations

    destination = first.destination_evidence

    changed_destination = replace(
        destination,
        **{
            channel: replace(
                getattr(destination, channel),
                verification_state=declared,
            ),
        },
    )

    changed = replace(
        evidence,
        correlation=replace(
            evidence.correlation,
            observations=(
                replace(
                    first,
                    destination_evidence=changed_destination,
                ),
                second,
            ),
        ),
    )

    result = review_assess((changed, reference))
    expected = expected_state(declared)

    assert result.state is expected

    assert review_revalidate(
        original,
        (changed, reference),
    ) is (expected is State.CURRENT_REFERENCE)

    denied(result)


@pytest.mark.parametrize("missing", (
    "destination",
    "destination_topology",
    "destination_membership",
    "network_payload",
    "correlation_member",
))
def test_missing_evidence_blocks_review_inventory(missing):
    evidence, reference = review_fixture(3)

    first, second, third = (
        evidence.correlation.observations
    )

    if missing == "destination":
        first = replace(first, destination_evidence=None)

    elif missing.startswith("destination_"):
        channel = missing.removeprefix("destination_")

        first = replace(
            first,
            destination_evidence=replace(
                first.destination_evidence,
                **{channel: None},
            ),
        )

    elif missing == "network_payload":
        first = replace(
            first,
            network_evidence=replace(
                first.network_evidence,
                payload=None,
            ),
        )

    observations = (
        (first, second)
        if missing == "correlation_member"
        else (first, second, third)
    )

    changed = replace(
        evidence,
        correlation=replace(
            evidence.correlation,
            observations=observations,
        ),
    )

    result = review_assess((changed, reference))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.valid_until is None
    assert result.reviewable_event_ids == ()
    assert result.reviewable_resource_ids == ()

    assert Recommendation.COLLECT_ADDITIONAL_EVIDENCE in (
        result.recommendations
    )

    denied(result)


@pytest.mark.parametrize("count", (2, 3, 8, 32, 64, 128))
@pytest.mark.parametrize("seconds,valid", (
    (-1, False),
    (0, True),
    (1, True),
    (29, True),
    (30, False),
    (31, False),
))
def test_integrated_review_expiration(count, seconds, valid):
    value = review_fixture(count)
    result = review_assess(value)

    assert result.state is State.CURRENT_REFERENCE

    assert review_revalidate(
        result,
        value,
        evaluated_at=NOW+timedelta(seconds=seconds),
    ) is valid

    denied(result)


@pytest.mark.parametrize("target", (
    "review", "correlation", "relationship",
    "network", "threat",
))
def test_nested_identity_conflict_blocks_response(target):
    evidence, reference = review_fixture()

    correlation = evidence.correlation
    first, second = correlation.observations

    if target == "review":
        evidence = replace(
            evidence,
            review_id="different-review",
        )

    elif target == "correlation":
        evidence = replace(
            evidence,
            correlation=replace(
                correlation,
                correlation_id="different-correlation",
            ),
        )

    else:
        network = first.network_evidence

        if target == "relationship":
            first = replace(
                first,
                relationship_id="different-relationship",
            )

        elif target == "network":
            first = replace(
                first,
                network_evidence=replace(
                    network,
                    evidence_id="different-network",
                ),
            )

        else:
            first = replace(
                first,
                network_evidence=replace(
                    network,
                    threat=replace(
                        network.threat,
                        threat_id="different-threat",
                    ),
                ),
            )

        evidence = replace(
            evidence,
            correlation=replace(
                correlation,
                observations=(first, second),
            ),
        )

    result = review_assess((evidence, reference))

    assert result.state is State.CONFLICTING
    assert Recommendation.RECONCILE_CONFLICTING_EVIDENCE in (
        result.recommendations
    )

    denied(result)


def test_duplicate_evidence_cannot_create_review_authority():
    evidence, reference = review_fixture()

    first = evidence.correlation.observations[0]

    changed = replace(
        evidence,
        correlation=replace(
            evidence.correlation,
            observations=(first, first),
        ),
    )

    result = review_assess((changed, reference))

    assert result.state is State.CONFLICTING

    assert any(
        "DUPLICATE_TELEMETRY_EVENT_ID" in reason
        for reason in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("field,value", (
    ("reviewable_event_ids", ("unverified-event",)),
    ("reviewable_resource_ids", ("unverified-resource",)),
    ("reason_codes", ("UNVERIFIED_ASSESSMENT",)),
    ("recommendations", ()),
    ("valid_until", NOW+timedelta(minutes=10)),
    ("review_id", "unverified-review"),
))
def test_modified_review_cannot_be_revalidated(field, value):
    evidence, reference = review_fixture()

    original = review_assess((evidence, reference))
    changed = replace(original, **{field: value})

    assert not review_revalidate(
        changed,
        (evidence, reference),
    )


def test_full_pipeline_grants_no_operational_authority():
    evidence, reference = review_fixture(3)
    result = review_assess((evidence, reference))

    assert result.state is State.CURRENT_REFERENCE

    denied(result)

    assert result.correlation.execution_authorized is False

    for lateral in result.correlation.assessments:
        assert lateral.execution_authorized is False
        assert lateral.reference_decision is ReferenceDecision.DENY
        assert lateral.threat_confirmed is False
        assert lateral.lateral_movement_confirmed is False

        assert lateral.network.execution_authorized is False
