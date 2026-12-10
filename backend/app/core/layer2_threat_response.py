"""Offline threat review and non-executing response safeguards.

Recommendations are descriptive only. They do not establish
compromise, authenticated evidence, approved operational
actions or permission to modify a protected environment.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_threat_correlation import (
    ThreatCorrelationEvidence,
    ThreatCorrelationReference,
    ThreatCorrelationAssessment,
    assess_threat_correlation,
)


RESPONSE_SCHEMA_VERSION = 1
MAX_RESPONSE_REVISION = 2**63-1
MAX_RESPONSE_VALIDITY = timedelta(minutes=5)


class ThreatReviewState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class ReviewRecommendation(StrEnum):
    PRESERVE_EVIDENCE = "PRESERVE_EVIDENCE"
    HUMAN_SECURITY_REVIEW = "HUMAN_SECURITY_REVIEW"
    COLLECT_ADDITIONAL_EVIDENCE = "COLLECT_ADDITIONAL_EVIDENCE"
    REFRESH_EVIDENCE = "REFRESH_EVIDENCE"
    RECONCILE_CONFLICTING_EVIDENCE = "RECONCILE_CONFLICTING_EVIDENCE"
    REVIEW_REJECTED_EVIDENCE = "REVIEW_REJECTED_EVIDENCE"


PRECEDENCE = (
    ThreatReviewState.REJECTED,
    ThreatReviewState.CONFLICTING,
    ThreatReviewState.STALE,
    ThreatReviewState.INSUFFICIENT_EVIDENCE,
)


RECOMMENDATIONS = {
    ThreatReviewState.CURRENT_REFERENCE: (
        ReviewRecommendation.PRESERVE_EVIDENCE,
        ReviewRecommendation.HUMAN_SECURITY_REVIEW,
    ),
    ThreatReviewState.INSUFFICIENT_EVIDENCE: (
        ReviewRecommendation.PRESERVE_EVIDENCE,
        ReviewRecommendation.COLLECT_ADDITIONAL_EVIDENCE,
    ),
    ThreatReviewState.STALE: (
        ReviewRecommendation.PRESERVE_EVIDENCE,
        ReviewRecommendation.REFRESH_EVIDENCE,
    ),
    ThreatReviewState.CONFLICTING: (
        ReviewRecommendation.PRESERVE_EVIDENCE,
        ReviewRecommendation.RECONCILE_CONFLICTING_EVIDENCE,
    ),
    ThreatReviewState.REJECTED: (
        ReviewRecommendation.PRESERVE_EVIDENCE,
        ReviewRecommendation.REVIEW_REJECTED_EVIDENCE,
    ),
}


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(c) <= 126 for c in value)
    ):
        raise ValueError("Invalid review identity")


def _revision(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_RESPONSE_REVISION
    ):
        raise ValueError("Invalid review revision")


def _timestamp(value):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Invalid review timestamp")

    return value.astimezone(timezone.utc)


def _authority(value):
    if value is not False:
        raise ValueError("Operational authority prohibited")


@dataclass(frozen=True, slots=True)
class ThreatReviewEvidence:
    review_id: str
    review_revision: int
    correlation: ThreatCorrelationEvidence
    collected_at: datetime
    schema_version: int = RESPONSE_SCHEMA_VERSION
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.review_id)
        _revision(self.review_revision)

        if type(self.correlation) is not ThreatCorrelationEvidence:
            raise ValueError("Invalid correlation evidence")

        if (
            type(self.schema_version) is not int
            or self.schema_version != RESPONSE_SCHEMA_VERSION
        ):
            raise ValueError("Invalid review schema")

        object.__setattr__(
            self,
            "collected_at",
            _timestamp(self.collected_at),
        )

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class ThreatReviewReference:
    review_id: str
    expected_revision: int
    correlation_reference: ThreatCorrelationReference
    expected_collected_at: datetime
    validity: timedelta = MAX_RESPONSE_VALIDITY
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.review_id)
        _revision(self.expected_revision)

        if (
            type(self.correlation_reference)
            is not ThreatCorrelationReference
        ):
            raise ValueError("Invalid correlation reference")

        if (
            type(self.validity) is not timedelta
            or not timedelta(0) < self.validity
                <= MAX_RESPONSE_VALIDITY
        ):
            raise ValueError("Invalid review validity")

        object.__setattr__(
            self,
            "expected_collected_at",
            _timestamp(self.expected_collected_at),
        )

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class ThreatReviewAssessment:
    state: ThreatReviewState
    reason_codes: tuple[str, ...]
    review_id: str
    correlation: ThreatCorrelationAssessment
    assessed_at: datetime
    recommendations: tuple[ReviewRecommendation, ...]
    valid_until: datetime | None = None
    reviewable_event_ids: tuple[str, ...] = ()
    reviewable_resource_ids: tuple[str, ...] = ()

    @property
    def reference_consistent(self):
        return (
            self.state is ThreatReviewState.CURRENT_REFERENCE
            and self.valid_until is not None
        )

    @property
    def human_review_required(self):
        return True

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def principal_authenticated(self):
        return False

    @property
    def live_telemetry_verified(self):
        return False

    @property
    def live_topology_verified(self):
        return False

    @property
    def live_resource_ownership_verified(self):
        return False

    @property
    def communication_observed(self):
        return False

    @property
    def threat_confirmed(self):
        return False

    @property
    def lateral_movement_confirmed(self):
        return False

    @property
    def automatic_response_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def quarantine_authorized(self):
        return False

    @property
    def operational_action_performed(self):
        return False


def assess_threat_review(
    evidence: ThreatReviewEvidence,
    *,
    reference: ThreatReviewReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> ThreatReviewAssessment:
    """Produce a bounded recommendation, never execution authority."""

    if type(evidence) is not ThreatReviewEvidence:
        raise TypeError("Invalid review evidence")

    if type(reference) is not ThreatReviewReference:
        raise TypeError("Invalid review reference")

    evaluated = _timestamp(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= timedelta(days=1)
    ):
        raise ValueError("Invalid maximum age")

    groups = {state: [] for state in PRECEDENCE}

    rejected = groups[ThreatReviewState.REJECTED]
    conflicting = groups[ThreatReviewState.CONFLICTING]
    stale = groups[ThreatReviewState.STALE]

    # Always reassess the underlying correlation.
    # Do not accept a caller-supplied assessment as trusted.

    correlation = assess_threat_correlation(
        evidence.correlation,
        reference=reference.correlation_reference,
        evaluated_at=evaluated,
        maximum_age=maximum_age,
    )

    correlation_state = ThreatReviewState(
        correlation.state.value
    )

    if correlation_state in groups:
        groups[correlation_state].extend(
            f"CORRELATION:{reason}"
            for reason in correlation.reason_codes
        )

    if evidence.review_id != reference.review_id:
        conflicting.append("REVIEW_ID_MISMATCH")

    if evidence.review_revision > reference.expected_revision:
        conflicting.append("REVIEW_REVISION_AHEAD")

    elif evidence.review_revision < reference.expected_revision:
        stale.append("REVIEW_REVISION_BEHIND")

    if evidence.collected_at > evaluated:
        rejected.append("REVIEW_FROM_FUTURE")

    elif evaluated-evidence.collected_at > maximum_age:
        stale.append("REVIEW_EXPIRED")

    if reference.expected_collected_at > evaluated:
        rejected.append("REVIEW_REFERENCE_FROM_FUTURE")

    if evidence.collected_at != reference.expected_collected_at:
        conflicting.append("REVIEW_COLLECTION_TIME_MISMATCH")

    if evidence.correlation.collected_at > evidence.collected_at:
        conflicting.append("REVIEW_PREDATES_CORRELATION")

    expiry = min(
        evidence.collected_at+reference.validity,
        evidence.collected_at+maximum_age,
        evidence.correlation.collected_at+maximum_age,
    )

    # Bound the recommendation by all underlying observation
    # freshness deadlines, not merely the outer review time.

    for observation in evidence.correlation.observations:
        network = observation.network_evidence
        threat = network.threat

        timestamps = [
            observation.collected_at,
            network.collected_at,
            threat.observed_at,
            threat.telemetry.observed_at,
            threat.telemetry.received_at,
        ]

        for item in (
            network.topology,
            network.membership,
        ):
            if item is not None:
                timestamps.append(item.observed_at)

        destination = observation.destination_evidence

        if destination is not None:
            for item in (
                destination.topology,
                destination.membership,
            ):
                if item is not None:
                    timestamps.append(item.observed_at)

        expiry = min(
            expiry,
            min(timestamps)+maximum_age,
        )

    if evaluated >= expiry:
        stale.append("REVIEW_VALIDITY_EXPIRED")

    state = next(
        (
            item for item in PRECEDENCE
            if groups[item]
        ),
        ThreatReviewState.CURRENT_REFERENCE,
    )

    reasons = tuple(dict.fromkeys(
        reason
        for item in PRECEDENCE
        for reason in groups[item]
    ))

    current = state is ThreatReviewState.CURRENT_REFERENCE

    return ThreatReviewAssessment(
        state=state,
        reason_codes=reasons or (
            "CURRENT_HUMAN_REVIEW_REFERENCE",
        ),
        review_id=evidence.review_id,
        correlation=correlation,
        assessed_at=evaluated,
        recommendations=RECOMMENDATIONS[state],
        valid_until=expiry if current else None,
        reviewable_event_ids=(
            correlation.correlated_event_ids
            if current else ()
        ),
        reviewable_resource_ids=(
            correlation.correlated_resource_ids
            if current else ()
        ),
    )


def revalidate_threat_review(
    assessment: ThreatReviewAssessment,
    evidence: ThreatReviewEvidence,
    *,
    reference: ThreatReviewReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> bool:
    """Check consistency with a fresh assessment.

    This is not signature validation or trusted issuance.
    A successful comparison grants no execution authority.
    """

    if type(assessment) is not ThreatReviewAssessment:
        raise TypeError("Invalid supplied review assessment")

    evaluated = _timestamp(evaluated_at)

    if (
        not assessment.reference_consistent
        or assessment.valid_until is None
        or evaluated < assessment.assessed_at
        or evaluated >= assessment.valid_until
    ):
        return False

    original = assess_threat_review(
        evidence,
        reference=reference,
        evaluated_at=assessment.assessed_at,
        maximum_age=maximum_age,
    )

    if original != assessment:
        return False

    current = assess_threat_review(
        evidence,
        reference=reference,
        evaluated_at=evaluated,
        maximum_age=maximum_age,
    )

    return (
        current.reference_consistent
        and current.review_id == assessment.review_id
        and current.valid_until == assessment.valid_until
        and current.recommendations == assessment.recommendations
        and current.reviewable_event_ids ==
            assessment.reviewable_event_ids
        and current.reviewable_resource_ids ==
            assessment.reviewable_resource_ids
        and current.execution_authorized is False
    )
