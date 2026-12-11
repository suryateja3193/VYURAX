"""Reference-only identity threat classification.

Indicators are hypotheses derived from validated telemetry
references. They do not establish malicious intent, confirmed
compromise, authenticated provenance, or execution authority.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from backend.app.core.layer3_identity_telemetry import (
    AcceptedIdentityObservation,
    IdentityEventCategory,
    IdentityEventOutcome,
    IdentityTelemetryBatch,
    IdentityTelemetryResult,
    ProcessingOutcome,
    ProcessingReason,
    TelemetryAvailability,
    process_identity_telemetry,
)


RULESET_VERSION = 1


class IdentityThreatCategory(str, Enum):
    SUSPICIOUS_AUTHENTICATION = "SUSPICIOUS_AUTHENTICATION"
    PRIVILEGE_MISUSE_INDICATOR = "PRIVILEGE_MISUSE_INDICATOR"
    POLICY_CONFLICT_INDICATOR = "POLICY_CONFLICT_INDICATOR"
    INVALID_LIFECYCLE_TRANSITION_INDICATOR = (
        "INVALID_LIFECYCLE_TRANSITION_INDICATOR"
    )
    SESSION_ANOMALY = "SESSION_ANOMALY"


class ClassificationStatus(str, Enum):
    INDICATORS_PRESENT = "INDICATORS_PRESENT"
    NO_RECOGNIZED_INDICATORS = "NO_RECOGNIZED_INDICATORS"
    TELEMETRY_UNKNOWN = "TELEMETRY_UNKNOWN"
    TELEMETRY_UNAVAILABLE = "TELEMETRY_UNAVAILABLE"
    TELEMETRY_REJECTED = "TELEMETRY_REJECTED"
    UPSTREAM_RESTRICTION_MISMATCH = "UPSTREAM_RESTRICTION_MISMATCH"


class EvidenceUncertainty(str, Enum):
    UNAUTHENTICATED_REFERENCE = "UNAUTHENTICATED_REFERENCE"


C = IdentityEventCategory
V = IdentityEventOutcome
T = IdentityThreatCategory


def _category_for(event):
    """Conservative indicator mapping, not confirmed detection."""

    if event.outcome not in (V.FAILED, V.DENIED):
        return None

    if event.category is C.AUTHENTICATION:
        return T.SUSPICIOUS_AUTHENTICATION

    if event.category is C.PRIVILEGE:
        return T.PRIVILEGE_MISUSE_INDICATOR

    if event.category is C.POLICY_VALIDATION:
        return T.POLICY_CONFLICT_INDICATOR

    if event.category is C.LIFECYCLE:
        return T.INVALID_LIFECYCLE_TRANSITION_INDICATOR

    if event.category is C.SESSION:
        return T.SESSION_ANOMALY

    # A generic authorization denial is not sufficient evidence
    # of policy conflict or privilege misuse.
    return None


@dataclass(frozen=True, slots=True)
class IdentityThreatIndicator:
    category: IdentityThreatCategory
    supporting_observation: AcceptedIdentityObservation

    uncertainty: EvidenceUncertainty = field(
        default=EvidenceUncertainty.UNAUTHENTICATED_REFERENCE,
        init=False,
    )

    ruleset_version: int = field(
        default=RULESET_VERSION,
        init=False,
    )

    malicious_intent_established: bool = field(
        default=False, init=False
    )

    confirmed_threat: bool = field(
        default=False, init=False
    )

    operational_execution_authorized: bool = field(
        default=False, init=False
    )

    human_review_required: bool = field(
        default=True, init=False
    )

    def __post_init__(self):
        if type(self.category) is not IdentityThreatCategory:
            raise ValueError("Invalid threat indicator category")

        if (
            type(self.supporting_observation)
            is not AcceptedIdentityObservation
        ):
            raise ValueError("Invalid supporting observation")

        if (
            _category_for(self.supporting_observation.event)
            is not self.category
        ):
            raise ValueError("Indicator and evidence mismatch")


@dataclass(frozen=True, slots=True)
class IdentityThreatAssessment:
    status: ClassificationStatus
    telemetry_availability: TelemetryAvailability
    telemetry_reason: ProcessingReason
    assessed_at: datetime

    indicators: tuple[IdentityThreatIndicator, ...] = ()
    observations: tuple[AcceptedIdentityObservation, ...] = ()
    duplicates: int = 0
    rejected_event_reference: str | None = None

    ruleset_version: int = field(
        default=RULESET_VERSION, init=False
    )

    source_provenance_authenticated: bool = field(
        default=False, init=False
    )

    external_identity_verified: bool = field(
        default=False, init=False
    )

    malicious_intent_established: bool = field(
        default=False, init=False
    )

    compromise_confirmed: bool = field(
        default=False, init=False
    )

    threat_absence_established: bool = field(
        default=False, init=False
    )

    runtime_persistence_performed: bool = field(
        default=False, init=False
    )

    event_delivery_performed: bool = field(
        default=False, init=False
    )

    remediation_authorized: bool = field(
        default=False, init=False
    )

    operationally_authorized: bool = field(
        default=False, init=False
    )

    operational_execution_authorized: bool = field(
        default=False, init=False
    )

    human_review_required: bool = field(
        default=True, init=False
    )


def classify_identity_threats(batch, inventory, evaluated_at):
    """Revalidate telemetry before producing offline indicators.

    This entry point does not accept caller-supplied processed
    telemetry or preclassified threat results.
    """

    if type(batch) is not IdentityTelemetryBatch:
        raise ValueError("Invalid identity telemetry batch")

    upstream = process_identity_telemetry(
        batch,
        inventory,
        evaluated_at,
    )

    S = ClassificationStatus
    A = TelemetryAvailability
    O = ProcessingOutcome

    def result(
        status,
        indicators=(),
        observations=(),
        duplicates=0,
        rejected=None,
        availability=None,
    ):
        return IdentityThreatAssessment(
            status=status,
            telemetry_availability=(
                upstream.availability
                if availability is None else availability
            ),
            telemetry_reason=upstream.reason,
            assessed_at=evaluated_at,
            indicators=indicators,
            observations=observations,
            duplicates=duplicates,
            rejected_event_reference=rejected,
        )

    if type(upstream) is not IdentityTelemetryResult:
        raise ValueError("Unexpected telemetry result type")

    restrictions = (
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
    )

    if (
        any(
            getattr(upstream, name) is not False
            for name in restrictions
        )
        or upstream.human_review_required is not True
    ):
        return result(
            S.UPSTREAM_RESTRICTION_MISMATCH,
            availability=A.UNKNOWN,
        )

    if upstream.outcome is O.REJECTED:
        return result(
            S.TELEMETRY_REJECTED,
            rejected=upstream.rejected_event_reference,
            availability=A.UNKNOWN,
        )

    if upstream.outcome is O.NO_TELEMETRY:
        if upstream.availability is A.UNAVAILABLE:
            return result(S.TELEMETRY_UNAVAILABLE)

        if upstream.availability is A.UNKNOWN:
            return result(S.TELEMETRY_UNKNOWN)

        return result(
            S.UPSTREAM_RESTRICTION_MISMATCH,
            availability=A.UNKNOWN,
        )

    if (
        upstream.outcome is not O.REFERENCE_ACCEPTED
        or upstream.availability is not A.AVAILABLE
        or not upstream.observations
        or upstream.reason is not ProcessingReason.REFERENCE_ONLY
    ):
        return result(
            S.UPSTREAM_RESTRICTION_MISMATCH,
            availability=A.UNKNOWN,
        )

    indicators = []

    for observation in upstream.observations:
        if type(observation) is not AcceptedIdentityObservation:
            raise ValueError("Invalid accepted telemetry observation")

        category = _category_for(observation.event)

        if category is not None:
            indicators.append(
                IdentityThreatIndicator(
                    category,
                    observation,
                )
            )

    classification = (
        S.INDICATORS_PRESENT
        if indicators
        else S.NO_RECOGNIZED_INDICATORS
    )

    return result(
        classification,
        indicators=tuple(indicators),
        observations=upstream.observations,
        duplicates=upstream.duplicates,
    )
