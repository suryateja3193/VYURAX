"""Offline threat-indicator contracts for VYURAX Layer 2.

These contracts assess supplied evidence and independent references.
Consistency is not proof of an attack, compromise, authenticated
identity or operational permission.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_membership import (
    MembershipVerificationState,
)

from backend.app.core.layer2_access_policy import (
    AccessEndpoint,
    AccessAction,
)

from backend.app.core.layer2_telemetry import (
    TelemetryEvent,
    TelemetryReference,
    TelemetryCategory,
    TelemetrySeverity,
    TelemetryAssessment,
    assess_telemetry,
)


THREAT_SCHEMA_VERSION = 1
MAX_THREAT_REVISION = 2**63-1
MAX_THREAT_EVIDENCE_REFERENCES = 32


class ThreatIndicatorKind(StrEnum):
    NETWORK_ACTIVITY = "NETWORK_ACTIVITY"
    FILTER_ALERT = "FILTER_ALERT"
    INTRUSION_ALERT = "INTRUSION_ALERT"
    POLICY_ANOMALY = "POLICY_ANOMALY"
    CROSS_ZONE_ACTIVITY = "CROSS_ZONE_ACTIVITY"
    CROSS_FORMATION_ACTIVITY = "CROSS_FORMATION_ACTIVITY"
    LATERAL_MOVEMENT_INDICATOR = "LATERAL_MOVEMENT_INDICATOR"
    TELEMETRY_CONTINUITY_ANOMALY = "TELEMETRY_CONTINUITY_ANOMALY"


class ThreatConfidence(StrEnum):
    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class ThreatAssessmentState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _identity(value, field):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(c) <= 126 for c in value)
    ):
        raise ValueError(f"Invalid {field}")

    return value


def _revision(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_THREAT_REVISION
    ):
        raise ValueError("Invalid threat revision")

    return value


def _timestamp(value):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Invalid threat timestamp")

    return value.astimezone(timezone.utc)


def _references(values):
    if (
        type(values) is not tuple
        or not 1 <= len(values) <= MAX_THREAT_EVIDENCE_REFERENCES
    ):
        raise ValueError("Invalid bounded evidence references")

    for value in values:
        _identity(value, "evidence_reference")

    if len(set(values)) != len(values):
        raise ValueError("Duplicate evidence references")

    return tuple(sorted(values))


def _authority(value):
    if value is not False:
        raise ValueError("Operational authority prohibited")


@dataclass(frozen=True, slots=True)
class ThreatObservation:
    threat_id: str
    threat_revision: int
    indicator: ThreatIndicatorKind
    severity: TelemetrySeverity
    confidence: ThreatConfidence
    source: AccessEndpoint
    destination: AccessEndpoint | None
    action: AccessAction | None
    telemetry: TelemetryEvent
    observed_at: datetime
    evidence_references: tuple[str, ...]
    verification_state: MembershipVerificationState
    schema_version: int = THREAT_SCHEMA_VERSION
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.threat_id, "threat_id")
        _revision(self.threat_revision)

        if (
            type(self.schema_version) is not int
            or self.schema_version != THREAT_SCHEMA_VERSION
        ):
            raise ValueError("Invalid threat schema version")

        if type(self.indicator) is not ThreatIndicatorKind:
            raise ValueError("Invalid threat indicator")

        if type(self.severity) is not TelemetrySeverity:
            raise ValueError("Invalid reported severity")

        if type(self.confidence) is not ThreatConfidence:
            raise ValueError("Invalid reported confidence")

        if type(self.source) is not AccessEndpoint:
            raise ValueError("Invalid source endpoint")

        if (
            self.destination is not None
            and type(self.destination) is not AccessEndpoint
        ):
            raise ValueError("Invalid destination endpoint")

        if self.action is not None and type(self.action) is not AccessAction:
            raise ValueError("Invalid access action")

        if type(self.telemetry) is not TelemetryEvent:
            raise ValueError("Invalid telemetry event")

        if type(self.verification_state) is not MembershipVerificationState:
            raise ValueError("Invalid verification state")

        object.__setattr__(
            self, "observed_at",
            _timestamp(self.observed_at),
        )

        object.__setattr__(
            self, "evidence_references",
            _references(self.evidence_references),
        )

        _authority(self.execution_authorized)

    @property
    def threat_confirmed(self):
        return False

    @property
    def source_authenticated(self):
        return False


@dataclass(frozen=True, slots=True)
class ThreatReference:
    threat_id: str
    expected_revision: int
    expected_indicator: ThreatIndicatorKind
    expected_severity: TelemetrySeverity
    expected_confidence: ThreatConfidence
    expected_source: AccessEndpoint
    expected_destination: AccessEndpoint | None
    expected_action: AccessAction | None
    telemetry_reference: TelemetryReference
    expected_observed_at: datetime
    expected_evidence_references: tuple[str, ...]
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.threat_id, "threat_id")
        _revision(self.expected_revision)

        if type(self.expected_indicator) is not ThreatIndicatorKind:
            raise ValueError("Invalid expected indicator")

        if type(self.expected_severity) is not TelemetrySeverity:
            raise ValueError("Invalid expected severity")

        if type(self.expected_confidence) is not ThreatConfidence:
            raise ValueError("Invalid expected confidence")

        if type(self.expected_source) is not AccessEndpoint:
            raise ValueError("Invalid expected source")

        if (
            self.expected_destination is not None
            and type(self.expected_destination) is not AccessEndpoint
        ):
            raise ValueError("Invalid expected destination")

        if (
            self.expected_action is not None
            and type(self.expected_action) is not AccessAction
        ):
            raise ValueError("Invalid expected action")

        if type(self.telemetry_reference) is not TelemetryReference:
            raise ValueError("Invalid telemetry reference")

        object.__setattr__(
            self, "expected_observed_at",
            _timestamp(self.expected_observed_at),
        )

        object.__setattr__(
            self, "expected_evidence_references",
            _references(self.expected_evidence_references),
        )

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class ThreatAssessment:
    state: ThreatAssessmentState
    reason_codes: tuple[str, ...]
    threat_id: str
    telemetry_assessment: TelemetryAssessment

    @property
    def reference_consistent(self):
        return self.state is ThreatAssessmentState.CURRENT_REFERENCE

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
    def live_resource_ownership_verified(self):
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


PRECEDENCE = (
    ThreatAssessmentState.REJECTED,
    ThreatAssessmentState.CONFLICTING,
    ThreatAssessmentState.STALE,
    ThreatAssessmentState.INSUFFICIENT_EVIDENCE,
)


DECLARED_STATES = {
    MembershipVerificationState.REJECTED:
        ThreatAssessmentState.REJECTED,
    MembershipVerificationState.CONFLICTING:
        ThreatAssessmentState.CONFLICTING,
    MembershipVerificationState.STALE:
        ThreatAssessmentState.STALE,
    MembershipVerificationState.UNKNOWN:
        ThreatAssessmentState.INSUFFICIENT_EVIDENCE,
    MembershipVerificationState.UNVERIFIED:
        ThreatAssessmentState.INSUFFICIENT_EVIDENCE,
}


CATEGORY_REFERENCES = {
    ThreatIndicatorKind.NETWORK_ACTIVITY: (
        TelemetryCategory.NETWORK_FLOW,
    ),
    ThreatIndicatorKind.FILTER_ALERT: (
        TelemetryCategory.PACKET_FILTER,
    ),
    ThreatIndicatorKind.INTRUSION_ALERT: (
        TelemetryCategory.INTRUSION_ALERT,
    ),
    ThreatIndicatorKind.POLICY_ANOMALY: (
        TelemetryCategory.POLICY_OBSERVATION,
    ),
    ThreatIndicatorKind.CROSS_ZONE_ACTIVITY: (
        TelemetryCategory.NETWORK_FLOW,
        TelemetryCategory.PACKET_FILTER,
    ),
    ThreatIndicatorKind.CROSS_FORMATION_ACTIVITY: (
        TelemetryCategory.NETWORK_FLOW,
        TelemetryCategory.PACKET_FILTER,
    ),
    ThreatIndicatorKind.LATERAL_MOVEMENT_INDICATOR: (
        TelemetryCategory.NETWORK_FLOW,
        TelemetryCategory.INTRUSION_ALERT,
        TelemetryCategory.POLICY_OBSERVATION,
    ),
    ThreatIndicatorKind.TELEMETRY_CONTINUITY_ANOMALY: (
        TelemetryCategory.COLLECTION_STATUS,
    ),
}


RELATIONAL_INDICATORS = frozenset({
    ThreatIndicatorKind.CROSS_ZONE_ACTIVITY,
    ThreatIndicatorKind.CROSS_FORMATION_ACTIVITY,
    ThreatIndicatorKind.LATERAL_MOVEMENT_INDICATOR,
})


def assess_threat(
    observation: ThreatObservation,
    *,
    reference: ThreatReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> ThreatAssessment:
    """Evaluate structural consistency without confirming an attack."""

    if type(observation) is not ThreatObservation:
        raise TypeError("Invalid threat observation")

    if type(reference) is not ThreatReference:
        raise TypeError("Invalid threat reference")

    evaluated = _timestamp(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= timedelta(days=1)
    ):
        raise ValueError("Invalid maximum_age")

    groups = {
        state: []
        for state in PRECEDENCE
    }

    rejected = groups[ThreatAssessmentState.REJECTED]
    conflicting = groups[ThreatAssessmentState.CONFLICTING]
    stale = groups[ThreatAssessmentState.STALE]
    insufficient = groups[
        ThreatAssessmentState.INSUFFICIENT_EVIDENCE
    ]

    telemetry_result = assess_telemetry(
        observation.telemetry,
        reference=reference.telemetry_reference,
        evaluated_at=evaluated,
        maximum_age=maximum_age,
    )

    telemetry_state = ThreatAssessmentState(
        telemetry_result.state.value
    )

    if telemetry_state in groups:
        groups[telemetry_state].extend(
            f"TELEMETRY:{reason}"
            for reason in telemetry_result.reason_codes
        )

    declared = DECLARED_STATES.get(
        observation.verification_state
    )

    if declared is not None:
        groups[declared].append(
            f"DECLARED_{observation.verification_state.value}"
        )

    if observation.observed_at > evaluated:
        rejected.append("THREAT_FROM_FUTURE")

    elif evaluated-observation.observed_at > maximum_age:
        stale.append("THREAT_EXPIRED")

    if reference.expected_observed_at > evaluated:
        rejected.append("REFERENCE_FROM_FUTURE")

    if observation.telemetry.received_at > observation.observed_at:
        conflicting.append("THREAT_PREDATES_TELEMETRY_RECEIPT")

    if observation.threat_id != reference.threat_id:
        conflicting.append("THREAT_ID_MISMATCH")

    if observation.threat_revision > reference.expected_revision:
        conflicting.append("THREAT_REVISION_AHEAD")

    elif observation.threat_revision < reference.expected_revision:
        stale.append("THREAT_REVISION_BEHIND")

    for actual, expected, reason in (
        (
            observation.indicator,
            reference.expected_indicator,
            "INDICATOR_MISMATCH",
        ),
        (
            observation.severity,
            reference.expected_severity,
            "SEVERITY_MISMATCH",
        ),
        (
            observation.confidence,
            reference.expected_confidence,
            "CONFIDENCE_MISMATCH",
        ),
        (
            observation.source,
            reference.expected_source,
            "SOURCE_ENDPOINT_MISMATCH",
        ),
        (
            observation.destination,
            reference.expected_destination,
            "DESTINATION_ENDPOINT_MISMATCH",
        ),
        (
            observation.action,
            reference.expected_action,
            "ACTION_MISMATCH",
        ),
        (
            observation.observed_at,
            reference.expected_observed_at,
            "OBSERVATION_TIME_MISMATCH",
        ),
        (
            observation.evidence_references,
            reference.expected_evidence_references,
            "EVIDENCE_REFERENCE_MISMATCH",
        ),
    ):
        if actual != expected:
            conflicting.append(reason)

    telemetry = observation.telemetry

    if (
        observation.source.formation != telemetry.source.formation
        or observation.source.zone_id != telemetry.source.zone_id
        or observation.source.component_id != telemetry.source.component_id
    ):
        conflicting.append("TELEMETRY_SOURCE_BINDING_MISMATCH")

    if telemetry.evidence_reference not in observation.evidence_references:
        insufficient.append("TELEMETRY_EVIDENCE_REFERENCE_MISSING")

    if telemetry.category not in CATEGORY_REFERENCES[
        observation.indicator
    ]:
        conflicting.append("INDICATOR_CATEGORY_MISMATCH")

    source = observation.source
    destination = observation.destination

    if observation.indicator in RELATIONAL_INDICATORS:
        if destination is None:
            insufficient.append("DESTINATION_EVIDENCE_MISSING")

        if observation.action is None:
            insufficient.append("ACCESS_ACTION_EVIDENCE_MISSING")

    if destination is not None:
        if (
            source.resource_id == destination.resource_id
            and source != destination
        ):
            conflicting.append("RESOURCE_IDENTITY_BINDING_CONFLICT")

        if (
            observation.indicator is
                ThreatIndicatorKind.CROSS_ZONE_ACTIVITY
            and source.zone_id == destination.zone_id
        ):
            conflicting.append("CROSS_ZONE_RELATIONSHIP_MISMATCH")

        if (
            observation.indicator is
                ThreatIndicatorKind.CROSS_FORMATION_ACTIVITY
            and source.formation == destination.formation
        ):
            conflicting.append(
                "CROSS_FORMATION_RELATIONSHIP_MISMATCH"
            )

        if (
            observation.indicator is
                ThreatIndicatorKind.LATERAL_MOVEMENT_INDICATOR
            and source.resource_id == destination.resource_id
        ):
            conflicting.append(
                "LATERAL_MOVEMENT_RESOURCE_RELATIONSHIP_MISMATCH"
            )

    if observation.confidence is ThreatConfidence.UNKNOWN:
        insufficient.append("REPORTED_CONFIDENCE_UNKNOWN")

    if observation.severity is TelemetrySeverity.UNKNOWN:
        insufficient.append("REPORTED_SEVERITY_UNKNOWN")

    state = next(
        (
            candidate for candidate in PRECEDENCE
            if groups[candidate]
        ),
        ThreatAssessmentState.CURRENT_REFERENCE,
    )

    reasons = tuple(dict.fromkeys(
        reason
        for candidate in PRECEDENCE
        for reason in groups[candidate]
    ))

    return ThreatAssessment(
        state=state,
        reason_codes=reasons or (
            "CURRENT_THREAT_INDICATOR_REFERENCE",
        ),
        threat_id=observation.threat_id,
        telemetry_assessment=telemetry_result,
    )
