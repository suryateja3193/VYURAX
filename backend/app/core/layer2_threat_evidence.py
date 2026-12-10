"""Offline network threat evidence correlation.

Reference consistency is not source authentication, proof that a
network attack occurred, or authorization to execute a response.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_membership import ZoneMembership

from backend.app.core.layer2_topology import TopologyObservation

from backend.app.core.layer2_telemetry_correlation import (
    TelemetryCorrelationReference,
    TelemetryCorrelationResult,
    correlate_telemetry,
)

from backend.app.core.layer2_threat import (
    ThreatObservation,
    ThreatReference,
    ThreatAssessment,
    assess_threat,
)


THREAT_EVIDENCE_SCHEMA_VERSION = 1
MAX_EVIDENCE_REVISION = 2**63-1
MAX_NETWORK_EVIDENCE_PAYLOAD_BYTES = 32768


class NetworkThreatEvidenceState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(c) <= 126 for c in value)
    ):
        raise ValueError("Invalid evidence identity")

    return value


def _revision(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_EVIDENCE_REVISION
    ):
        raise ValueError("Invalid evidence revision")

    return value


def _timestamp(value):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Invalid evidence timestamp")

    return value.astimezone(timezone.utc)


def _authority(value):
    if value is not False:
        raise ValueError("Operational authority prohibited")


@dataclass(frozen=True, slots=True)
class NetworkThreatEvidence:
    evidence_id: str
    evidence_revision: int
    threat: ThreatObservation
    payload: bytes | None
    topology: TopologyObservation | None
    membership: ZoneMembership | None
    collected_at: datetime
    schema_version: int = THREAT_EVIDENCE_SCHEMA_VERSION
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.evidence_id)
        _revision(self.evidence_revision)

        if type(self.threat) is not ThreatObservation:
            raise ValueError("Invalid threat observation")

        if self.payload is not None and (
            type(self.payload) is not bytes
            or len(self.payload) > MAX_NETWORK_EVIDENCE_PAYLOAD_BYTES
        ):
            raise ValueError("Invalid bounded telemetry payload")

        if self.topology is not None and (
            type(self.topology) is not TopologyObservation
        ):
            raise ValueError("Invalid topology observation")

        if self.membership is not None and (
            type(self.membership) is not ZoneMembership
        ):
            raise ValueError("Invalid membership observation")

        if (
            type(self.schema_version) is not int
            or self.schema_version != THREAT_EVIDENCE_SCHEMA_VERSION
        ):
            raise ValueError("Invalid evidence schema version")

        object.__setattr__(
            self, "collected_at",
            _timestamp(self.collected_at),
        )

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class NetworkThreatEvidenceReference:
    evidence_id: str
    expected_revision: int
    threat_reference: ThreatReference
    correlation_reference: TelemetryCorrelationReference
    expected_collected_at: datetime
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.evidence_id)
        _revision(self.expected_revision)

        if type(self.threat_reference) is not ThreatReference:
            raise ValueError("Invalid threat reference")

        if type(self.correlation_reference) is not TelemetryCorrelationReference:
            raise ValueError("Invalid correlation reference")

        object.__setattr__(
            self, "expected_collected_at",
            _timestamp(self.expected_collected_at),
        )

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class NetworkThreatEvidenceAssessment:
    state: NetworkThreatEvidenceState
    reason_codes: tuple[str, ...]
    evidence_id: str
    threat_assessment: ThreatAssessment
    correlation: TelemetryCorrelationResult | None = None
    resource_id: str | None = None

    @property
    def reference_consistent(self):
        return (
            self.state is
                NetworkThreatEvidenceState.CURRENT_REFERENCE
            and self.resource_id is not None
        )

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
    NetworkThreatEvidenceState.REJECTED,
    NetworkThreatEvidenceState.CONFLICTING,
    NetworkThreatEvidenceState.STALE,
    NetworkThreatEvidenceState.INSUFFICIENT_EVIDENCE,
)


def assess_network_threat_evidence(
    evidence: NetworkThreatEvidence,
    *,
    reference: NetworkThreatEvidenceReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> NetworkThreatEvidenceAssessment:
    """Recompute both independent evidence assessments."""

    if type(evidence) is not NetworkThreatEvidence:
        raise TypeError("Invalid network threat evidence")

    if type(reference) is not NetworkThreatEvidenceReference:
        raise TypeError("Invalid network threat evidence reference")

    evaluated = _timestamp(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= timedelta(days=1)
    ):
        raise ValueError("Invalid maximum_age")

    groups = {state: [] for state in PRECEDENCE}

    rejected = groups[NetworkThreatEvidenceState.REJECTED]
    conflicting = groups[NetworkThreatEvidenceState.CONFLICTING]
    stale = groups[NetworkThreatEvidenceState.STALE]
    insufficient = groups[
        NetworkThreatEvidenceState.INSUFFICIENT_EVIDENCE
    ]

    threat = evidence.threat

    threat_result = assess_threat(
        threat,
        reference=reference.threat_reference,
        evaluated_at=evaluated,
        maximum_age=maximum_age,
    )

    def collect(result, prefix):
        state = NetworkThreatEvidenceState(result.state.value)

        if state in groups:
            groups[state].extend(
                f"{prefix}:{reason}"
                for reason in result.reason_codes
            )

    collect(threat_result, "THREAT")

    required = reference.correlation_reference
    expected_topology = required.expected_topology

    if (
        reference.threat_reference.telemetry_reference
        != required.telemetry_reference
    ):
        conflicting.append("INDEPENDENT_TELEMETRY_REFERENCE_CONFLICT")

    if evidence.evidence_id != reference.evidence_id:
        conflicting.append("EVIDENCE_ID_MISMATCH")

    if evidence.evidence_revision > reference.expected_revision:
        conflicting.append("EVIDENCE_REVISION_AHEAD")

    elif evidence.evidence_revision < reference.expected_revision:
        stale.append("EVIDENCE_REVISION_BEHIND")

    if evidence.collected_at > evaluated:
        rejected.append("EVIDENCE_FROM_FUTURE")

    elif evaluated-evidence.collected_at > maximum_age:
        stale.append("EVIDENCE_EXPIRED")

    if reference.expected_collected_at > evaluated:
        rejected.append("EVIDENCE_REFERENCE_FROM_FUTURE")

    if evidence.collected_at != reference.expected_collected_at:
        conflicting.append("COLLECTION_TIME_MISMATCH")

    if threat.observed_at > evidence.collected_at:
        conflicting.append("EVIDENCE_PREDATES_THREAT")

    source = threat.source

    if (
        source.resource_id != expected_topology.resource_id
        or source.formation != expected_topology.formation
        or source.zone_id != expected_topology.zone_id
        or source.component_id != expected_topology.component_binding
    ):
        conflicting.append("THREAT_SOURCE_REFERENCE_MISMATCH")

    if evidence.topology is None:
        insufficient.append("TOPOLOGY_EVIDENCE_MISSING")
    else:
        topology = evidence.topology

        if (
            topology.resource_id != source.resource_id
            or topology.formation != source.formation
            or topology.zone_id != source.zone_id
            or topology.component_binding != source.component_id
        ):
            conflicting.append("THREAT_TOPOLOGY_BINDING_MISMATCH")

        if topology.observed_at > evaluated:
            rejected.append("TOPOLOGY_FROM_FUTURE")

        if topology.observed_at > evidence.collected_at:
            conflicting.append("COLLECTION_PREDATES_TOPOLOGY")

    if evidence.membership is None:
        insufficient.append("MEMBERSHIP_EVIDENCE_MISSING")
    else:
        membership = evidence.membership

        if (
            membership.resource_id != source.resource_id
            or membership.formation != source.formation
            or membership.zone_id != source.zone_id
            or membership.component_id != source.component_id
        ):
            conflicting.append("THREAT_MEMBERSHIP_BINDING_MISMATCH")

        if membership.observed_at > evaluated:
            rejected.append("MEMBERSHIP_FROM_FUTURE")

        if membership.observed_at > evidence.collected_at:
            conflicting.append("COLLECTION_PREDATES_MEMBERSHIP")

    correlation = None

    if evidence.payload is None:
        insufficient.append("TELEMETRY_PAYLOAD_MISSING")

        # A missing payload must not suppress independently
        # visible rejection, conflict or staleness in the
        # supplied topology and membership declarations.
        for label, observation in (
            ("TOPOLOGY", evidence.topology),
            ("MEMBERSHIP", evidence.membership),
        ):
            if observation is None:
                continue

            state = observation.verification_state.value

            mapping = {
                "REJECTED": NetworkThreatEvidenceState.REJECTED,
                "CONFLICTING": NetworkThreatEvidenceState.CONFLICTING,
                "STALE": NetworkThreatEvidenceState.STALE,
                "UNKNOWN":
                    NetworkThreatEvidenceState.INSUFFICIENT_EVIDENCE,
                "UNVERIFIED":
                    NetworkThreatEvidenceState.INSUFFICIENT_EVIDENCE,
            }

            if state in mapping:
                groups[mapping[state]].append(
                    f"{label}:DECLARED_{state}"
                )

            if evaluated-observation.observed_at > maximum_age:
                stale.append(f"{label}:EVIDENCE_EXPIRED")

    else:
        correlation = correlate_telemetry(
            evidence.payload,
            reference=required,
            topology=evidence.topology,
            membership=evidence.membership,
            evaluated_at=evaluated,
            maximum_age=maximum_age,
        )

        collect(correlation, "CORRELATION")

        normalized = correlation.ingestion.normalization.event

        if normalized is not None:
            if normalized != threat.telemetry:
                conflicting.append("NORMALIZED_EVENT_CONTENT_MISMATCH")

            if normalized.received_at > threat.observed_at:
                conflicting.append("THREAT_PREDATES_NORMALIZED_RECEIPT")

            if normalized.received_at > evidence.collected_at:
                conflicting.append("COLLECTION_PREDATES_TELEMETRY")

        elif correlation.state.value == "CURRENT_REFERENCE":
            rejected.append("CURRENT_CORRELATION_WITHOUT_EVENT")

        if correlation.state.value == "CURRENT_REFERENCE":
            if correlation.resource_id != source.resource_id:
                conflicting.append("CORRELATED_RESOURCE_MISMATCH")

    state = next(
        (
            candidate for candidate in PRECEDENCE
            if groups[candidate]
        ),
        NetworkThreatEvidenceState.CURRENT_REFERENCE,
    )

    reasons = tuple(dict.fromkeys(
        reason
        for candidate in PRECEDENCE
        for reason in groups[candidate]
    ))

    return NetworkThreatEvidenceAssessment(
        state=state,
        reason_codes=reasons or (
            "CURRENT_NETWORK_THREAT_EVIDENCE_REFERENCE",
        ),
        evidence_id=evidence.evidence_id,
        threat_assessment=threat_result,
        correlation=correlation,
        resource_id=(
            source.resource_id
            if state is NetworkThreatEvidenceState.CURRENT_REFERENCE
            else None
        ),
    )
