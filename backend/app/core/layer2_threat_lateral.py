"""Offline source/destination threat relationship assessment.

Reference consistency does not establish actual communication,
host compromise, authenticated identity or execution authority.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_access_binding import (
    EndpointBindingEvidence,
    EndpointBindingReference,
    EndpointBindingAssessment,
    assess_endpoint_binding,
)

from backend.app.core.layer2_threat import ThreatIndicatorKind

from backend.app.core.layer2_threat_evidence import (
    NetworkThreatEvidence,
    NetworkThreatEvidenceReference,
    NetworkThreatEvidenceAssessment,
    assess_network_threat_evidence,
)


LATERAL_SCHEMA_VERSION = 1
MAX_LATERAL_REVISION = 2**63-1


class LateralAssessmentState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class ResourceRelationship(StrEnum):
    SAME_RESOURCE = "SAME_RESOURCE"
    SAME_ZONE = "SAME_ZONE"
    CROSS_ZONE = "CROSS_ZONE"
    CROSS_FORMATION = "CROSS_FORMATION"


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(c) <= 126 for c in value)
    ):
        raise ValueError("Invalid relationship identity")


def _revision(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_LATERAL_REVISION
    ):
        raise ValueError("Invalid relationship revision")


def _timestamp(value):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Invalid relationship timestamp")

    return value.astimezone(timezone.utc)


def _authority(value):
    if value is not False:
        raise ValueError("Operational authority prohibited")


@dataclass(frozen=True, slots=True)
class LateralMovementEvidence:
    relationship_id: str
    relationship_revision: int
    network_evidence: NetworkThreatEvidence
    destination_evidence: EndpointBindingEvidence | None
    collected_at: datetime
    schema_version: int = LATERAL_SCHEMA_VERSION
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.relationship_id)
        _revision(self.relationship_revision)

        if type(self.network_evidence) is not NetworkThreatEvidence:
            raise ValueError("Invalid network evidence")

        if (
            self.destination_evidence is not None
            and type(self.destination_evidence)
                is not EndpointBindingEvidence
        ):
            raise ValueError("Invalid destination evidence")

        if (
            type(self.schema_version) is not int
            or self.schema_version != LATERAL_SCHEMA_VERSION
        ):
            raise ValueError("Invalid relationship schema version")

        object.__setattr__(
            self, "collected_at",
            _timestamp(self.collected_at),
        )

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class LateralMovementReference:
    relationship_id: str
    expected_revision: int
    network_reference: NetworkThreatEvidenceReference
    destination_reference: EndpointBindingReference
    expected_relationship: ResourceRelationship
    expected_collected_at: datetime
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.relationship_id)
        _revision(self.expected_revision)

        if (
            type(self.network_reference)
            is not NetworkThreatEvidenceReference
        ):
            raise ValueError("Invalid network reference")

        if (
            type(self.destination_reference)
            is not EndpointBindingReference
        ):
            raise ValueError("Invalid destination reference")

        if type(self.expected_relationship) is not ResourceRelationship:
            raise ValueError("Invalid expected relationship")

        object.__setattr__(
            self, "expected_collected_at",
            _timestamp(self.expected_collected_at),
        )

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class LateralMovementAssessment:
    state: LateralAssessmentState
    reason_codes: tuple[str, ...]
    relationship_id: str
    network: NetworkThreatEvidenceAssessment
    destination: EndpointBindingAssessment | None
    relationship: ResourceRelationship | None = None

    @property
    def reference_consistent(self):
        return (
            self.state is LateralAssessmentState.CURRENT_REFERENCE
            and self.relationship is not None
        )

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def cross_boundary_indicator(self):
        return (
            self.reference_consistent
            and self.relationship in {
                ResourceRelationship.CROSS_ZONE,
                ResourceRelationship.CROSS_FORMATION,
            }
        )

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


PRECEDENCE = (
    LateralAssessmentState.REJECTED,
    LateralAssessmentState.CONFLICTING,
    LateralAssessmentState.STALE,
    LateralAssessmentState.INSUFFICIENT_EVIDENCE,
)


def _relationship(source, destination):
    if source == destination:
        return ResourceRelationship.SAME_RESOURCE

    if source.formation != destination.formation:
        return ResourceRelationship.CROSS_FORMATION

    if source.zone_id != destination.zone_id:
        return ResourceRelationship.CROSS_ZONE

    return ResourceRelationship.SAME_ZONE


def assess_lateral_movement(
    evidence: LateralMovementEvidence,
    *,
    reference: LateralMovementReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> LateralMovementAssessment:
    """Assess supplied endpoint relationships without confirming an attack."""

    if type(evidence) is not LateralMovementEvidence:
        raise TypeError("Invalid lateral movement evidence")

    if type(reference) is not LateralMovementReference:
        raise TypeError("Invalid lateral movement reference")

    evaluated = _timestamp(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= timedelta(days=1)
    ):
        raise ValueError("Invalid maximum_age")

    groups = {state: [] for state in PRECEDENCE}

    rejected = groups[LateralAssessmentState.REJECTED]
    conflicting = groups[LateralAssessmentState.CONFLICTING]
    stale = groups[LateralAssessmentState.STALE]
    insufficient = groups[
        LateralAssessmentState.INSUFFICIENT_EVIDENCE
    ]

    def collect(result, prefix):
        state = LateralAssessmentState(result.state.value)

        if state in groups:
            groups[state].extend(
                f"{prefix}:{reason}"
                for reason in result.reason_codes
            )

    network = assess_network_threat_evidence(
        evidence.network_evidence,
        reference=reference.network_reference,
        evaluated_at=evaluated,
        maximum_age=maximum_age,
    )

    collect(network, "NETWORK")

    threat = evidence.network_evidence.threat

    if evidence.relationship_id != reference.relationship_id:
        conflicting.append("RELATIONSHIP_ID_MISMATCH")

    if evidence.relationship_revision > reference.expected_revision:
        conflicting.append("RELATIONSHIP_REVISION_AHEAD")

    elif evidence.relationship_revision < reference.expected_revision:
        stale.append("RELATIONSHIP_REVISION_BEHIND")

    if evidence.collected_at > evaluated:
        rejected.append("RELATIONSHIP_FROM_FUTURE")

    elif evaluated-evidence.collected_at > maximum_age:
        stale.append("RELATIONSHIP_EXPIRED")

    if reference.expected_collected_at > evaluated:
        rejected.append("RELATIONSHIP_REFERENCE_FROM_FUTURE")

    if evidence.collected_at != reference.expected_collected_at:
        conflicting.append("RELATIONSHIP_COLLECTION_TIME_MISMATCH")

    if evidence.network_evidence.collected_at > evidence.collected_at:
        conflicting.append("RELATIONSHIP_PREDATES_NETWORK_EVIDENCE")

    source = threat.source
    destination = threat.destination
    destination_reference = reference.destination_reference

    independently_expected = (
        reference.network_reference
        .threat_reference.expected_destination
    )

    if independently_expected != destination_reference.endpoint:
        conflicting.append("INDEPENDENT_DESTINATION_REFERENCE_CONFLICT")

    if destination is None:
        insufficient.append("DESTINATION_ENDPOINT_MISSING")

    if threat.action is None:
        insufficient.append("ACCESS_ACTION_MISSING")

    destination_result = None
    relationship = None

    supplied = evidence.destination_evidence

    if supplied is None:
        insufficient.append("DESTINATION_EVIDENCE_MISSING")

    else:
        # Independently inspect destination evidence even when
        # other channels are incomplete or conflicting.
        endpoint = destination_reference.endpoint

        destination_result = assess_endpoint_binding(
            endpoint,
            evidence=supplied,
            reference=destination_reference,
            requested_at=threat.observed_at,
            evaluated_at=evaluated,
            maximum_age=maximum_age,
        )

        collect(destination_result, "DESTINATION")

        for label, observation in (
            ("TOPOLOGY", supplied.topology),
            ("MEMBERSHIP", supplied.membership),
        ):
            if observation is None:
                continue

            if observation.observed_at > evaluated:
                rejected.append(
                    f"DESTINATION_{label}_FROM_FUTURE"
                )

            if observation.observed_at > evidence.collected_at:
                conflicting.append(
                    f"RELATIONSHIP_PREDATES_DESTINATION_{label}"
                )

    if destination is not None:
        if destination != destination_reference.endpoint:
            conflicting.append("DESTINATION_ENDPOINT_MISMATCH")

        if (
            source.resource_id == destination.resource_id
            and source != destination
        ):
            conflicting.append("RESOURCE_IDENTITY_BINDING_CONFLICT")

        relationship = _relationship(source, destination)

        if relationship != reference.expected_relationship:
            conflicting.append("RELATIONSHIP_CLASSIFICATION_MISMATCH")

        if (
            threat.indicator is
                ThreatIndicatorKind.CROSS_ZONE_ACTIVITY
            and relationship not in {
                ResourceRelationship.CROSS_ZONE,
                ResourceRelationship.CROSS_FORMATION,
            }
        ):
            conflicting.append("CROSS_ZONE_INDICATOR_MISMATCH")

        if (
            threat.indicator is
                ThreatIndicatorKind.CROSS_FORMATION_ACTIVITY
            and relationship is not ResourceRelationship.CROSS_FORMATION
        ):
            conflicting.append("CROSS_FORMATION_INDICATOR_MISMATCH")

        if (
            threat.indicator is
                ThreatIndicatorKind.LATERAL_MOVEMENT_INDICATOR
            and relationship is ResourceRelationship.SAME_RESOURCE
        ):
            conflicting.append("LATERAL_INDICATOR_RESOURCE_MISMATCH")

    state = next(
        (
            candidate for candidate in PRECEDENCE
            if groups[candidate]
        ),
        LateralAssessmentState.CURRENT_REFERENCE,
    )

    reasons = tuple(dict.fromkeys(
        reason
        for candidate in PRECEDENCE
        for reason in groups[candidate]
    ))

    return LateralMovementAssessment(
        state=state,
        reason_codes=reasons or (
            "CURRENT_ENDPOINT_RELATIONSHIP_REFERENCE",
        ),
        relationship_id=evidence.relationship_id,
        network=network,
        destination=destination_result,
        relationship=(
            relationship
            if state is LateralAssessmentState.CURRENT_REFERENCE
            else None
        ),
    )
