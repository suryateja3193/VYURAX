"""Bounded offline multi-event defensive correlation.

Correlated reference evidence is not proof of communication,
compromise, attribution or operational execution authority.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_threat_lateral import (
    LateralMovementEvidence,
    LateralMovementReference,
    LateralMovementAssessment,
    assess_lateral_movement,
)


CORRELATION_SCHEMA_VERSION = 1
MAX_CORRELATION_EVENTS = 128
MAX_CORRELATION_REVISION = 2**63-1
MAX_CORRELATION_WINDOW = timedelta(hours=1)


class ThreatCorrelationState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


PRECEDENCE = (
    ThreatCorrelationState.REJECTED,
    ThreatCorrelationState.CONFLICTING,
    ThreatCorrelationState.STALE,
    ThreatCorrelationState.INSUFFICIENT_EVIDENCE,
)


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(c) <= 126 for c in value)
    ):
        raise ValueError("Invalid correlation identity")


def _revision(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_CORRELATION_REVISION
    ):
        raise ValueError("Invalid correlation revision")


def _timestamp(value):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Invalid correlation timestamp")

    return value.astimezone(timezone.utc)


def _authority(value):
    if value is not False:
        raise ValueError("Operational authority prohibited")


def _bounded_tuple(values, expected_type):
    if (
        type(values) is not tuple
        or len(values) > MAX_CORRELATION_EVENTS
        or any(type(value) is not expected_type for value in values)
    ):
        raise ValueError("Invalid bounded correlation inventory")


@dataclass(frozen=True, slots=True)
class ThreatCorrelationEvidence:
    correlation_id: str
    correlation_revision: int
    observations: tuple[LateralMovementEvidence, ...]
    collected_at: datetime
    schema_version: int = CORRELATION_SCHEMA_VERSION
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.correlation_id)
        _revision(self.correlation_revision)
        _bounded_tuple(
            self.observations,
            LateralMovementEvidence,
        )

        if (
            type(self.schema_version) is not int
            or self.schema_version != CORRELATION_SCHEMA_VERSION
        ):
            raise ValueError("Invalid schema version")

        object.__setattr__(
            self, "collected_at",
            _timestamp(self.collected_at),
        )

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class ThreatCorrelationReference:
    correlation_id: str
    expected_revision: int
    event_references: tuple[LateralMovementReference, ...]
    expected_collected_at: datetime
    correlation_window: timedelta
    minimum_events: int = 2
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.correlation_id)
        _revision(self.expected_revision)

        _bounded_tuple(
            self.event_references,
            LateralMovementReference,
        )

        if (
            type(self.minimum_events) is not int
            or not 2 <= self.minimum_events <= MAX_CORRELATION_EVENTS
        ):
            raise ValueError("Invalid minimum event count")

        if (
            type(self.correlation_window) is not timedelta
            or not timedelta(0) < self.correlation_window
                <= MAX_CORRELATION_WINDOW
        ):
            raise ValueError("Invalid correlation window")

        object.__setattr__(
            self, "expected_collected_at",
            _timestamp(self.expected_collected_at),
        )

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class ThreatCorrelationAssessment:
    state: ThreatCorrelationState
    reason_codes: tuple[str, ...]
    correlation_id: str
    assessments: tuple[LateralMovementAssessment, ...]
    correlated_event_ids: tuple[str, ...] = ()
    correlated_resource_ids: tuple[str, ...] = ()

    @property
    def reference_consistent(self):
        return self.state is ThreatCorrelationState.CURRENT_REFERENCE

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


def assess_threat_correlation(
    evidence: ThreatCorrelationEvidence,
    *,
    reference: ThreatCorrelationReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> ThreatCorrelationAssessment:
    """Reassess independently referenced events and their consistency."""

    if type(evidence) is not ThreatCorrelationEvidence:
        raise TypeError("Invalid correlation evidence")

    if type(reference) is not ThreatCorrelationReference:
        raise TypeError("Invalid correlation reference")

    evaluated = _timestamp(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= timedelta(days=1)
    ):
        raise ValueError("Invalid maximum age")

    groups = {state: [] for state in PRECEDENCE}

    rejected = groups[ThreatCorrelationState.REJECTED]
    conflicting = groups[ThreatCorrelationState.CONFLICTING]
    stale = groups[ThreatCorrelationState.STALE]
    insufficient = groups[
        ThreatCorrelationState.INSUFFICIENT_EVIDENCE
    ]

    if evidence.correlation_id != reference.correlation_id:
        conflicting.append("CORRELATION_ID_MISMATCH")

    if evidence.correlation_revision > reference.expected_revision:
        conflicting.append("CORRELATION_REVISION_AHEAD")

    elif evidence.correlation_revision < reference.expected_revision:
        stale.append("CORRELATION_REVISION_BEHIND")

    if evidence.collected_at > evaluated:
        rejected.append("CORRELATION_FROM_FUTURE")

    elif evaluated-evidence.collected_at > maximum_age:
        stale.append("CORRELATION_EXPIRED")

    if reference.expected_collected_at > evaluated:
        rejected.append("CORRELATION_REFERENCE_FROM_FUTURE")

    if evidence.collected_at != reference.expected_collected_at:
        conflicting.append("COLLECTION_TIME_MISMATCH")

    observations = {}
    references = {}
    telemetry_ids = set()
    threat_ids = set()
    network_ids = set()
    resource_bindings = {}

    ordered = sorted(
        evidence.observations,
        key=lambda item: (
            item.collected_at,
            item.relationship_id,
            item.network_evidence.threat.telemetry.event_id,
        ),
    )

    for item in ordered:
        threat = item.network_evidence.threat
        event = threat.telemetry

        if item.relationship_id in observations:
            conflicting.append("DUPLICATE_RELATIONSHIP_ID")
        else:
            observations[item.relationship_id] = item

        if event.event_id in telemetry_ids:
            conflicting.append("DUPLICATE_TELEMETRY_EVENT_ID")

        telemetry_ids.add(event.event_id)

        if threat.threat_id in threat_ids:
            conflicting.append("DUPLICATE_THREAT_ID")

        threat_ids.add(threat.threat_id)

        if item.network_evidence.evidence_id in network_ids:
            conflicting.append("DUPLICATE_NETWORK_EVIDENCE_ID")

        network_ids.add(item.network_evidence.evidence_id)

        if item.collected_at > evaluated:
            rejected.append("MEMBER_FROM_FUTURE")

        if item.collected_at > evidence.collected_at:
            conflicting.append("CORRELATION_PREDATES_MEMBER")

        if threat.observed_at > evaluated:
            rejected.append("MEMBER_THREAT_FROM_FUTURE")

        if event.received_at > evaluated:
            rejected.append("MEMBER_TELEMETRY_FROM_FUTURE")

        for endpoint in (threat.source, threat.destination):
            if endpoint is None:
                continue

            existing = resource_bindings.get(endpoint.resource_id)

            if existing is not None and existing != endpoint:
                conflicting.append("CROSS_EVENT_RESOURCE_BINDING_CONFLICT")

            resource_bindings[endpoint.resource_id] = endpoint

    for item in sorted(
        reference.event_references,
        key=lambda value: value.relationship_id,
    ):
        if item.relationship_id in references:
            conflicting.append("DUPLICATE_EVENT_REFERENCE")
        else:
            references[item.relationship_id] = item

        if item.expected_collected_at > evaluated:
            rejected.append("MEMBER_REFERENCE_FROM_FUTURE")

    missing = set(references)-set(observations)
    unexpected = set(observations)-set(references)

    for identity in sorted(missing):
        insufficient.append(f"MISSING_EVENT:{identity}")

    for identity in sorted(unexpected):
        conflicting.append(f"UNEXPECTED_EVENT:{identity}")

    if len(telemetry_ids) < reference.minimum_events:
        insufficient.append("MINIMUM_DISTINCT_EVENTS_NOT_MET")

    if len(references) < reference.minimum_events:
        insufficient.append("MINIMUM_REFERENCES_NOT_MET")

    assessments = []

    for identity in sorted(set(observations) & set(references)):
        result = assess_lateral_movement(
            observations[identity],
            reference=references[identity],
            evaluated_at=evaluated,
            maximum_age=maximum_age,
        )

        assessments.append(result)

        state = ThreatCorrelationState(result.state.value)

        if state in groups:
            groups[state].extend(
                f"MEMBER:{identity}:{reason}"
                for reason in result.reason_codes
            )

    if ordered:
        first = min(
            item.network_evidence.threat.telemetry.observed_at
            for item in ordered
        )

        last = max(
            item.network_evidence.threat.telemetry.observed_at
            for item in ordered
        )

        if last-first > reference.correlation_window:
            conflicting.append("CORRELATION_WINDOW_EXCEEDED")

        if evidence.collected_at-first > maximum_age:
            stale.append("CORRELATION_MEMBER_EXPIRED")

    state = next(
        (
            item for item in PRECEDENCE
            if groups[item]
        ),
        ThreatCorrelationState.CURRENT_REFERENCE,
    )

    reasons = tuple(dict.fromkeys(
        reason
        for item in PRECEDENCE
        for reason in groups[item]
    ))

    current = state is ThreatCorrelationState.CURRENT_REFERENCE

    return ThreatCorrelationAssessment(
        state=state,
        reason_codes=reasons or (
            "CURRENT_MULTI_EVENT_REFERENCE",
        ),
        correlation_id=evidence.correlation_id,
        assessments=tuple(assessments),
        correlated_event_ids=(
            tuple(sorted(telemetry_ids))
            if current else ()
        ),
        correlated_resource_ids=(
            tuple(sorted(resource_bindings))
            if current else ()
        ),
    )
