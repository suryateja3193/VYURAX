"""Offline Layer 2 telemetry correlation and formation binding.

Correlation joins independently supplied reference contracts.
It does not authenticate telemetry, establish live resource
ownership, confirm threats or grant operational authority.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_membership import (
    ZoneMembership,
    MembershipAssessment,
    assess_membership,
)

from backend.app.core.layer2_topology import (
    TopologyObservation,
    TopologyAssessment,
    assess_topology,
)

from backend.app.core.layer2_telemetry import (
    TelemetryReference,
    MAX_TELEMETRY_SEQUENCE,
)

from backend.app.core.layer2_telemetry_ingestion import (
    TelemetryIngestionResult,
    assess_telemetry_ingestion,
)


class TelemetryCorrelationState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _reference(value, field):
    if type(value) is not str:
        raise TypeError(f"Invalid {field} type.")

    if (
        not value
        or len(value) > 256
        or not all(33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError(f"Invalid {field}.")

    return value


def _counter(value, field):
    if type(value) is not int:
        raise TypeError(f"Invalid {field} type.")

    if not 1 <= value <= MAX_TELEMETRY_SEQUENCE:
        raise ValueError(f"Invalid {field}.")

    return value


@dataclass(frozen=True, slots=True)
class TelemetryCorrelationReference:
    """Independent expected event-to-resource association."""

    correlation_id: str
    correlation_revision: int
    telemetry_reference: TelemetryReference
    expected_topology: TopologyObservation
    expected_membership_id: str
    expected_membership_binding: str
    expected_membership_generation: int
    expected_policy_revision: int
    expected_membership_evidence_reference: str
    execution_authorized: bool = False

    def __post_init__(self):
        for field in (
            "correlation_id",
            "expected_membership_id",
            "expected_membership_binding",
            "expected_membership_evidence_reference",
        ):
            _reference(getattr(self, field), field)

        for field in (
            "correlation_revision",
            "expected_membership_generation",
            "expected_policy_revision",
        ):
            _counter(getattr(self, field), field)

        if type(self.telemetry_reference) is not TelemetryReference:
            raise TypeError("Invalid telemetry reference.")

        if type(self.expected_topology) is not TopologyObservation:
            raise TypeError("Invalid topology reference.")

        source = self.telemetry_reference.source
        topology = self.expected_topology

        if (
            source.formation != topology.formation
            or source.zone_id != topology.zone_id
            or source.component_id != topology.component_binding
        ):
            raise ValueError("Correlation reference binding mismatch.")

        if self.execution_authorized is not False:
            raise ValueError("Execution authority prohibited.")

    @property
    def resource_id(self):
        return self.expected_topology.resource_id

    @property
    def source_authenticated(self):
        return False

    @property
    def communication_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class TelemetryCorrelationResult:
    state: TelemetryCorrelationState
    reason_codes: tuple[str, ...]
    correlation_id: str
    correlation_revision: int
    ingestion: TelemetryIngestionResult
    topology: TopologyAssessment | None = None
    resource_id: str | None = None
    membership: MembershipAssessment | None = None

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def collection_authorized(self):
        return False

    @property
    def persistence_authorized(self):
        return False

    @property
    def source_authenticated(self):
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
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False

    @property
    def threat_confirmed(self):
        return False


_PRECEDENCE = (
    TelemetryCorrelationState.REJECTED,
    TelemetryCorrelationState.CONFLICTING,
    TelemetryCorrelationState.STALE,
    TelemetryCorrelationState.INSUFFICIENT_EVIDENCE,
    TelemetryCorrelationState.CURRENT_REFERENCE,
)


def correlate_telemetry(
    payload: bytes,
    *,
    reference: TelemetryCorrelationReference,
    topology: TopologyObservation | None,
    membership: ZoneMembership | None,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> TelemetryCorrelationResult:
    """Join normalized telemetry and independent resource evidence."""

    if type(reference) is not TelemetryCorrelationReference:
        raise TypeError("Invalid correlation reference.")

    if topology is not None and type(topology) is not TopologyObservation:
        raise TypeError("Invalid topology observation.")

    if membership is not None and type(membership) is not ZoneMembership:
        raise TypeError("Invalid membership observation.")

    if type(evaluated_at) is not datetime:
        raise TypeError("Invalid evaluation timestamp.")

    if (
        evaluated_at.tzinfo is None
        or evaluated_at.utcoffset() is None
    ):
        raise ValueError("Evaluation timestamp requires offset.")

    now = evaluated_at.astimezone(timezone.utc)

    if type(maximum_age) is not timedelta:
        raise TypeError("Invalid maximum evidence age.")

    if not timedelta(0) < maximum_age <= timedelta(days=1):
        raise ValueError("Maximum evidence age must be bounded.")

    ingestion = assess_telemetry_ingestion(
        payload,
        reference=reference.telemetry_reference,
        evaluated_at=now,
        maximum_age=maximum_age,
    )

    states = {
        TelemetryCorrelationState(ingestion.state.value)
    }

    reasons = [
        f"TELEMETRY_{reason}"
        for reason in ingestion.reason_codes
    ]

    def mark(state, reason):
        states.add(state)
        reasons.append(reason)

    def conflict(reason):
        mark(
            TelemetryCorrelationState.CONFLICTING,
            reason,
        )

    def insufficient(reason):
        mark(
            TelemetryCorrelationState.INSUFFICIENT_EVIDENCE,
            reason,
        )

    event = ingestion.normalization.event
    topology_assessment = None
    membership_assessment = None

    if topology is None:
        insufficient("TOPOLOGY_EVIDENCE_MISSING")

    if membership is None:
        insufficient("MEMBERSHIP_EVIDENCE_MISSING")

    if topology is not None:
        expected = reference.expected_topology

        declared = topology.verification_state.value

        if declared in {"REJECTED", "CONFLICTING", "STALE"}:
            mark(
                TelemetryCorrelationState(declared),
                f"TOPOLOGY_DECLARED_{declared}",
            )

        if topology.topology_revision > expected.topology_revision:
            conflict("UNEXPECTED_FUTURE_TOPOLOGY_REVISION")

        elif topology.topology_revision < expected.topology_revision:
            mark(
                TelemetryCorrelationState.STALE,
                "STALE_TOPOLOGY_REVISION",
            )

        for field in (
            "topology_id",
            "resource_type",
            "namespace_reference",
            "interface_reference",
            "network_address_reference",
            "policy_reference",
            "ownership_reference",
            "observation_reference",
        ):
            if getattr(topology, field) != getattr(expected, field):
                conflict(f"TOPOLOGY_{field.upper()}_MISMATCH")

        if topology.resource_id != expected.resource_id:
            conflict("TOPOLOGY_RESOURCE_ID_MISMATCH")

        if topology.formation != expected.formation:
            conflict("TOPOLOGY_FORMATION_MISMATCH")

        if topology.zone_id != expected.zone_id:
            conflict("TOPOLOGY_ZONE_MISMATCH")

        if topology.component_binding != expected.component_binding:
            conflict("TOPOLOGY_COMPONENT_MISMATCH")

        if topology.observed_at > now:
            mark(
                TelemetryCorrelationState.REJECTED,
                "FUTURE_TOPOLOGY_OBSERVATION",
            )

        if now-topology.observed_at > maximum_age:
            mark(
                TelemetryCorrelationState.STALE,
                "STALE_TOPOLOGY_OBSERVATION",
            )

        if event is not None:
            source = event.source

            if source.formation != topology.formation:
                conflict("EVENT_TOPOLOGY_FORMATION_MISMATCH")

            if source.zone_id != topology.zone_id:
                conflict("EVENT_TOPOLOGY_ZONE_MISMATCH")

            if source.component_id != topology.component_binding:
                conflict("EVENT_TOPOLOGY_COMPONENT_MISMATCH")

            # A reference observed only after the event cannot
            # establish its resource binding at observation time.
            if topology.observed_at > event.observed_at:
                insufficient("TOPOLOGY_POSTDATES_EVENT")

    if membership is not None:
        expected = reference.expected_topology

        membership_assessment = assess_membership(
            membership,
            expected_resource_id=expected.resource_id,
            expected_formation=expected.formation,
            expected_zone_id=expected.zone_id,
            expected_component_id=expected.component_binding,
            expected_binding_reference=(
                reference.expected_membership_binding
            ),
            expected_policy_revision=(
                reference.expected_policy_revision
            ),
            expected_generation=(
                reference.expected_membership_generation
            ),
            evaluated_at=now,
            maximum_age=maximum_age,
        )

        states.add(
            TelemetryCorrelationState(
                membership_assessment.state.value
            )
        )

        reasons.extend(
            f"MEMBERSHIP_{reason}"
            for reason in membership_assessment.reason_codes
        )

        # Do not allow a lower-priority assessment returned
        # by another contract to mask an independent failure.
        declared = membership.verification_state.value

        if declared in {"REJECTED", "CONFLICTING", "STALE"}:
            mark(
                TelemetryCorrelationState(declared),
                f"MEMBERSHIP_DECLARED_{declared}",
            )

        for actual, required, label in (
            (
                membership.membership_generation,
                reference.expected_membership_generation,
                "MEMBERSHIP_GENERATION",
            ),
            (
                membership.policy_revision,
                reference.expected_policy_revision,
                "MEMBERSHIP_POLICY_REVISION",
            ),
        ):
            if actual > required:
                conflict(f"UNEXPECTED_FUTURE_{label}")
            elif actual < required:
                mark(
                    TelemetryCorrelationState.STALE,
                    f"STALE_{label}",
                )

        for actual, required, reason in (
            (
                membership.membership_id,
                reference.expected_membership_id,
                "MEMBERSHIP_ID_MISMATCH",
            ),
            (
                membership.resource_id,
                expected.resource_id,
                "MEMBERSHIP_RESOURCE_ID_MISMATCH",
            ),
            (
                membership.formation,
                expected.formation,
                "MEMBERSHIP_FORMATION_MISMATCH",
            ),
            (
                membership.zone_id,
                expected.zone_id,
                "MEMBERSHIP_ZONE_MISMATCH",
            ),
            (
                membership.component_id,
                expected.component_binding,
                "MEMBERSHIP_COMPONENT_MISMATCH",
            ),
            (
                membership.evidence_reference,
                reference.expected_membership_evidence_reference,
                "MEMBERSHIP_EVIDENCE_REFERENCE_MISMATCH",
            ),
        ):
            if actual != required:
                conflict(reason)

        if membership.observed_at > now:
            mark(
                TelemetryCorrelationState.REJECTED,
                "FUTURE_MEMBERSHIP_OBSERVATION",
            )

        if now-membership.observed_at > maximum_age:
            mark(
                TelemetryCorrelationState.STALE,
                "STALE_MEMBERSHIP_OBSERVATION",
            )

        if event is not None:
            source = event.source

            if source.formation != membership.formation:
                conflict("EVENT_MEMBERSHIP_FORMATION_MISMATCH")

            if source.zone_id != membership.zone_id:
                conflict("EVENT_MEMBERSHIP_ZONE_MISMATCH")

            if source.component_id != membership.component_id:
                conflict("EVENT_MEMBERSHIP_COMPONENT_MISMATCH")

            if membership.observed_at > event.observed_at:
                insufficient("MEMBERSHIP_POSTDATES_EVENT")

    if topology is not None and membership is not None:
        topology_assessment = assess_topology(
            topology,
            expected=reference.expected_topology,
            membership=membership,
            expected_membership_binding=(
                reference.expected_membership_binding
            ),
            expected_membership_generation=(
                reference.expected_membership_generation
            ),
            expected_policy_revision=(
                reference.expected_policy_revision
            ),
            evaluated_at=now,
            maximum_age=maximum_age,
        )

        states.add(
            TelemetryCorrelationState(
                topology_assessment.state.value
            )
        )

        reasons.extend(
            f"TOPOLOGY_{reason}"
            for reason in topology_assessment.reason_codes
        )

    else:
        # Preserve explicitly rejected or conflicting evidence
        # even if the other required observation is missing.
        for item, label in (
            (topology, "TOPOLOGY"),
            (membership, "MEMBERSHIP"),
        ):
            if item is None:
                continue

            value = item.verification_state.value

            if value in {"REJECTED", "CONFLICTING", "STALE"}:
                mark(
                    TelemetryCorrelationState(value),
                    f"{label}_DECLARED_{value}",
                )

    state = next(
        candidate for candidate in _PRECEDENCE
        if candidate in states
    )

    resource_id = (
        reference.resource_id
        if state is TelemetryCorrelationState.CURRENT_REFERENCE
        else None
    )

    if state is TelemetryCorrelationState.CURRENT_REFERENCE:
        reasons.append("SUPPLIED_RESOURCE_CORRELATION_CONSISTENT")

    return TelemetryCorrelationResult(
        state=state,
        reason_codes=tuple(dict.fromkeys(reasons)),
        correlation_id=reference.correlation_id,
        correlation_revision=reference.correlation_revision,
        ingestion=ingestion,
        topology=topology_assessment,
        resource_id=resource_id,
        membership=membership_assessment,
    )
