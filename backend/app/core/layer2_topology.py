"""Offline Layer 2 topology observation reference contracts.

Observations do not establish live network state, authenticate
evidence, grant communication permission, or authorize execution.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import (
    Formation,
    component_matches_zone,
    get_security_zone,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState,
    MembershipAssessmentState,
    ZoneMembership,
    assess_membership,
)


class TopologyAssessmentState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _reference(value, field):
    if type(value) is not str:
        raise TypeError(f"{field} must be a string.")

    if (
        not value
        or len(value) > 256
        or not all(33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError(f"Invalid {field}.")

    return value


def _revision(value, field):
    if type(value) is not int:
        raise TypeError(f"{field} must be an integer.")

    if not 1 <= value <= 2**63-1:
        raise ValueError(f"Invalid {field}.")

    return value


def _timestamp(value, field):
    if not isinstance(value, datetime):
        raise TypeError(f"{field} must be a datetime.")

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must be timezone-aware.")

    return value.astimezone(timezone.utc)


REFERENCE_FIELDS = (
    "topology_id",
    "resource_id",
    "resource_type",
    "namespace_reference",
    "interface_reference",
    "network_address_reference",
    "policy_reference",
    "ownership_reference",
    "observation_reference",
)


@dataclass(frozen=True, slots=True)
class TopologyObservation:
    topology_id: str
    topology_revision: int
    formation: Formation
    zone_id: str
    resource_id: str
    resource_type: str
    component_binding: str
    namespace_reference: str
    interface_reference: str
    network_address_reference: str
    policy_reference: str
    ownership_reference: str
    observation_reference: str
    observed_at: datetime
    verification_state: MembershipVerificationState
    execution_authorized: bool = False

    def __post_init__(self):
        for field in REFERENCE_FIELDS:
            _reference(getattr(self, field), field)

        _revision(
            self.topology_revision,
            "topology_revision",
        )

        if not isinstance(self.formation, Formation):
            raise TypeError("Invalid formation.")

        zone = get_security_zone(self.zone_id)

        if zone.formation != self.formation:
            raise ValueError("Topology zone formation mismatch.")

        if not component_matches_zone(
            self.component_binding,
            self.zone_id,
        ):
            raise ValueError("Topology component binding mismatch.")

        object.__setattr__(
            self,
            "observed_at",
            _timestamp(self.observed_at, "observed_at"),
        )

        if not isinstance(
            self.verification_state,
            MembershipVerificationState,
        ):
            raise TypeError("Invalid observation verification state.")

        if self.execution_authorized is not False:
            raise ValueError("Topology execution authority prohibited.")


@dataclass(frozen=True, slots=True)
class TopologyAssessment:
    state: TopologyAssessmentState
    reason_codes: tuple[str, ...]

    @property
    def communication_authorized(self):
        return False

    @property
    def execution_authorized(self):
        return False

    @property
    def live_topology_verified(self):
        return False


def assess_topology(
    observation: TopologyObservation,
    *,
    expected: TopologyObservation,
    membership: ZoneMembership,
    expected_membership_binding: str,
    expected_membership_generation: int,
    expected_policy_revision: int,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> TopologyAssessment:
    """Correlate supplied observations and membership references.

    The expected observation and membership are caller-supplied
    reference records. Their provenance is not authenticated here.
    """

    if type(observation) is not TopologyObservation:
        raise TypeError("Invalid topology observation.")

    if type(expected) is not TopologyObservation:
        raise TypeError("Invalid expected topology reference.")

    if type(membership) is not ZoneMembership:
        raise TypeError("Invalid membership reference.")

    _reference(
        expected_membership_binding,
        "expected_membership_binding",
    )

    _revision(
        expected_membership_generation,
        "expected_membership_generation",
    )

    _revision(
        expected_policy_revision,
        "expected_policy_revision",
    )

    now = _timestamp(evaluated_at, "evaluated_at")

    if not isinstance(maximum_age, timedelta):
        raise TypeError("Invalid maximum observation age.")

    if not timedelta(0) < maximum_age <= timedelta(days=1):
        raise ValueError("Maximum observation age must be bounded.")

    reasons = []

    for field in (
        *REFERENCE_FIELDS,
        "formation",
        "zone_id",
        "component_binding",
    ):
        if getattr(observation, field) != getattr(expected, field):
            reasons.append(f"{field.upper()}_MISMATCH")

    if reasons:
        return TopologyAssessment(
            TopologyAssessmentState.CONFLICTING,
            tuple(reasons),
        )

    states = (
        observation.verification_state,
        expected.verification_state,
    )

    if MembershipVerificationState.REJECTED in states:
        return TopologyAssessment(
            TopologyAssessmentState.REJECTED,
            ("REJECTED_TOPOLOGY_EVIDENCE",),
        )

    if MembershipVerificationState.CONFLICTING in states:
        return TopologyAssessment(
            TopologyAssessmentState.CONFLICTING,
            ("CONFLICTING_TOPOLOGY_EVIDENCE",),
        )

    if (
        observation.observed_at > now
        or expected.observed_at > now
    ):
        return TopologyAssessment(
            TopologyAssessmentState.REJECTED,
            ("FUTURE_TOPOLOGY_OBSERVATION",),
        )

    if observation.topology_revision > expected.topology_revision:
        return TopologyAssessment(
            TopologyAssessmentState.CONFLICTING,
            ("UNEXPECTED_FUTURE_TOPOLOGY_REVISION",),
        )

    stale = []

    if observation.topology_revision < expected.topology_revision:
        stale.append("STALE_TOPOLOGY_REVISION")

    if now-observation.observed_at > maximum_age:
        stale.append("STALE_TOPOLOGY_OBSERVATION")

    if now-expected.observed_at > maximum_age:
        stale.append("STALE_EXPECTED_REFERENCE")

    if MembershipVerificationState.STALE in states:
        stale.append("DECLARED_STALE_TOPOLOGY_EVIDENCE")

    if stale:
        return TopologyAssessment(
            TopologyAssessmentState.STALE,
            tuple(stale),
        )

    membership_result = assess_membership(
        membership,
        expected_resource_id=expected.resource_id,
        expected_formation=expected.formation,
        expected_zone_id=expected.zone_id,
        expected_component_id=expected.component_binding,
        expected_binding_reference=expected_membership_binding,
        expected_policy_revision=expected_policy_revision,
        expected_generation=expected_membership_generation,
        evaluated_at=now,
        maximum_age=maximum_age,
    )

    if membership_result.state != MembershipAssessmentState.CURRENT_REFERENCE:
        return TopologyAssessment(
            TopologyAssessmentState(membership_result.state.value),
            tuple(
                f"MEMBERSHIP_{reason}"
                for reason in membership_result.reason_codes
            ),
        )

    if any(
        state != MembershipVerificationState.VERIFIED
        for state in states
    ):
        return TopologyAssessment(
            TopologyAssessmentState.INSUFFICIENT_EVIDENCE,
            ("UNVERIFIED_TOPOLOGY_REFERENCE",),
        )

    return TopologyAssessment(
        TopologyAssessmentState.CURRENT_REFERENCE,
        ("SUPPLIED_TOPOLOGY_AND_MEMBERSHIP_CONSISTENT",),
    )
