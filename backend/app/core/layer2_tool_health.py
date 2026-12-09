"""Offline Layer 2 security tool health contracts.

These records describe supplied references and observations.
They do not execute tools, authenticate observations, verify live
security enforcement, or authorize operational actions.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import (
    Formation,
    get_component_formation,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState,
)


class ToolFunction(StrEnum):
    NETWORK_SEGMENTATION = "NETWORK_SEGMENTATION"
    PACKET_FILTERING = "PACKET_FILTERING"
    NETWORK_MONITORING = "NETWORK_MONITORING"
    INTRUSION_DETECTION = "INTRUSION_DETECTION"
    NETWORK_OBSERVATION = "NETWORK_OBSERVATION"


class ToolAvailability(StrEnum):
    UNKNOWN = "UNKNOWN"
    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"


class ToolHealthState(StrEnum):
    UNKNOWN = "UNKNOWN"
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    UNAVAILABLE = "UNAVAILABLE"


class ToolHealthAssessmentState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _identity(value, field):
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


def _enum(value, enum_type, field):
    if type(value) is not enum_type:
        raise TypeError(f"Invalid {field} enumeration.")

    return value


@dataclass(frozen=True, slots=True)
class ToolIdentity:
    tool_id: str
    tool_name: str
    formation: Formation
    component_id: str
    function: ToolFunction

    def __post_init__(self):
        _identity(self.tool_id, "tool_id")
        _identity(self.tool_name, "tool_name")
        _identity(self.component_id, "component_id")

        _enum(self.formation, Formation, "formation")
        _enum(self.function, ToolFunction, "function")

        if get_component_formation(self.component_id) != self.formation:
            raise ValueError("Tool component formation mismatch.")


@dataclass(frozen=True, slots=True)
class ToolHealthObservation:
    observation_id: str
    identity: ToolIdentity
    availability: ToolAvailability
    health: ToolHealthState
    version_reference: str
    capability_reference: str
    evidence_reference: str
    observed_at: datetime
    verification_state: MembershipVerificationState
    observation_revision: int
    execution_authorized: bool = False

    def __post_init__(self):
        if type(self.identity) is not ToolIdentity:
            raise TypeError("Invalid tool identity.")

        for field in (
            "observation_id",
            "version_reference",
            "capability_reference",
            "evidence_reference",
        ):
            _identity(getattr(self, field), field)

        _enum(self.availability, ToolAvailability, "availability")
        _enum(self.health, ToolHealthState, "health")

        _enum(
            self.verification_state,
            MembershipVerificationState,
            "verification_state",
        )

        _revision(
            self.observation_revision,
            "observation_revision",
        )

        object.__setattr__(
            self,
            "observed_at",
            _timestamp(self.observed_at, "observed_at"),
        )

        if self.execution_authorized is not False:
            raise ValueError("Tool execution authority prohibited.")


@dataclass(frozen=True, slots=True)
class ToolHealthAssessment:
    state: ToolHealthAssessmentState
    effective_health: ToolHealthState
    reason_codes: tuple[str, ...]

    @property
    def communication_authorized(self):
        return False

    @property
    def execution_authorized(self):
        return False

    @property
    def live_health_verified(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False


def assess_tool_health(
    observation: ToolHealthObservation,
    *,
    expected_identity: ToolIdentity,
    expected_revision: int,
    expected_version_reference: str,
    expected_capability_reference: str,
    expected_evidence_reference: str,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> ToolHealthAssessment:
    """Assess caller-supplied tool health references without execution."""

    if type(observation) is not ToolHealthObservation:
        raise TypeError("Invalid health observation.")

    if type(expected_identity) is not ToolIdentity:
        raise TypeError("Invalid expected tool identity.")

    _revision(expected_revision, "expected_revision")

    _identity(
        expected_version_reference,
        "expected_version_reference",
    )

    _identity(
        expected_capability_reference,
        "expected_capability_reference",
    )

    _identity(
        expected_evidence_reference,
        "expected_evidence_reference",
    )

    now = _timestamp(evaluated_at, "evaluated_at")

    if not isinstance(maximum_age, timedelta):
        raise TypeError("Invalid maximum health evidence age.")

    if not timedelta(0) < maximum_age <= timedelta(days=1):
        raise ValueError("Maximum health evidence age must be bounded.")

    def result(state, reasons, health=ToolHealthState.UNKNOWN):
        return ToolHealthAssessment(
            state=state,
            effective_health=health,
            reason_codes=tuple(reasons),
        )

    state = observation.verification_state

    if state == MembershipVerificationState.REJECTED:
        return result(
            ToolHealthAssessmentState.REJECTED,
            ("REJECTED_HEALTH_EVIDENCE",),
        )

    if observation.observed_at > now:
        return result(
            ToolHealthAssessmentState.REJECTED,
            ("FUTURE_HEALTH_OBSERVATION",),
        )

    conflicts = []

    if observation.identity != expected_identity:
        conflicts.append("TOOL_IDENTITY_MISMATCH")

    if observation.version_reference != expected_version_reference:
        conflicts.append("VERSION_REFERENCE_MISMATCH")

    if observation.capability_reference != expected_capability_reference:
        conflicts.append("CAPABILITY_REFERENCE_MISMATCH")

    if observation.evidence_reference != expected_evidence_reference:
        conflicts.append("EVIDENCE_REFERENCE_MISMATCH")

    if observation.observation_revision > expected_revision:
        conflicts.append("UNEXPECTED_FUTURE_HEALTH_REVISION")

    if state == MembershipVerificationState.CONFLICTING:
        conflicts.append("CONFLICTING_HEALTH_EVIDENCE")

    compatible = {
        ToolAvailability.UNKNOWN: {
            ToolHealthState.UNKNOWN,
        },
        ToolAvailability.AVAILABLE: {
            ToolHealthState.UNKNOWN,
            ToolHealthState.HEALTHY,
            ToolHealthState.DEGRADED,
        },
        ToolAvailability.UNAVAILABLE: {
            ToolHealthState.UNKNOWN,
            ToolHealthState.UNAVAILABLE,
        },
    }

    if observation.health not in compatible[observation.availability]:
        conflicts.append("AVAILABILITY_HEALTH_CONFLICT")

    if conflicts:
        return result(
            ToolHealthAssessmentState.CONFLICTING,
            conflicts,
        )

    stale = []

    if observation.observation_revision < expected_revision:
        stale.append("STALE_HEALTH_REVISION")

    if now-observation.observed_at > maximum_age:
        stale.append("STALE_HEALTH_OBSERVATION")

    if state == MembershipVerificationState.STALE:
        stale.append("DECLARED_STALE_HEALTH_EVIDENCE")

    if stale:
        return result(
            ToolHealthAssessmentState.STALE,
            stale,
        )

    if state != MembershipVerificationState.VERIFIED:
        return result(
            ToolHealthAssessmentState.INSUFFICIENT_EVIDENCE,
            ("UNVERIFIED_HEALTH_EVIDENCE",),
        )

    if (
        observation.availability == ToolAvailability.UNKNOWN
        or observation.health == ToolHealthState.UNKNOWN
    ):
        return result(
            ToolHealthAssessmentState.INSUFFICIENT_EVIDENCE,
            ("UNKNOWN_TOOL_AVAILABILITY_OR_HEALTH",),
        )

    return result(
        ToolHealthAssessmentState.CURRENT_REFERENCE,
        ("SUPPLIED_HEALTH_REFERENCES_CONSISTENT",),
        observation.health,
    )
