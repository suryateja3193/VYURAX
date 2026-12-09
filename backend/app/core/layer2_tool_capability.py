"""Offline availability and capability assessment for Layer 2.

Capability declarations are caller-supplied references. They do not
authenticate tools, demonstrate functional enforcement, or authorize
execution, communication, recovery, or network changes.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_membership import (
    MembershipVerificationState,
)

from backend.app.core.layer2_tool_health import (
    ToolAvailability,
    ToolFunction,
    ToolHealthAssessmentState,
    ToolHealthObservation,
    ToolHealthState,
    ToolIdentity,
    assess_tool_health,
)


MAX_CAPABILITIES = 64


class ToolCapability(StrEnum):
    ZONE_ISOLATION = "ZONE_ISOLATION"
    INTERFACE_OBSERVATION = "INTERFACE_OBSERVATION"
    ADDRESS_OBSERVATION = "ADDRESS_OBSERVATION"
    ROUTE_OBSERVATION = "ROUTE_OBSERVATION"
    PACKET_FILTERING = "PACKET_FILTERING"
    DEFAULT_DENY = "DEFAULT_DENY"
    FLOW_OBSERVATION = "FLOW_OBSERVATION"
    PACKET_OBSERVATION = "PACKET_OBSERVATION"
    INTRUSION_DETECTION = "INTRUSION_DETECTION"
    SECURITY_EVENT_REPORTING = "SECURITY_EVENT_REPORTING"
    CONFIGURATION_OBSERVATION = "CONFIGURATION_OBSERVATION"
    HEALTH_REPORTING = "HEALTH_REPORTING"


class CapabilityAssessmentState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    TOOL_UNAVAILABLE = "TOOL_UNAVAILABLE"
    MISSING_REQUIRED_CAPABILITIES = "MISSING_REQUIRED_CAPABILITIES"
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


def _capabilities(value, field, require_nonempty=False):
    if type(value) is not tuple:
        raise TypeError(f"{field} must be a tuple.")

    if len(value) > MAX_CAPABILITIES:
        raise ValueError(f"{field} exceeds the capability limit.")

    if require_nonempty and not value:
        raise ValueError(f"{field} cannot be empty.")

    if any(type(item) is not ToolCapability for item in value):
        raise TypeError(f"Invalid capability in {field}.")

    if len(set(value)) != len(value):
        raise ValueError(f"Duplicate capability in {field}.")

    return tuple(sorted(value, key=lambda item: item.value))


@dataclass(frozen=True, slots=True)
class ToolCapabilityRequirements:
    identity: ToolIdentity
    requirement_revision: int
    required_capabilities: tuple[ToolCapability, ...]

    def __post_init__(self):
        if type(self.identity) is not ToolIdentity:
            raise TypeError("Invalid required tool identity.")

        _revision(
            self.requirement_revision,
            "requirement_revision",
        )

        object.__setattr__(
            self,
            "required_capabilities",
            _capabilities(
                self.required_capabilities,
                "required_capabilities",
                require_nonempty=True,
            ),
        )


@dataclass(frozen=True, slots=True)
class ToolCapabilityObservation:
    observation_id: str
    identity: ToolIdentity
    availability: ToolAvailability
    declared_capabilities: tuple[ToolCapability, ...]
    version_reference: str
    capability_reference: str
    evidence_reference: str
    requirement_revision: int
    observation_revision: int
    observed_at: datetime
    verification_state: MembershipVerificationState
    execution_authorized: bool = False

    def __post_init__(self):
        if type(self.identity) is not ToolIdentity:
            raise TypeError("Invalid observed tool identity.")

        if type(self.availability) is not ToolAvailability:
            raise TypeError("Invalid tool availability.")

        if (
            type(self.verification_state)
            is not MembershipVerificationState
        ):
            raise TypeError("Invalid capability verification state.")

        for field in (
            "observation_id",
            "version_reference",
            "capability_reference",
            "evidence_reference",
        ):
            _identity(getattr(self, field), field)

        for field in (
            "requirement_revision",
            "observation_revision",
        ):
            _revision(getattr(self, field), field)

        object.__setattr__(
            self,
            "declared_capabilities",
            _capabilities(
                self.declared_capabilities,
                "declared_capabilities",
            ),
        )

        object.__setattr__(
            self,
            "observed_at",
            _timestamp(self.observed_at, "observed_at"),
        )

        if self.execution_authorized is not False:
            raise ValueError("Tool execution authority prohibited.")


@dataclass(frozen=True, slots=True)
class ToolCapabilityAssessment:
    state: CapabilityAssessmentState
    effective_availability: ToolAvailability
    effective_health: ToolHealthState
    reason_codes: tuple[str, ...]
    matched_capabilities: tuple[ToolCapability, ...] = ()
    missing_capabilities: tuple[ToolCapability, ...] = ()
    additional_capabilities: tuple[ToolCapability, ...] = ()

    @property
    def requirements_satisfied(self):
        return self.state is CapabilityAssessmentState.CURRENT_REFERENCE

    @property
    def communication_authorized(self):
        return False

    @property
    def execution_authorized(self):
        return False

    @property
    def live_capabilities_verified(self):
        return False

    @property
    def live_health_verified(self):
        return False

    @property
    def operational_readiness_verified(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False


def assess_tool_capability(
    observation: ToolCapabilityObservation,
    *,
    requirements: ToolCapabilityRequirements,
    health_observation: ToolHealthObservation,
    expected_observation_revision: int,
    expected_health_revision: int,
    expected_version_reference: str,
    expected_capability_reference: str,
    expected_capability_evidence_reference: str,
    expected_health_evidence_reference: str,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> ToolCapabilityAssessment:
    """Compare independent capability and health references."""

    if type(observation) is not ToolCapabilityObservation:
        raise TypeError("Invalid capability observation.")

    if type(requirements) is not ToolCapabilityRequirements:
        raise TypeError("Invalid tool capability requirements.")

    if type(health_observation) is not ToolHealthObservation:
        raise TypeError("Invalid health observation.")

    _revision(
        expected_observation_revision,
        "expected_observation_revision",
    )

    _identity(
        expected_capability_evidence_reference,
        "expected_capability_evidence_reference",
    )

    now = _timestamp(evaluated_at, "evaluated_at")

    health_result = assess_tool_health(
        health_observation,
        expected_identity=requirements.identity,
        expected_revision=expected_health_revision,
        expected_version_reference=expected_version_reference,
        expected_capability_reference=expected_capability_reference,
        expected_evidence_reference=expected_health_evidence_reference,
        evaluated_at=now,
        maximum_age=maximum_age,
    )

    def result(
        state,
        reasons,
        availability=ToolAvailability.UNKNOWN,
        health=ToolHealthState.UNKNOWN,
        matched=(),
        missing=(),
        additional=(),
    ):
        return ToolCapabilityAssessment(
            state=state,
            effective_availability=availability,
            effective_health=health,
            reason_codes=tuple(reasons),
            matched_capabilities=tuple(matched),
            missing_capabilities=tuple(missing),
            additional_capabilities=tuple(additional),
        )

    health_reasons = tuple(
        f"HEALTH_{code}"
        for code in health_result.reason_codes
    )

    rejected = []

    if observation.verification_state is MembershipVerificationState.REJECTED:
        rejected.append("REJECTED_CAPABILITY_EVIDENCE")

    if observation.observed_at > now:
        rejected.append("FUTURE_CAPABILITY_OBSERVATION")

    if health_result.state is ToolHealthAssessmentState.REJECTED:
        rejected.extend(health_reasons)

    if rejected:
        return result(
            CapabilityAssessmentState.REJECTED,
            rejected,
        )

    conflicts = []

    if observation.identity != requirements.identity:
        conflicts.append("CAPABILITY_TOOL_IDENTITY_MISMATCH")

    if observation.version_reference != expected_version_reference:
        conflicts.append("CAPABILITY_VERSION_REFERENCE_MISMATCH")

    if observation.capability_reference != expected_capability_reference:
        conflicts.append("CAPABILITY_REFERENCE_MISMATCH")

    if (
        observation.evidence_reference
        != expected_capability_evidence_reference
    ):
        conflicts.append("CAPABILITY_EVIDENCE_REFERENCE_MISMATCH")

    if (
        observation.requirement_revision
        > requirements.requirement_revision
    ):
        conflicts.append("UNEXPECTED_FUTURE_REQUIREMENT_REVISION")

    if observation.observation_revision > expected_observation_revision:
        conflicts.append("UNEXPECTED_FUTURE_CAPABILITY_REVISION")

    if (
        observation.verification_state
        is MembershipVerificationState.CONFLICTING
    ):
        conflicts.append("CONFLICTING_CAPABILITY_EVIDENCE")

    if (
        observation.availability is not ToolAvailability.UNKNOWN
        and health_observation.availability is not ToolAvailability.UNKNOWN
        and observation.availability != health_observation.availability
    ):
        conflicts.append("CAPABILITY_HEALTH_AVAILABILITY_CONFLICT")

    if (
        observation.availability is ToolAvailability.UNAVAILABLE
        and observation.declared_capabilities
    ):
        conflicts.append("UNAVAILABLE_TOOL_DECLARES_ACTIVE_CAPABILITIES")

    if health_result.state is ToolHealthAssessmentState.CONFLICTING:
        conflicts.extend(health_reasons)

    if conflicts:
        return result(
            CapabilityAssessmentState.CONFLICTING,
            conflicts,
        )

    stale = []

    if (
        observation.requirement_revision
        < requirements.requirement_revision
    ):
        stale.append("STALE_REQUIREMENT_REVISION")

    if observation.observation_revision < expected_observation_revision:
        stale.append("STALE_CAPABILITY_REVISION")

    if now-observation.observed_at > maximum_age:
        stale.append("STALE_CAPABILITY_OBSERVATION")

    if observation.verification_state is MembershipVerificationState.STALE:
        stale.append("DECLARED_STALE_CAPABILITY_EVIDENCE")

    if health_result.state is ToolHealthAssessmentState.STALE:
        stale.extend(health_reasons)

    if stale:
        return result(
            CapabilityAssessmentState.STALE,
            stale,
        )

    insufficient = []

    if (
        observation.verification_state
        is not MembershipVerificationState.VERIFIED
    ):
        insufficient.append("UNVERIFIED_CAPABILITY_EVIDENCE")

    if observation.availability is ToolAvailability.UNKNOWN:
        insufficient.append("UNKNOWN_TOOL_AVAILABILITY")

    if (
        health_result.state
        is not ToolHealthAssessmentState.CURRENT_REFERENCE
    ):
        insufficient.extend(health_reasons)

    if insufficient:
        return result(
            CapabilityAssessmentState.INSUFFICIENT_EVIDENCE,
            insufficient,
        )

    if observation.availability is ToolAvailability.UNAVAILABLE:
        return result(
            CapabilityAssessmentState.TOOL_UNAVAILABLE,
            ("CONSISTENT_UNAVAILABLE_TOOL_REFERENCE",),
            ToolAvailability.UNAVAILABLE,
            health_result.effective_health,
        )

    required = set(requirements.required_capabilities)
    declared = set(observation.declared_capabilities)

    def ordered(values):
        return tuple(sorted(values, key=lambda item: item.value))

    matched = ordered(required & declared)
    missing = ordered(required-declared)
    additional = ordered(declared-required)

    if missing:
        return result(
            CapabilityAssessmentState.MISSING_REQUIRED_CAPABILITIES,
            ("REQUIRED_CAPABILITIES_NOT_DECLARED",),
            ToolAvailability.AVAILABLE,
            health_result.effective_health,
            matched,
            missing,
            additional,
        )

    return result(
        CapabilityAssessmentState.CURRENT_REFERENCE,
        ("SUPPLIED_CAPABILITY_REQUIREMENTS_SATISFIED",),
        ToolAvailability.AVAILABLE,
        health_result.effective_health,
        matched,
        missing,
        additional,
    )
