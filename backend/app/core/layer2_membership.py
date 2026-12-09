"""Offline Layer 2 security-zone membership contracts.

Supplied reference consistency is not authenticated evidence.
Membership never grants communication or execution authority.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import (
    Formation,
    component_matches_zone,
    get_security_zone,
)


class MembershipVerificationState(StrEnum):
    UNKNOWN = "UNKNOWN"
    UNVERIFIED = "UNVERIFIED"
    VERIFIED = "VERIFIED"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class MembershipAssessmentState(StrEnum):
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
        or value != value.strip()
        or not all(33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError(f"Invalid {field}.")

    return value


def _generation(value, field):
    if type(value) is not int:
        raise TypeError(f"{field} must be an integer.")

    if not 1 <= value <= 2**63 - 1:
        raise ValueError(f"Invalid {field}.")

    return value


def _timestamp(value, field):
    if not isinstance(value, datetime):
        raise TypeError(f"{field} must be a datetime.")

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must be timezone-aware.")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class ZoneMembership:
    membership_id: str
    resource_id: str
    formation: Formation
    zone_id: str
    component_id: str
    binding_reference: str
    policy_revision: int
    observed_at: datetime
    evidence_reference: str
    verification_state: MembershipVerificationState
    membership_generation: int
    execution_authorized: bool = False

    def __post_init__(self):
        for field in (
            "membership_id",
            "resource_id",
            "binding_reference",
            "evidence_reference",
        ):
            _identity(getattr(self, field), field)

        if not isinstance(self.formation, Formation):
            raise TypeError("Invalid formation type.")

        zone = get_security_zone(self.zone_id)

        if zone.formation != self.formation:
            raise ValueError("Zone formation mismatch.")

        if not component_matches_zone(
            self.component_id, self.zone_id
        ):
            raise ValueError("Component formation mismatch.")

        _generation(self.policy_revision, "policy_revision")

        _generation(
            self.membership_generation,
            "membership_generation",
        )

        observed = _timestamp(self.observed_at, "observed_at")

        object.__setattr__(self, "observed_at", observed)

        if not isinstance(
            self.verification_state,
            MembershipVerificationState,
        ):
            raise TypeError("Invalid membership verification state.")

        if self.execution_authorized is not False:
            raise ValueError("Execution authority is prohibited.")


@dataclass(frozen=True, slots=True)
class MembershipAssessment:
    state: MembershipAssessmentState
    reason_codes: tuple[str, ...]

    @property
    def communication_authorized(self):
        return False

    @property
    def execution_authorized(self):
        return False


def assess_membership(
    membership: ZoneMembership,
    *,
    expected_resource_id: str,
    expected_formation: Formation,
    expected_zone_id: str,
    expected_component_id: str,
    expected_binding_reference: str,
    expected_policy_revision: int,
    expected_generation: int,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> MembershipAssessment:
    """Assess supplied reference consistency, never operational trust."""

    if type(membership) is not ZoneMembership:
        raise TypeError("Invalid membership record.")

    _identity(expected_resource_id, "expected_resource_id")
    _identity(
        expected_binding_reference,
        "expected_binding_reference",
    )

    if not isinstance(expected_formation, Formation):
        raise TypeError("Invalid expected formation.")

    zone = get_security_zone(expected_zone_id)

    if zone.formation != expected_formation:
        raise ValueError("Expected zone formation mismatch.")

    if not component_matches_zone(
        expected_component_id, expected_zone_id
    ):
        raise ValueError("Expected component formation mismatch.")

    _generation(expected_policy_revision, "expected_policy_revision")
    _generation(expected_generation, "expected_generation")

    now = _timestamp(evaluated_at, "evaluated_at")

    if not isinstance(maximum_age, timedelta):
        raise TypeError("Invalid maximum evidence age.")

    if not timedelta(0) < maximum_age <= timedelta(days=1):
        raise ValueError("Evidence age must be bounded.")

    reasons = []

    for field, expected, reason in (
        ("resource_id", expected_resource_id, "RESOURCE_MISMATCH"),
        ("formation", expected_formation, "FORMATION_MISMATCH"),
        ("zone_id", expected_zone_id, "ZONE_MISMATCH"),
        ("component_id", expected_component_id, "COMPONENT_MISMATCH"),
        (
            "binding_reference",
            expected_binding_reference,
            "BINDING_MISMATCH",
        ),
    ):
        if getattr(membership, field) != expected:
            reasons.append(reason)

    if reasons:
        return MembershipAssessment(
            MembershipAssessmentState.CONFLICTING,
            tuple(reasons),
        )

    if membership.verification_state == MembershipVerificationState.REJECTED:
        return MembershipAssessment(
            MembershipAssessmentState.REJECTED,
            ("MEMBERSHIP_REJECTED",),
        )

    if membership.verification_state == MembershipVerificationState.CONFLICTING:
        return MembershipAssessment(
            MembershipAssessmentState.CONFLICTING,
            ("CONFLICTING_EVIDENCE",),
        )

    if membership.observed_at > now:
        return MembershipAssessment(
            MembershipAssessmentState.REJECTED,
            ("FUTURE_OBSERVATION",),
        )

    if membership.membership_generation > expected_generation:
        return MembershipAssessment(
            MembershipAssessmentState.CONFLICTING,
            ("UNEXPECTED_FUTURE_GENERATION",),
        )

    if membership.policy_revision > expected_policy_revision:
        return MembershipAssessment(
            MembershipAssessmentState.CONFLICTING,
            ("UNEXPECTED_FUTURE_POLICY_REVISION",),
        )

    stale = []

    if membership.membership_generation < expected_generation:
        stale.append("STALE_MEMBERSHIP_GENERATION")

    if membership.policy_revision < expected_policy_revision:
        stale.append("STALE_POLICY_REVISION")

    if now - membership.observed_at > maximum_age:
        stale.append("STALE_OBSERVATION")

    if membership.verification_state == MembershipVerificationState.STALE:
        stale.append("DECLARED_STALE_EVIDENCE")

    if stale:
        return MembershipAssessment(
            MembershipAssessmentState.STALE,
            tuple(stale),
        )

    if membership.verification_state != MembershipVerificationState.VERIFIED:
        return MembershipAssessment(
            MembershipAssessmentState.INSUFFICIENT_EVIDENCE,
            ("UNVERIFIED_MEMBERSHIP",),
        )

    return MembershipAssessment(
        MembershipAssessmentState.CURRENT_REFERENCE,
        ("SUPPLIED_REFERENCE_CONSISTENT",),
    )
