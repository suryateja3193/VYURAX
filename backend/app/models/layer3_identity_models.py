"""Immutable Layer 3 identity and access reference contracts.

These models do not perform authentication, external account
modification, credential validation or operational authorization.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import re


class IdentityCategory(StrEnum):
    HUMAN = "HUMAN"
    SERVICE = "SERVICE"
    WORKLOAD = "WORKLOAD"
    DEVICE = "DEVICE"
    PRIVILEGED = "PRIVILEGED"
    EMERGENCY = "EMERGENCY"


class IdentityLifecycle(StrEnum):
    ENROLLED = "ENROLLED"
    VERIFIED = "VERIFIED"
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"
    EXPIRED = "EXPIRED"
    RETIRED = "RETIRED"


class EvidenceState(StrEnum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    EXPIRED = "EXPIRED"
    CONFLICTING = "CONFLICTING"
    UNAVAILABLE = "UNAVAILABLE"


class ReferenceDecision(StrEnum):
    DENY = "DENY"


class IdentityFormation(StrEnum):
    PRIMARY = "PRIMARY"
    SECONDARY = "SECONDARY"


_IDENTIFIER = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}",
    re.ASCII,
)

MAX_EVIDENCE_AGE_SECONDS = 300

LAYER3_COMPONENT_IDENTITIES = frozenset(
    f"L3-{formation.value}-{suffix}"
    for formation in IdentityFormation
    for suffix in ("ACTIVE", "STANDBY")
)


def _identifier(value: str, name: str) -> None:
    if type(value) is not str or not _IDENTIFIER.fullmatch(value):
        raise ValueError(f"Invalid {name}")


def _enum(value: object, expected: type, name: str) -> None:
    if type(value) is not expected:
        raise ValueError(f"Invalid {name}")


def _utc(value: datetime, name: str) -> datetime:
    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError(f"{name} must use canonical UTC")

    return value


def _integer(value: int, minimum: int, maximum: int, name: str) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"Invalid {name}")


@dataclass(frozen=True, slots=True)
class IdentityReference:
    identity_id: str
    category: IdentityCategory
    lifecycle: IdentityLifecycle
    issuer_reference: str

    def __post_init__(self) -> None:
        _identifier(self.identity_id, "identity_id")
        _identifier(self.issuer_reference, "issuer_reference")
        _enum(self.category, IdentityCategory, "category")
        _enum(self.lifecycle, IdentityLifecycle, "lifecycle")


@dataclass(frozen=True, slots=True)
class Layer3ComponentReference:
    component_id: str
    formation: IdentityFormation
    generation: int

    def __post_init__(self) -> None:
        _identifier(self.component_id, "component_id")
        _enum(self.formation, IdentityFormation, "formation")
        _integer(self.generation, 0, 2**63 - 1, "generation")

        if self.component_id not in LAYER3_COMPONENT_IDENTITIES:
            raise ValueError("Unknown Layer 3 component")

        if not self.component_id.startswith(
            f"L3-{self.formation.value}-"
        ):
            raise ValueError("Component formation mismatch")

    @property
    def layer_id(self) -> int:
        return 3


@dataclass(frozen=True, slots=True)
class EvidenceFreshness:
    observed_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        observed = _utc(self.observed_at, "observed_at")
        expires = _utc(self.expires_at, "expires_at")

        if expires <= observed:
            raise ValueError("Invalid evidence interval")

        if expires - observed > timedelta(
            seconds=MAX_EVIDENCE_AGE_SECONDS
        ):
            raise ValueError("Evidence interval exceeds maximum")

    def is_fresh_at(self, evaluated_at: datetime) -> bool:
        evaluated = _utc(evaluated_at, "evaluated_at")

        return self.observed_at <= evaluated < self.expires_at


@dataclass(frozen=True, slots=True)
class AuthenticationEvidence:
    evidence_id: str
    identity: IdentityReference
    source_reference: str
    freshness: EvidenceFreshness
    reported_state: EvidenceState

    def __post_init__(self) -> None:
        _identifier(self.evidence_id, "evidence_id")
        _identifier(self.source_reference, "source_reference")
        _enum(self.identity, IdentityReference, "identity")
        _enum(self.freshness, EvidenceFreshness, "freshness")
        _enum(self.reported_state, EvidenceState, "reported_state")

    def effective_state_at(
        self,
        evaluated_at: datetime,
    ) -> EvidenceState:
        evaluated = _utc(evaluated_at, "evaluated_at")

        if self.reported_state is EvidenceState.CONFLICTING:
            return EvidenceState.CONFLICTING

        if self.reported_state is EvidenceState.UNAVAILABLE:
            return EvidenceState.UNAVAILABLE

        if evaluated < self.freshness.observed_at:
            return EvidenceState.UNVERIFIED

        if not self.freshness.is_fresh_at(evaluated):
            return EvidenceState.EXPIRED

        if self.identity.lifecycle is not IdentityLifecycle.ACTIVE:
            return EvidenceState.UNVERIFIED

        # A reported VERIFIED value is only a reference claim.
        # This module cannot authenticate its origin.
        return EvidenceState.UNVERIFIED

    @property
    def operationally_authenticated(self) -> bool:
        return False


@dataclass(frozen=True, slots=True)
class AccessRequest:
    request_id: str
    subject: IdentityReference
    resource_id: str
    action: str
    policy_version: str

    def __post_init__(self) -> None:
        _identifier(self.request_id, "request_id")
        _enum(self.subject, IdentityReference, "subject")
        _identifier(self.resource_id, "resource_id")
        _identifier(self.action, "action")
        _identifier(self.policy_version, "policy_version")


@dataclass(frozen=True, slots=True)
class AuthorizationReference:
    request: AccessRequest
    decision: ReferenceDecision = ReferenceDecision.DENY
    reason_code: str = "OPERATIONAL_AUTHORITY_NOT_ESTABLISHED"

    def __post_init__(self) -> None:
        _enum(self.request, AccessRequest, "request")
        _enum(self.decision, ReferenceDecision, "decision")
        _identifier(self.reason_code, "reason_code")

    @property
    def operational_execution_authorized(self) -> bool:
        return False

    @property
    def human_review_required(self) -> bool:
        return True


def deny_reference(request: AccessRequest) -> AuthorizationReference:
    """Return a non-operational, fail-closed reference decision."""
    return AuthorizationReference(request=request)
