"""Layer 3 offline authentication reference evaluation.

This module validates structural consistency of reported evidence.
It does not authenticate users, verify cryptographic assertions,
validate credentials or grant operational access.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from backend.app.models.layer3_identity_models import (
    AuthenticationEvidence,
    EvidenceState,
    IdentityLifecycle,
    _identifier,
    _integer,
    _utc,
)

from backend.app.core.layer3_identity_inventory import (
    IdentityInventory,
    IdentityKey,
    IdentityNotFoundError,
    identity_key,
)


MAX_OBSERVATIONS = 32
MAX_POLICY_SOURCES = 32
MAX_AUTHENTICATION_AGE_SECONDS = 300


class AuthenticationFactor(StrEnum):
    KNOWLEDGE = "KNOWLEDGE"
    POSSESSION = "POSSESSION"
    INHERENCE = "INHERENCE"


class AuthenticationOutcome(StrEnum):
    DENIED = "DENIED"
    REFERENCE_CONSISTENT = "REFERENCE_CONSISTENT"


class AuthenticationReason(StrEnum):
    IDENTITY_UNKNOWN = "IDENTITY_UNKNOWN"
    IDENTITY_INACTIVE = "IDENTITY_INACTIVE"
    INVENTORY_REVISION_MISMATCH = "INVENTORY_REVISION_MISMATCH"
    INVENTORY_TIME_INVALID = "INVENTORY_TIME_INVALID"
    NO_EVIDENCE = "NO_EVIDENCE"
    DUPLICATE_EVIDENCE = "DUPLICATE_EVIDENCE"
    IDENTITY_MISMATCH = "IDENTITY_MISMATCH"
    IDENTITY_STATE_MISMATCH = "IDENTITY_STATE_MISMATCH"
    SOURCE_NOT_ALLOWED = "SOURCE_NOT_ALLOWED"
    EVIDENCE_CONFLICTING = "EVIDENCE_CONFLICTING"
    EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"
    EVIDENCE_FUTURE = "EVIDENCE_FUTURE"
    EVIDENCE_EXPIRED = "EVIDENCE_EXPIRED"
    EVIDENCE_TOO_OLD = "EVIDENCE_TOO_OLD"
    EVIDENCE_PRECEDES_IDENTITY_UPDATE = (
        "EVIDENCE_PRECEDES_IDENTITY_UPDATE"
    )
    EVIDENCE_UNVERIFIED = "EVIDENCE_UNVERIFIED"
    INSUFFICIENT_FACTORS = "INSUFFICIENT_FACTORS"
    REFERENCE_ONLY = "REFERENCE_ONLY"


@dataclass(frozen=True, slots=True)
class AuthenticationPolicy:
    policy_id: str
    allowed_source_references: frozenset[str]
    minimum_distinct_factors: int = 2
    maximum_evidence_age_seconds: int = 300

    def __post_init__(self):
        _identifier(self.policy_id, "policy_id")

        if (
            type(self.allowed_source_references) is not frozenset
            or not self.allowed_source_references
            or len(self.allowed_source_references) > MAX_POLICY_SOURCES
        ):
            raise ValueError("Invalid source reference inventory")

        for source in self.allowed_source_references:
            _identifier(source, "source_reference")

        _integer(
            self.minimum_distinct_factors,
            1, len(AuthenticationFactor),
            "minimum_distinct_factors",
        )

        _integer(
            self.maximum_evidence_age_seconds,
            1, MAX_AUTHENTICATION_AGE_SECONDS,
            "maximum_evidence_age_seconds",
        )


@dataclass(frozen=True, slots=True)
class FactorObservation:
    factor: AuthenticationFactor
    evidence: AuthenticationEvidence

    def __post_init__(self):
        if type(self.factor) is not AuthenticationFactor:
            raise ValueError("Invalid authentication factor")

        if type(self.evidence) is not AuthenticationEvidence:
            raise ValueError("Invalid authentication evidence")

    @property
    def provenance_authenticated(self) -> bool:
        return False


@dataclass(frozen=True, slots=True)
class AuthenticationRequest:
    request_id: str
    subject: IdentityKey
    policy_id: str
    expected_inventory_revision: int
    evaluated_at: datetime
    observations: tuple[FactorObservation, ...] = ()

    def __post_init__(self):
        _identifier(self.request_id, "request_id")
        _identifier(self.policy_id, "policy_id")

        if type(self.subject) is not IdentityKey:
            raise ValueError("Invalid subject reference")

        _integer(
            self.expected_inventory_revision,
            0, 2**63-1,
            "expected_inventory_revision",
        )

        _utc(self.evaluated_at, "evaluated_at")

        if (
            type(self.observations) is not tuple
            or len(self.observations) > MAX_OBSERVATIONS
            or any(
                type(item) is not FactorObservation
                for item in self.observations
            )
        ):
            raise ValueError("Invalid observation inventory")


@dataclass(frozen=True, slots=True)
class AuthenticationEvaluation:
    request_id: str
    subject: IdentityKey
    policy_id: str
    inventory_revision: int
    evaluated_at: datetime
    outcome: AuthenticationOutcome
    reason: AuthenticationReason
    distinct_reported_factors: int = 0

    def __post_init__(self):
        _identifier(self.request_id, "request_id")
        _identifier(self.policy_id, "policy_id")

        if type(self.subject) is not IdentityKey:
            raise ValueError("Invalid evaluation subject")

        _integer(
            self.inventory_revision,
            0, 2**63-1,
            "inventory_revision",
        )

        _utc(self.evaluated_at, "evaluated_at")

        if type(self.outcome) is not AuthenticationOutcome:
            raise ValueError("Invalid authentication outcome")

        if type(self.reason) is not AuthenticationReason:
            raise ValueError("Invalid authentication reason")

        _integer(
            self.distinct_reported_factors,
            0, len(AuthenticationFactor),
            "distinct_reported_factors",
        )

        consistent = (
            self.outcome is AuthenticationOutcome.REFERENCE_CONSISTENT
        )

        if consistent != (
            self.reason is AuthenticationReason.REFERENCE_ONLY
        ):
            raise ValueError("Outcome and reason mismatch")

        if consistent and self.distinct_reported_factors < 1:
            raise ValueError("Missing reported authentication factor")

        if not consistent and self.distinct_reported_factors != 0:
            raise ValueError("Denied evaluation cannot credit factors")

    @property
    def operationally_authenticated(self) -> bool:
        return False

    @property
    def provenance_authenticated(self) -> bool:
        return False

    @property
    def multifactor_authentication_verified(self) -> bool:
        return False

    @property
    def access_granted(self) -> bool:
        return False

    @property
    def operational_execution_authorized(self) -> bool:
        return False

    @property
    def human_review_required(self) -> bool:
        return True


def evaluate_authentication(
    request: AuthenticationRequest,
    inventory: IdentityInventory,
    policy: AuthenticationPolicy,
) -> AuthenticationEvaluation:
    """Evaluate reported references without establishing trust."""

    if type(request) is not AuthenticationRequest:
        raise ValueError("Invalid authentication request")

    if type(inventory) is not IdentityInventory:
        raise ValueError("Invalid identity inventory")

    if type(policy) is not AuthenticationPolicy:
        raise ValueError("Invalid authentication policy")

    if request.policy_id != policy.policy_id:
        raise ValueError("Authentication policy mismatch")

    def deny(reason):
        return AuthenticationEvaluation(
            request.request_id,
            request.subject,
            policy.policy_id,
            inventory.revision,
            request.evaluated_at,
            AuthenticationOutcome.DENIED,
            reason,
        )

    if request.expected_inventory_revision != inventory.revision:
        return deny(AuthenticationReason.INVENTORY_REVISION_MISMATCH)

    if (
        inventory.last_event is not None
        and request.evaluated_at < inventory.last_event.occurred_at
    ):
        return deny(AuthenticationReason.INVENTORY_TIME_INVALID)

    try:
        entry = inventory.get(request.subject)
    except IdentityNotFoundError:
        return deny(AuthenticationReason.IDENTITY_UNKNOWN)

    if entry.identity.lifecycle is not IdentityLifecycle.ACTIVE:
        return deny(AuthenticationReason.IDENTITY_INACTIVE)

    if not request.observations:
        return deny(AuthenticationReason.NO_EVIDENCE)

    identifiers = [
        item.evidence.evidence_id
        for item in request.observations
    ]

    if len(identifiers) != len(set(identifiers)):
        return deny(AuthenticationReason.DUPLICATE_EVIDENCE)

    # Canonical ordering provides deterministic evaluation.
    # Reported factor classes are not proof of factor independence.
    factors = set()

    for observation in sorted(
        request.observations,
        key=lambda item: item.evidence.evidence_id,
    ):
        evidence = observation.evidence
        current = request.evaluated_at
        freshness = evidence.freshness

        if identity_key(evidence.identity) != request.subject:
            return deny(AuthenticationReason.IDENTITY_MISMATCH)

        if evidence.identity != entry.identity:
            return deny(AuthenticationReason.IDENTITY_STATE_MISMATCH)

        if (
            evidence.source_reference
            not in policy.allowed_source_references
        ):
            return deny(AuthenticationReason.SOURCE_NOT_ALLOWED)

        if evidence.reported_state is EvidenceState.CONFLICTING:
            return deny(AuthenticationReason.EVIDENCE_CONFLICTING)

        if evidence.reported_state is EvidenceState.UNAVAILABLE:
            return deny(AuthenticationReason.EVIDENCE_UNAVAILABLE)

        if current < freshness.observed_at:
            return deny(AuthenticationReason.EVIDENCE_FUTURE)

        if (
            evidence.reported_state is EvidenceState.EXPIRED
            or current >= freshness.expires_at
        ):
            return deny(AuthenticationReason.EVIDENCE_EXPIRED)

        if current-freshness.observed_at >= timedelta(
            seconds=policy.maximum_evidence_age_seconds
        ):
            return deny(AuthenticationReason.EVIDENCE_TOO_OLD)

        if freshness.observed_at < entry.updated_at:
            return deny(
                AuthenticationReason.EVIDENCE_PRECEDES_IDENTITY_UPDATE
            )

        if evidence.reported_state is not EvidenceState.VERIFIED:
            return deny(AuthenticationReason.EVIDENCE_UNVERIFIED)

        factors.add(observation.factor)

    if len(factors) < policy.minimum_distinct_factors:
        return deny(AuthenticationReason.INSUFFICIENT_FACTORS)

    # A structurally consistent reference is not authentication.
    # The inherited model cannot authenticate evidence provenance.
    return AuthenticationEvaluation(
        request.request_id,
        request.subject,
        policy.policy_id,
        inventory.revision,
        request.evaluated_at,
        AuthenticationOutcome.REFERENCE_CONSISTENT,
        AuthenticationReason.REFERENCE_ONLY,
        len(factors),
    )
