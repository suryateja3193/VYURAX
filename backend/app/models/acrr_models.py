"""Lifecycle models and security contracts for VYURAX ACRR."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from types import MappingProxyType


class RemediationState(str, Enum):
    """Persistent ACRR remediation lifecycle states."""

    PREPARED = "PREPARED"
    QUARANTINED = "QUARANTINED"
    EVIDENCE_PRESERVED = "EVIDENCE_PRESERVED"
    REMEDIATING = "REMEDIATING"
    VERIFYING = "VERIFYING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    REINTEGRATING = "REINTEGRATING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    REQUIRES_RECONCILIATION = "REQUIRES_RECONCILIATION"


class VerificationType(str, Enum):
    """Supported categories of independent trust verification."""

    CONFIGURATION_INTEGRITY = "CONFIGURATION_INTEGRITY"
    SOFTWARE_INTEGRITY = "SOFTWARE_INTEGRITY"
    CREDENTIAL_SECURITY = "CREDENTIAL_SECURITY"
    ISOLATION_VERIFICATION = "ISOLATION_VERIFICATION"
    FUNCTIONAL_HEALTH = "FUNCTIONAL_HEALTH"
    SECURITY_ASSESSMENT = "SECURITY_ASSESSMENT"


class VerificationOutcome(str, Enum):
    """Possible independent security-verification outcomes."""

    PASSED = "PASSED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"


class ApprovalDecision(str, Enum):
    """Possible operator authorization decisions."""

    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


TERMINAL_REMEDIATION_STATES = frozenset({
    RemediationState.COMPLETED,
    RemediationState.FAILED,
})


_FAILURE_TRANSITIONS = frozenset({
    RemediationState.FAILED,
    RemediationState.REQUIRES_RECONCILIATION,
})


ALLOWED_REMEDIATION_TRANSITIONS = MappingProxyType({
    RemediationState.PREPARED: frozenset({
        RemediationState.QUARANTINED,
    }) | _FAILURE_TRANSITIONS,

    RemediationState.QUARANTINED: frozenset({
        RemediationState.EVIDENCE_PRESERVED,
    }) | _FAILURE_TRANSITIONS,

    RemediationState.EVIDENCE_PRESERVED: frozenset({
        RemediationState.REMEDIATING,
    }) | _FAILURE_TRANSITIONS,

    RemediationState.REMEDIATING: frozenset({
        RemediationState.VERIFYING,
    }) | _FAILURE_TRANSITIONS,

    RemediationState.VERIFYING: frozenset({
        RemediationState.AWAITING_APPROVAL,
    }) | _FAILURE_TRANSITIONS,

    RemediationState.AWAITING_APPROVAL: frozenset({
        RemediationState.VERIFYING,
        RemediationState.REINTEGRATING,
    }) | _FAILURE_TRANSITIONS,

    RemediationState.REINTEGRATING: frozenset({
        RemediationState.COMPLETED,
    }) | _FAILURE_TRANSITIONS,

    RemediationState.REQUIRES_RECONCILIATION: frozenset({
        RemediationState.EVIDENCE_PRESERVED,
        RemediationState.VERIFYING,
        RemediationState.FAILED,
    }),

    RemediationState.COMPLETED: frozenset(),

    RemediationState.FAILED: frozenset(),
})


def is_terminal_remediation_state(
    state: RemediationState,
) -> bool:
    """Determine whether a remediation state is terminal."""

    if not isinstance(state, RemediationState):
        raise ValueError("Invalid remediation state.")

    return state in TERMINAL_REMEDIATION_STATES


def validate_remediation_transition(
    current_state: RemediationState,
    target_state: RemediationState,
) -> bool:
    """
    Validate the structural legality of a lifecycle transition.

    This function does not authenticate operators, verify evidence,
    establish operation ownership, or authorize trust restoration.
    """

    if not isinstance(current_state, RemediationState):
        raise ValueError("Invalid current remediation state.")

    if not isinstance(target_state, RemediationState):
        raise ValueError("Invalid target remediation state.")

    if target_state not in ALLOWED_REMEDIATION_TRANSITIONS[current_state]:
        raise ValueError(
            f"Invalid remediation transition: "
            f"{current_state.value} -> {target_state.value}"
        )

    return True



def _require_identifier(value: str, field_name: str) -> None:
    """Require a non-empty, canonical identifier."""

    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
    ):
        raise ValueError(
            f"{field_name} must be a non-empty string "
            "without surrounding whitespace."
        )


MAX_ACRR_GENERATION = (1 << 63) - 1


def _require_generation(value: int, field_name: str) -> None:
    """Require a canonical SQLite-compatible generation integer."""

    if (
        type(value) is not int
        or not 0 <= value <= MAX_ACRR_GENERATION
    ):
        raise ValueError(
            f"{field_name} must be a non-negative integer "
            "within the SQLite signed 64-bit range."
        )


def _require_utc_timestamp(
    value: datetime,
    field_name: str,
) -> None:
    """Require a timezone-aware UTC timestamp."""

    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() != timedelta(0)
    ):
        raise ValueError(
            f"{field_name} must be a timezone-aware UTC datetime."
        )


@dataclass(frozen=True, slots=True)
class RemediationRecord:
    """Immutable snapshot of a durable ACRR operation."""

    remediation_id: str
    recovery_id: str
    component_id: str
    active_component_id: str
    formation: str
    layer_id: int
    function: str
    state: RemediationState
    component_generation: int
    active_component_generation: int
    strategy_generation: int
    policy_version: str
    reason: str
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None = None
    failure_reason: str | None = None

    def __post_init__(self) -> None:
        """Validate structural remediation-record invariants."""

        identifiers = {
            "remediation_id": self.remediation_id,
            "recovery_id": self.recovery_id,
            "component_id": self.component_id,
            "active_component_id": self.active_component_id,
            "function": self.function,
            "policy_version": self.policy_version,
        }

        for field_name, value in identifiers.items():
            _require_identifier(value, field_name)

        if self.component_id == self.active_component_id:
            raise ValueError(
                "Remediation target and active component "
                "must be different."
            )

        if (
            not isinstance(self.formation, str)
            or self.formation not in ("primary", "secondary")
        ):
            raise ValueError("Invalid remediation formation.")

        if (
            not isinstance(self.layer_id, int)
            or isinstance(self.layer_id, bool)
            or not 1 <= self.layer_id <= 8
        ):
            raise ValueError(
                "layer_id must be an integer between 1 and 8."
            )

        if not isinstance(self.state, RemediationState):
            raise ValueError("Invalid remediation state.")

        generations = {
            "component_generation": self.component_generation,
            "active_component_generation":
                self.active_component_generation,
            "strategy_generation": self.strategy_generation,
        }

        for field_name, value in generations.items():
            _require_generation(value, field_name)

        if (
            not isinstance(self.reason, str)
            or not self.reason.strip()
        ):
            raise ValueError(
                "Remediation reason must be a non-empty string."
            )

        _require_utc_timestamp(self.created_at, "created_at")
        _require_utc_timestamp(self.updated_at, "updated_at")

        if self.updated_at < self.created_at:
            raise ValueError(
                "updated_at cannot precede created_at."
            )

        if self.state == RemediationState.COMPLETED:
            _require_utc_timestamp(
                self.completed_at,
                "completed_at",
            )

            if not (
                self.created_at
                <= self.completed_at
                <= self.updated_at
            ):
                raise ValueError(
                    "Invalid remediation completion timestamp."
                )

        elif self.completed_at is not None:
            raise ValueError(
                "Only completed remediations may have completed_at."
            )

        if self.state in (
            RemediationState.FAILED,
            RemediationState.REQUIRES_RECONCILIATION,
        ):
            if (
                not isinstance(self.failure_reason, str)
                or not self.failure_reason.strip()
            ):
                raise ValueError(
                    "Failed or uncertain remediation requires "
                    "a failure reason."
                )

        elif self.failure_reason is not None:
            raise ValueError(
                "failure_reason is restricted to failed or "
                "reconciliation-required records."
            )



def _require_sha256_digest(
    value: str,
    field_name: str,
) -> None:
    """Require a canonical lowercase SHA-256 hexadecimal digest."""

    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(
            character not in "0123456789abcdef"
            for character in value
        )
    ):
        raise ValueError(
            f"{field_name} must be a lowercase "
            "64-character SHA-256 hexadecimal digest."
        )


@dataclass(frozen=True, slots=True)
class TrustVerificationResult:
    """Immutable evidence record for independent trust verification.

    Structural validity does not establish evidence authenticity,
    verifier authority, or component eligibility.
    """

    verification_id: str
    verification_run_id: str
    remediation_id: str
    component_id: str
    active_component_id: str
    component_generation: int
    active_component_generation: int
    strategy_generation: int
    verification_type: VerificationType
    verifier_id: str
    result: VerificationOutcome
    configuration_digest: str
    evidence_digest: str
    attestation_key_id: str
    attestation: str
    policy_version: str
    verified_at: datetime
    expires_at: datetime
    details: str = ""

    def __post_init__(self) -> None:
        """Validate structural trust-evidence invariants."""

        identifiers = {
            "verification_id": self.verification_id,
            "verification_run_id": self.verification_run_id,
            "remediation_id": self.remediation_id,
            "component_id": self.component_id,
            "active_component_id": self.active_component_id,
            "verifier_id": self.verifier_id,
            "attestation_key_id": self.attestation_key_id,
            "policy_version": self.policy_version,
        }

        for field_name, value in identifiers.items():
            _require_identifier(value, field_name)

        if self.component_id == self.active_component_id:
            raise ValueError(
                "Verification target and active component "
                "must be different."
            )

        generations = {
            "component_generation": self.component_generation,
            "active_component_generation":
                self.active_component_generation,
            "strategy_generation": self.strategy_generation,
        }

        for field_name, value in generations.items():
            _require_generation(value, field_name)

        if not isinstance(
            self.verification_type,
            VerificationType,
        ):
            raise ValueError("Invalid verification type.")

        if not isinstance(
            self.result,
            VerificationOutcome,
        ):
            raise ValueError("Invalid verification outcome.")

        _require_sha256_digest(
            self.configuration_digest,
            "configuration_digest",
        )

        _require_sha256_digest(
            self.evidence_digest,
            "evidence_digest",
        )

        _require_identifier(
            self.attestation,
            "attestation",
        )

        _require_utc_timestamp(
            self.verified_at,
            "verified_at",
        )

        _require_utc_timestamp(
            self.expires_at,
            "expires_at",
        )

        if self.expires_at <= self.verified_at:
            raise ValueError(
                "Verification expiration must follow "
                "the verification timestamp."
            )

        if not isinstance(self.details, str):
            raise ValueError(
                "Verification details must be a string."
            )



@dataclass(frozen=True, slots=True)
class ReintegrationApproval:
    """Immutable snapshot of a reintegration authorization decision.

    Structural validity does not establish operator authentication,
    authorization-proof authenticity, or component eligibility.
    """

    approval_id: str
    remediation_id: str
    verification_run_id: str
    component_id: str
    active_component_id: str
    operator_id: str
    decision: ApprovalDecision
    component_generation: int
    active_component_generation: int
    strategy_generation: int
    configuration_digest: str
    evidence_digest: str
    policy_version: str
    authorization_key_id: str
    authorization_proof: str
    approved_at: datetime
    expires_at: datetime
    reason: str
    consumed_at: datetime | None = None
    revoked_at: datetime | None = None

    def __post_init__(self) -> None:
        """Validate structural authorization invariants."""

        identifiers = {
            "approval_id": self.approval_id,
            "remediation_id": self.remediation_id,
            "verification_run_id": self.verification_run_id,
            "component_id": self.component_id,
            "active_component_id": self.active_component_id,
            "operator_id": self.operator_id,
            "policy_version": self.policy_version,
            "authorization_key_id": self.authorization_key_id,
            "authorization_proof": self.authorization_proof,
        }

        for field_name, value in identifiers.items():
            _require_identifier(value, field_name)

        if self.component_id == self.active_component_id:
            raise ValueError(
                "Reintegration target and active component "
                "must be different."
            )

        if not isinstance(self.decision, ApprovalDecision):
            raise ValueError("Invalid approval decision.")

        generations = {
            "component_generation": self.component_generation,
            "active_component_generation":
                self.active_component_generation,
            "strategy_generation": self.strategy_generation,
        }

        for field_name, value in generations.items():
            _require_generation(value, field_name)

        _require_sha256_digest(
            self.configuration_digest,
            "configuration_digest",
        )

        _require_sha256_digest(
            self.evidence_digest,
            "evidence_digest",
        )

        _require_utc_timestamp(
            self.approved_at,
            "approved_at",
        )

        _require_utc_timestamp(
            self.expires_at,
            "expires_at",
        )

        if self.expires_at <= self.approved_at:
            raise ValueError(
                "Approval expiration must follow "
                "the authorization timestamp."
            )

        if (
            not isinstance(self.reason, str)
            or not self.reason.strip()
        ):
            raise ValueError(
                "Authorization reason must be a non-empty string."
            )

        if (
            self.consumed_at is not None
            and self.revoked_at is not None
        ):
            raise ValueError(
                "Authorization cannot be both consumed and revoked."
            )

        if self.decision == ApprovalDecision.REJECTED:
            if (
                self.consumed_at is not None
                or self.revoked_at is not None
            ):
                raise ValueError(
                    "Rejected authorization cannot be "
                    "consumed or revoked."
                )

        if self.consumed_at is not None:
            _require_utc_timestamp(
                self.consumed_at,
                "consumed_at",
            )

            if not (
                self.approved_at
                <= self.consumed_at
                < self.expires_at
            ):
                raise ValueError(
                    "Authorization consumption must occur "
                    "within its validity period."
                )

        if self.revoked_at is not None:
            _require_utc_timestamp(
                self.revoked_at,
                "revoked_at",
            )

            if self.revoked_at < self.approved_at:
                raise ValueError(
                    "Authorization revocation cannot precede "
                    "the authorization decision."
                )

    def is_available_at(self, timestamp: datetime) -> bool:
        """Check temporal availability without granting authorization.

        Authentication, evidence validation, persistent consumption,
        ownership and current revisions must be checked separately.
        """

        _require_utc_timestamp(timestamp, "timestamp")

        return (
            self.decision == ApprovalDecision.APPROVED
            and self.consumed_at is None
            and self.revoked_at is None
            and self.approved_at <= timestamp < self.expires_at
        )
