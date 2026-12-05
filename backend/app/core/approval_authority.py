"""Trusted approval authority contracts for VYURAX ACRR.

Approval operators and credentials must originate from an
independently trusted administrative provisioning boundary.

Authorization checks do not authenticate digital signatures,
establish complete verification-run authenticity, persist approval
decisions, consume approvals, or authorize component reintegration.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timezone

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
)

from backend.app.core.verification_binding import (
    VerificationPolicyBinding,
)

from backend.app.models.acrr_models import (
    ApprovalDecision,
    ReintegrationApproval,
    RemediationRecord,
    RemediationState,
)


def _identifier(value, name):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
    ):
        raise ValueError(f"Invalid {name}.")

    try:
        value.encode("utf-8")

    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid {name}.") from exc


def _utc(value, name):

    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError(f"Invalid UTC timestamp: {name}.")


def _identities(values, name, *, required=False):

    if type(values) is not frozenset:
        raise ValueError(f"{name} must be immutable.")

    if required and not values:
        raise ValueError(f"{name} cannot be empty.")

    for identity in values:
        _identifier(identity, name)


@dataclass(frozen=True, slots=True)
class TrustedApprovalOperator:
    """Immutable administratively provisioned operator identity."""

    operator_id: str
    principal_id: str

    controlled_component_ids: frozenset[str]

    allowed_deployments: frozenset[str]
    allowed_formations: frozenset[str]
    allowed_layers: frozenset[int]
    allowed_policy_versions: frozenset[str]
    allowed_decisions: frozenset[ApprovalDecision]

    enabled: bool = True

    def __post_init__(self):

        _identifier(self.operator_id, "operator_id")
        _identifier(self.principal_id, "principal_id")

        _identities(
            self.controlled_component_ids,
            "controlled_component_ids",
        )

        _identities(
            self.allowed_deployments,
            "allowed_deployments",
            required=True,
        )

        _identities(
            self.allowed_policy_versions,
            "allowed_policy_versions",
            required=True,
        )

        if (
            type(self.allowed_formations) is not frozenset
            or not self.allowed_formations
            or any(
                type(value) is not str
                or value not in ("primary", "secondary")
                for value in self.allowed_formations
            )
        ):
            raise ValueError("Invalid approval formation scope.")

        if (
            type(self.allowed_layers) is not frozenset
            or not self.allowed_layers
            or any(
                type(value) is not int
                or not 1 <= value <= 8
                for value in self.allowed_layers
            )
        ):
            raise ValueError("Invalid approval layer scope.")

        if (
            type(self.allowed_decisions) is not frozenset
            or not self.allowed_decisions
            or any(
                type(value) is not ApprovalDecision
                for value in self.allowed_decisions
            )
        ):
            raise ValueError("Invalid approval decision scope.")

        if type(self.enabled) is not bool:
            raise ValueError("Invalid operator enabled state.")


@dataclass(frozen=True, slots=True)
class ApprovalCredential:
    """Provisioned approval-specific Ed25519 public-key metadata."""

    key_id: str
    operator_id: str
    public_key: bytes

    valid_from: datetime
    expires_at: datetime

    revoked_at: datetime | None = None

    def __post_init__(self):

        _identifier(self.key_id, "key_id")
        _identifier(self.operator_id, "operator_id")

        if (
            type(self.public_key) is not bytes
            or len(self.public_key) != 32
            or self.public_key == bytes(32)
        ):
            raise ValueError(
                "Invalid approval public-key representation."
            )

        _utc(self.valid_from, "valid_from")
        _utc(self.expires_at, "expires_at")

        if self.expires_at <= self.valid_from:
            raise ValueError(
                "Invalid approval credential validity interval."
            )

        if self.revoked_at is not None:
            _utc(self.revoked_at, "revoked_at")


@dataclass(frozen=True, slots=True)
class ApprovalAuthorityRegistry:
    """Immutable approval operator and credential registry snapshot."""

    operators: tuple[TrustedApprovalOperator, ...]
    credentials: tuple[ApprovalCredential, ...]

    def __post_init__(self):

        if (
            type(self.operators) is not tuple
            or type(self.credentials) is not tuple
        ):
            raise ValueError(
                "Approval registry entries must be immutable tuples."
            )

        operators = {}

        principals = set()

        identity_owners = {}

        for operator in self.operators:

            if type(operator) is not TrustedApprovalOperator:
                raise ValueError("Invalid approval operator entry.")

            operator = replace(operator)

            if operator.operator_id in operators:
                raise ValueError("Duplicate approval operator.")

            if operator.principal_id in principals:
                raise ValueError("Duplicate approval principal.")

            for identity in (
                operator.operator_id,
                operator.principal_id,
            ):

                owner = identity_owners.get(identity)

                if (
                    owner is not None
                    and owner != operator.operator_id
                ):
                    raise ValueError(
                        "Ambiguous approval identity ownership."
                    )

                identity_owners[identity] = operator.operator_id

            operators[operator.operator_id] = operator

            principals.add(operator.principal_id)

        credentials = {}

        public_keys = set()

        for credential in self.credentials:

            if type(credential) is not ApprovalCredential:
                raise ValueError(
                    "Invalid approval credential entry."
                )

            credential = replace(credential)

            if credential.operator_id not in operators:
                raise ValueError(
                    "Approval credential has no trusted operator."
                )

            if credential.key_id in credentials:
                raise ValueError(
                    "Duplicate approval credential identity."
                )

            if credential.public_key in public_keys:
                raise ValueError(
                    "Duplicate approval public key."
                )

            credentials[credential.key_id] = credential

            public_keys.add(credential.public_key)

        object.__setattr__(
            self,
            "operators",
            tuple(operators.values()),
        )

        object.__setattr__(
            self,
            "credentials",
            tuple(credentials.values()),
        )

    def authorize_decision(
        self,
        record: RemediationRecord,
        approval: ReintegrationApproval,
        *,
        policy: VerificationPolicyBinding,
        verification_registry: VerificationAuthorityRegistry,
        participating_verifier_ids: frozenset[str],
        conflicting_principal_ids: frozenset[str],
        assessment_time: datetime,
    ) -> ApprovalCredential:
        """Authorize a fresh approval decision against supplied context.

        The caller must independently obtain current durable state,
        trusted policy, identity provisioning and complete participation
        information.

        The returned public-key credential is intended for subsequent
        signature authentication, not as authorization to reintegrate.
        """

        if type(record) is not RemediationRecord:
            raise ValueError("Invalid remediation record.")

        if type(approval) is not ReintegrationApproval:
            raise ValueError("Invalid approval decision.")

        if type(policy) is not VerificationPolicyBinding:
            raise ValueError("Invalid verification policy binding.")

        if (
            type(verification_registry)
            is not VerificationAuthorityRegistry
        ):
            raise ValueError("Invalid verification authority registry.")

        registry = replace(self)

        record = replace(record)

        approval = replace(approval)

        policy = replace(policy)

        verification_registry = replace(
            verification_registry
        )

        _identities(
            participating_verifier_ids,
            "participating_verifier_ids",
            required=True,
        )

        _identities(
            conflicting_principal_ids,
            "conflicting_principal_ids",
        )

        _utc(assessment_time, "assessment_time")
        _utc(record.updated_at, "record.updated_at")
        _utc(approval.approved_at, "approved_at")
        _utc(approval.expires_at, "expires_at")

        for name in (
            "remediation_id",
            "component_id",
            "active_component_id",
            "policy_version",
        ):
            _identifier(getattr(record, name), name)

        for name in (
            "approval_id",
            "verification_run_id",
            "operator_id",
            "authorization_key_id",
            "authorization_proof",
        ):
            _identifier(getattr(approval, name), name)

        if record.state is not RemediationState.AWAITING_APPROVAL:
            raise PermissionError(
                "Remediation is not AWAITING_APPROVAL."
            )

        if (
            approval.consumed_at is not None
            or approval.revoked_at is not None
        ):
            raise PermissionError(
                "Approval is already consumed or revoked."
            )

        for name in (
            "remediation_id",
            "component_id",
            "active_component_id",
            "component_generation",
            "active_component_generation",
            "strategy_generation",
            "policy_version",
        ):

            actual = getattr(approval, name)

            expected = getattr(record, name)

            if (
                type(actual) is not type(expected)
                or actual != expected
            ):
                raise PermissionError(
                    f"Approval {name} mismatch."
                )

        if (
            policy.component_id != record.component_id
            or policy.policy_version != record.policy_version
            or policy.configuration_digest
            != approval.configuration_digest
        ):
            raise PermissionError(
                "Approval policy binding mismatch."
            )

        if not (
            record.updated_at
            <= approval.approved_at
            <= assessment_time
            < approval.expires_at
        ):
            raise PermissionError(
                "Approval decision time window is invalid."
            )

        operators = {
            item.operator_id: item
            for item in registry.operators
        }

        credentials = {
            item.key_id: item
            for item in registry.credentials
        }

        operator = operators.get(approval.operator_id)

        if operator is None or not operator.enabled:
            raise PermissionError(
                "Approval operator is not authorized."
            )

        credential = credentials.get(
            approval.authorization_key_id
        )

        if credential is None:
            raise PermissionError(
                "Unknown approval credential."
            )

        if credential.operator_id != operator.operator_id:
            raise PermissionError(
                "Approval credential ownership mismatch."
            )

        if credential.revoked_at is not None:
            raise PermissionError(
                "Approval credential is revoked."
            )

        if not (
            credential.valid_from
            <= approval.approved_at
            <= assessment_time
            < credential.expires_at
        ):
            raise PermissionError(
                "Approval credential validity interval exceeded."
            )

        if approval.decision not in operator.allowed_decisions:
            raise PermissionError(
                "Approval decision is unauthorized."
            )

        if policy.deployment_id not in operator.allowed_deployments:
            raise PermissionError(
                "Approval deployment is unauthorized."
            )

        if record.formation not in operator.allowed_formations:
            raise PermissionError(
                "Approval formation is unauthorized."
            )

        if record.layer_id not in operator.allowed_layers:
            raise PermissionError(
                "Approval layer is unauthorized."
            )

        if (
            policy.policy_version
            not in operator.allowed_policy_versions
        ):
            raise PermissionError(
                "Approval policy version is unauthorized."
            )

        protected_components = frozenset({
            record.component_id,
            record.active_component_id,
        })

        operator_identities = frozenset({
            operator.operator_id,
            operator.principal_id,
        })

        if (
            operator_identities & protected_components
            or operator.controlled_component_ids
            & protected_components
        ):
            raise PermissionError(
                "Approval component independence violation."
            )

        conflicts = (
            conflicting_principal_ids
            | policy.conflicting_principal_ids
        )

        if operator_identities & conflicts:
            raise PermissionError(
                "Approval remediation independence violation."
            )

        verifiers = {
            item.verifier_id: item
            for item in verification_registry.verifiers
        }

        if not participating_verifier_ids <= verifiers.keys():
            raise PermissionError(
                "Unknown participating verifier identity."
            )

        # Conservative prototype policy:
        # approval and verification roles must remain separate
        # across the supplied current registries, not merely
        # across one particular verification run.

        verifier_identities = frozenset(
            identity
            for verifier in verification_registry.verifiers
            for identity in (
                verifier.verifier_id,
                verifier.principal_id,
            )
        )

        if operator_identities & verifier_identities:
            raise PermissionError(
                "Approval and verification identity separation violation."
            )

        verification_key_ids = {
            item.key_id
            for item in verification_registry.credentials
        }

        verification_public_keys = {
            item.public_key
            for item in verification_registry.credentials
        }

        if (
            credential.key_id in verification_key_ids
            or credential.public_key
            in verification_public_keys
        ):
            raise PermissionError(
                "Approval and verification credential separation violation."
            )

        return credential
