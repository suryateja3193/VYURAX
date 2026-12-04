"""Trusted verifier authorization contracts for VYURAX ACRR.

Registry entries must be provisioned by a trusted administrative
authority, not derived from untrusted evidence submissions.

Authorization checks do not authenticate signatures, establish
the truth of submitted evidence, or authorize reintegration.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from types import MappingProxyType

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
    TrustVerificationResult,
    VerificationType,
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


def _identity_set(values, name):
    if type(values) is not frozenset:
        raise ValueError(f"{name} must be an immutable set.")

    for value in values:
        _identifier(value, name)


@dataclass(frozen=True, slots=True)
class TrustedVerifier:

    verifier_id: str
    principal_id: str
    controlled_component_ids: frozenset[str]

    allowed_categories: frozenset[VerificationType]
    allowed_formations: frozenset[str]
    allowed_layers: frozenset[int]

    enabled: bool = True

    def __post_init__(self):
        _identifier(self.verifier_id, "verifier_id")
        _identifier(self.principal_id, "principal_id")

        _identity_set(
            self.controlled_component_ids,
            "controlled_component_ids",
        )

        if (
            type(self.allowed_categories) is not frozenset
            or not self.allowed_categories
            or any(
                type(value) is not VerificationType
                for value in self.allowed_categories
            )
        ):
            raise ValueError("Invalid verifier category scope.")

        if (
            type(self.allowed_formations) is not frozenset
            or not self.allowed_formations
            or any(
                type(value) is not str
                or value not in ("primary", "secondary")
                for value in self.allowed_formations
            )
        ):
            raise ValueError("Invalid verifier formation scope.")

        if (
            type(self.allowed_layers) is not frozenset
            or not self.allowed_layers
            or any(
                type(value) is not int
                or not 1 <= value <= 8
                for value in self.allowed_layers
            )
        ):
            raise ValueError("Invalid verifier layer scope.")

        if type(self.enabled) is not bool:
            raise ValueError("Invalid verifier enabled state.")


@dataclass(frozen=True, slots=True)
class VerifierCredential:
    """Provisioned Ed25519 public-key metadata.

    Actual cryptographic public-key validation and signature
    authentication are separate responsibilities.
    """

    key_id: str
    verifier_id: str
    public_key: bytes
    valid_from: datetime
    expires_at: datetime
    revoked_at: datetime | None = None

    def __post_init__(self):
        _identifier(self.key_id, "key_id")
        _identifier(self.verifier_id, "verifier_id")

        if (
            type(self.public_key) is not bytes
            or len(self.public_key) != 32
            or self.public_key == bytes(32)
        ):
            raise ValueError(
                "Invalid Ed25519 public-key representation."
            )

        _utc(self.valid_from, "valid_from")
        _utc(self.expires_at, "expires_at")

        if self.expires_at <= self.valid_from:
            raise ValueError("Invalid credential validity interval.")

        if self.revoked_at is not None:
            _utc(self.revoked_at, "revoked_at")


@dataclass(frozen=True, slots=True)
class VerificationAuthorityRegistry:
    """Immutable verifier and credential provisioning snapshot.

    This registry does not independently establish the provenance,
    freshness, or completeness of its provisioning information.
    """

    verifiers: tuple[TrustedVerifier, ...]
    credentials: tuple[VerifierCredential, ...]

    def __post_init__(self):
        if (
            type(self.verifiers) is not tuple
            or type(self.credentials) is not tuple
        ):
            raise ValueError("Registry entries must be immutable tuples.")

        verifiers = {}

        principals = set()

        for verifier in self.verifiers:
            if type(verifier) is not TrustedVerifier:
                raise ValueError("Invalid verifier entry.")

            verifier = replace(verifier)

            if verifier.verifier_id in verifiers:
                raise ValueError("Duplicate verifier identity.")

            if verifier.principal_id in principals:
                raise ValueError("Duplicate verifier principal.")

            verifiers[verifier.verifier_id] = verifier
            principals.add(verifier.principal_id)

        credentials = {}

        public_keys = set()

        for credential in self.credentials:
            if type(credential) is not VerifierCredential:
                raise ValueError("Invalid credential entry.")

            credential = replace(credential)

            if credential.verifier_id not in verifiers:
                raise ValueError("Credential has no trusted verifier.")

            if credential.key_id in credentials:
                raise ValueError("Duplicate attestation key identity.")

            if credential.public_key in public_keys:
                raise ValueError("Duplicate attestation public key.")

            credentials[credential.key_id] = credential
            public_keys.add(credential.public_key)

        object.__setattr__(
            self,
            "verifiers",
            tuple(verifiers.values()),
        )

        object.__setattr__(
            self,
            "credentials",
            tuple(credentials.values()),
        )

    def authorize_evidence(
        self,
        record: RemediationRecord,
        evidence: TrustVerificationResult,
        *,
        conflicting_principal_ids: frozenset[str],
        assessment_time: datetime,
    ) -> VerifierCredential:
        """Check authorization and declared independence.

        The caller must provide trusted conflict information and
        an authoritative assessment time.

        Success identifies an authorized credential for subsequent
        signature verification. It does not authenticate evidence.
        """

        if type(record) is not RemediationRecord:
            raise ValueError("Invalid remediation snapshot.")

        if type(evidence) is not TrustVerificationResult:
            raise ValueError("Invalid verification evidence.")

        record = replace(record)
        evidence = replace(evidence)

        _utc(assessment_time, "assessment_time")
        _utc(evidence.verified_at, "verified_at")
        _utc(evidence.expires_at, "expires_at")

        _identity_set(
            conflicting_principal_ids,
            "conflicting_principal_ids",
        )

        for name in (
            "remediation_id",
            "component_id",
            "active_component_id",
            "policy_version",
        ):
            _identifier(getattr(record, name), name)

        for name in (
            "verification_id",
            "verification_run_id",
            "verifier_id",
            "attestation_key_id",
        ):
            _identifier(getattr(evidence, name), name)

        if record.state is not RemediationState.VERIFYING:
            raise PermissionError("Remediation is not VERIFYING.")

        for name in (
            "remediation_id",
            "component_id",
            "active_component_id",
            "component_generation",
            "active_component_generation",
            "strategy_generation",
            "policy_version",
        ):
            actual = getattr(evidence, name)
            expected = getattr(record, name)

            if type(actual) is not type(expected) or actual != expected:
                raise PermissionError(
                    f"Evidence {name} mismatch."
                )

        if not (
            record.updated_at
            <= evidence.verified_at
            <= assessment_time
            < evidence.expires_at
        ):
            raise PermissionError("Evidence time window is invalid.")

        verifiers = MappingProxyType({
            item.verifier_id: item
            for item in self.verifiers
        })

        credentials = MappingProxyType({
            item.key_id: item
            for item in self.credentials
        })

        verifier = verifiers.get(evidence.verifier_id)

        if verifier is None or not verifier.enabled:
            raise PermissionError("Verifier is not authorized.")

        credential = credentials.get(
            evidence.attestation_key_id
        )

        if credential is None:
            raise PermissionError("Unknown attestation key.")

        if credential.verifier_id != verifier.verifier_id:
            raise PermissionError("Attestation key ownership mismatch.")

        if credential.revoked_at is not None:
            raise PermissionError("Attestation credential is revoked.")

        if not (
            credential.valid_from
            <= evidence.verified_at
            <= assessment_time
            < credential.expires_at
        ):
            raise PermissionError(
                "Attestation credential is outside its validity interval."
            )

        if evidence.verification_type not in verifier.allowed_categories:
            raise PermissionError("Verification category is unauthorized.")

        if record.formation not in verifier.allowed_formations:
            raise PermissionError("Verification formation is unauthorized.")

        if record.layer_id not in verifier.allowed_layers:
            raise PermissionError("Verification layer is unauthorized.")

        protected_components = frozenset({
            record.component_id,
            record.active_component_id,
        })

        if (
            verifier.verifier_id in protected_components
            or verifier.principal_id in protected_components
            or verifier.controlled_component_ids & protected_components
        ):
            raise PermissionError("Verifier component independence violation.")

        if (
            verifier.principal_id in conflicting_principal_ids
            or verifier.verifier_id in conflicting_principal_ids
        ):
            raise PermissionError("Verifier personnel independence violation.")

        return credential
