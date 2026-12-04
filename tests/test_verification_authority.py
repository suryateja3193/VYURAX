"""Permanent regression coverage for verifier authorization."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.verification_authority import (
    TrustedVerifier,
    VerifierCredential,
    VerificationAuthorityRegistry,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
    TrustVerificationResult,
    VerificationOutcome,
    VerificationType,
)


NOW = datetime(
    2026, 1, 1, 12, 0, tzinfo=timezone.utc
)


@pytest.fixture(params=["primary", "secondary"])
def authority_case(request):
    record = RemediationRecord(
        remediation_id="remediation-1",
        recovery_id="recovery-1",
        component_id="target",
        active_component_id="active",
        formation=request.param,
        layer_id=1,
        function="perimeter",
        state=RemediationState.VERIFYING,
        component_generation=3,
        active_component_generation=2,
        strategy_generation=1,
        policy_version="policy-1",
        reason="Controlled remediation fixture",
        created_at=NOW - timedelta(minutes=10),
        updated_at=NOW - timedelta(minutes=5),
    )

    verifier = TrustedVerifier(
        verifier_id="verifier-1",
        principal_id="independent-principal",
        controlled_component_ids=frozenset(),
        allowed_categories=frozenset(VerificationType),
        allowed_formations=frozenset({request.param}),
        allowed_layers=frozenset({1}),
    )

    credential = VerifierCredential(
        key_id="key-1",
        verifier_id=verifier.verifier_id,
        public_key=b"\x01" * 32,
        valid_from=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=1),
    )

    evidence = TrustVerificationResult(
        verification_id="evidence-1",
        verification_run_id="run-1",
        remediation_id=record.remediation_id,
        component_id=record.component_id,
        active_component_id=record.active_component_id,
        component_generation=record.component_generation,
        active_component_generation=record.active_component_generation,
        strategy_generation=record.strategy_generation,
        verification_type=VerificationType.CONFIGURATION_INTEGRITY,
        verifier_id=verifier.verifier_id,
        result=VerificationOutcome.PASSED,
        configuration_digest="a" * 64,
        evidence_digest="b" * 64,
        attestation_key_id=credential.key_id,
        attestation="synthetic-not-authenticated",
        policy_version=record.policy_version,
        verified_at=NOW - timedelta(minutes=1),
        expires_at=NOW + timedelta(minutes=10),
    )

    return record, verifier, credential, evidence


def authorize(registry, record, evidence, **changes):
    arguments = {
        "conflicting_principal_ids": frozenset(),
        "assessment_time": NOW,
    }

    arguments.update(changes)

    return registry.authorize_evidence(
        record, evidence, **arguments
    )


def test_authorized_verifier_credential(authority_case):
    record, verifier, credential, evidence = authority_case

    registry = VerificationAuthorityRegistry(
        (verifier,), (credential,)
    )

    assert authorize(
        registry, record, evidence
    ) == credential


@pytest.mark.parametrize("mode", [
    "unknown-verifier",
    "disabled-verifier",
    "unknown-key",
    "wrong-key-owner",
    "expired-key",
    "future-key",
    "revoked-key",
    "unauthorized-category",
    "unauthorized-formation",
    "unauthorized-layer",
    "target-controlled",
    "active-controlled",
    "target-principal",
    "active-principal",
    "conflicting-personnel",
    "stale-evidence",
    "future-evidence",
    "wrong-policy",
    "wrong-generation",
    "wrong-remediation",
    "wrong-lifecycle",
])
def test_authority_rejects_unauthorized_evidence(
    authority_case, mode
):
    record, verifier, credential, evidence = authority_case

    extra_verifiers = ()
    changes = {}

    if mode == "unknown-verifier":
        evidence = replace(
            evidence, verifier_id="unknown"
        )

    elif mode == "disabled-verifier":
        verifier = replace(verifier, enabled=False)

    elif mode == "unknown-key":
        evidence = replace(
            evidence, attestation_key_id="unknown-key"
        )

    elif mode == "wrong-key-owner":
        other = replace(
            verifier,
            verifier_id="verifier-2",
            principal_id="principal-2",
        )

        extra_verifiers = (other,)

        credential = replace(
            credential, verifier_id=other.verifier_id
        )

    elif mode == "expired-key":
        credential = replace(
            credential, expires_at=NOW
        )

    elif mode == "future-key":
        credential = replace(
            credential,
            valid_from=NOW + timedelta(seconds=1),
        )

    elif mode == "revoked-key":
        credential = replace(
            credential, revoked_at=NOW
        )

    elif mode == "unauthorized-category":
        verifier = replace(
            verifier,
            allowed_categories=frozenset({
                VerificationType.SOFTWARE_INTEGRITY
            }),
        )

    elif mode == "unauthorized-formation":
        verifier = replace(
            verifier,
            allowed_formations=frozenset({
                "secondary"
                if record.formation == "primary"
                else "primary"
            }),
        )

    elif mode == "unauthorized-layer":
        verifier = replace(
            verifier, allowed_layers=frozenset({2})
        )

    elif mode == "target-controlled":
        verifier = replace(
            verifier,
            controlled_component_ids=frozenset({"target"}),
        )

    elif mode == "active-controlled":
        verifier = replace(
            verifier,
            controlled_component_ids=frozenset({"active"}),
        )

    elif mode == "target-principal":
        verifier = replace(
            verifier, principal_id="target"
        )

    elif mode == "active-principal":
        verifier = replace(
            verifier, principal_id="active"
        )

    elif mode == "conflicting-personnel":
        changes["conflicting_principal_ids"] = (
            frozenset({verifier.principal_id})
        )

    elif mode == "stale-evidence":
        evidence = replace(
            evidence, expires_at=NOW
        )

    elif mode == "future-evidence":
        evidence = replace(
            evidence,
            verified_at=NOW + timedelta(seconds=1),
        )

    elif mode == "wrong-policy":
        evidence = replace(
            evidence, policy_version="other-policy"
        )

    elif mode == "wrong-generation":
        evidence = replace(
            evidence, component_generation=4
        )

    elif mode == "wrong-remediation":
        evidence = replace(
            evidence, remediation_id="other-remediation"
        )

    elif mode == "wrong-lifecycle":
        record = replace(
            record, state=RemediationState.REMEDIATING
        )

    registry = VerificationAuthorityRegistry(
        (verifier,) + extra_verifiers,
        (credential,),
    )

    with pytest.raises(PermissionError):
        authorize(
            registry, record, evidence, **changes
        )


@pytest.mark.parametrize("mode", [
    "duplicate-verifier",
    "duplicate-principal",
    "duplicate-key-id",
    "duplicate-public-key",
    "orphan-credential",
])
def test_registry_rejects_identity_conflicts(
    authority_case, mode
):
    _, verifier, credential, _ = authority_case

    verifiers = (verifier,)
    credentials = (credential,)

    if mode == "duplicate-verifier":
        verifiers += (verifier,)

    elif mode == "duplicate-principal":
        verifiers += (
            replace(
                verifier, verifier_id="verifier-2"
            ),
        )

    elif mode == "duplicate-key-id":
        credentials += (
            replace(
                credential, public_key=b"\x02" * 32
            ),
        )

    elif mode == "duplicate-public-key":
        credentials += (
            replace(
                credential, key_id="key-2"
            ),
        )

    else:
        credentials = (
            replace(
                credential, verifier_id="missing-verifier"
            ),
        )

    with pytest.raises(ValueError):
        VerificationAuthorityRegistry(
            verifiers, credentials
        )


@pytest.mark.parametrize("mode", [
    "empty-verifier-id",
    "nul-principal",
    "mutable-categories",
    "empty-categories",
    "invalid-formation",
    "boolean-layer",
    "invalid-enabled",
    "short-public-key",
    "zero-public-key",
    "invalid-key-period",
    "naive-key-time",
])
def test_authority_rejects_malformed_provisioning(
    authority_case, mode
):
    _, verifier, credential, _ = authority_case

    with pytest.raises(ValueError):

        if mode == "empty-verifier-id":
            replace(verifier, verifier_id="")

        elif mode == "nul-principal":
            replace(
                verifier, principal_id="invalid\x00"
            )

        elif mode == "mutable-categories":
            replace(
                verifier,
                allowed_categories=set(VerificationType),
            )

        elif mode == "empty-categories":
            replace(
                verifier, allowed_categories=frozenset()
            )

        elif mode == "invalid-formation":
            replace(
                verifier,
                allowed_formations=frozenset({"other"}),
            )

        elif mode == "boolean-layer":
            replace(
                verifier,
                allowed_layers=frozenset({True}),
            )

        elif mode == "invalid-enabled":
            replace(verifier, enabled=1)

        elif mode == "short-public-key":
            replace(
                credential, public_key=b"\x01" * 31
            )

        elif mode == "zero-public-key":
            replace(
                credential, public_key=bytes(32)
            )

        elif mode == "invalid-key-period":
            replace(
                credential,
                expires_at=credential.valid_from,
            )

        else:
            replace(
                credential,
                valid_from=NOW.replace(tzinfo=None),
            )


def test_empty_registry_denies_authorization(authority_case):
    record, _, _, evidence = authority_case

    registry = VerificationAuthorityRegistry((), ())

    with pytest.raises(PermissionError):
        authorize(registry, record, evidence)


def test_registry_and_entries_are_immutable(authority_case):
    _, verifier, credential, _ = authority_case

    registry = VerificationAuthorityRegistry(
        (verifier,), (credential,)
    )

    with pytest.raises(FrozenInstanceError):
        registry.verifiers = ()

    with pytest.raises(FrozenInstanceError):
        registry.verifiers[0].enabled = False

    with pytest.raises(FrozenInstanceError):
        registry.credentials[0].public_key = b"\x02" * 32


def test_credential_expiration_boundary(authority_case):
    record, verifier, credential, evidence = authority_case

    credential = replace(
        credential,
        expires_at=NOW + timedelta(microseconds=1),
    )

    registry = VerificationAuthorityRegistry(
        (verifier,), (credential,)
    )

    assert authorize(
        registry, record, evidence
    ) == credential

    with pytest.raises(PermissionError):
        authorize(
            registry,
            record,
            evidence,
            assessment_time=credential.expires_at,
        )


def test_registry_rejects_mutable_conflict_context(authority_case):
    record, verifier, credential, evidence = authority_case

    registry = VerificationAuthorityRegistry(
        (verifier,), (credential,)
    )

    with pytest.raises(ValueError):
        authorize(
            registry,
            record,
            evidence,
            conflicting_principal_ids=set(),
        )
