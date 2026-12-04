"""Permanent ACRR cryptographic attestation regression tests."""

import hashlib
import json

from dataclasses import fields, replace
from datetime import datetime, timedelta, timezone

import pytest

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core.verification_attestation import (
    ATTESTATION_DOMAIN,
    authenticate_verification_evidence,
    canonical_attestation_payload,
)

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
def attestation_case(request):
    key = Ed25519PrivateKey.generate()

    public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )

    evidence_bytes = b"Controlled verification evidence bytes"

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
        reason="Controlled remediation",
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
        public_key=public_key,
        valid_from=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=1),
    )

    registry = VerificationAuthorityRegistry(
        (verifier,),
        (credential,),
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
        evidence_digest=hashlib.sha256(
            evidence_bytes
        ).hexdigest(),
        attestation_key_id=credential.key_id,
        attestation="unsigned-fixture",
        policy_version=record.policy_version,
        verified_at=NOW - timedelta(minutes=1),
        expires_at=NOW + timedelta(minutes=10),
        details="Controlled security verification",
    )

    signature = key.sign(
        canonical_attestation_payload(evidence)
    ).hex()

    evidence = replace(
        evidence,
        attestation=signature,
    )

    return registry, record, evidence, evidence_bytes, key


def authenticate(
    registry, record, evidence, evidence_bytes, **changes
):
    arguments = {
        "conflicting_principal_ids": frozenset(),
        "assessment_time": NOW,
    }

    arguments.update(changes)

    return authenticate_verification_evidence(
        registry,
        record,
        evidence,
        evidence_bytes,
        **arguments,
    )


def test_valid_ed25519_attestation(attestation_case):
    registry, record, evidence, raw, _ = attestation_case

    assert authenticate(
        registry, record, evidence, raw
    ) == evidence


@pytest.mark.parametrize("field", [
    "verification_id",
    "verification_run_id",
    "remediation_id",
    "component_id",
    "active_component_id",
    "component_generation",
    "active_component_generation",
    "strategy_generation",
    "verification_type",
    "verifier_id",
    "result",
    "configuration_digest",
    "evidence_digest",
    "attestation_key_id",
    "policy_version",
    "verified_at",
    "expires_at",
    "details",
])
def test_every_evidence_field_is_signature_bound(
    attestation_case, field
):
    registry, record, evidence, raw, key = attestation_case

    original = getattr(evidence, field)

    if field == "verification_type":
        changed = VerificationType.SOFTWARE_INTEGRITY

    elif field == "result":
        changed = VerificationOutcome.FAILED

    elif field in ("configuration_digest", "evidence_digest"):
        changed = "f" * 64

    elif type(original) is datetime:
        changed = original + timedelta(seconds=1)

    elif type(original) is int:
        changed = original + 1

    else:
        changed = original + "-modified"

    modified = replace(
        evidence,
        **{field: changed},
    )

    assert (
        canonical_attestation_payload(modified)
        != canonical_attestation_payload(evidence)
    )

    with pytest.raises(InvalidSignature):
        key.public_key().verify(
            bytes.fromhex(evidence.attestation),
            canonical_attestation_payload(modified),
        )

    with pytest.raises(PermissionError):
        authenticate(
            registry, record, modified, raw
        )


@pytest.mark.parametrize("mode", [
    "short",
    "long",
    "nonhex",
    "uppercase",
    "zero-signature",
])
def test_malformed_or_invalid_signature(
    attestation_case, mode
):
    registry, record, evidence, raw, _ = attestation_case

    signatures = {
        "short": "a" * 126,
        "long": "a" * 130,
        "nonhex": "g" * 128,
        "uppercase": "A" * 128,
        "zero-signature": "0" * 128,
    }

    evidence = replace(
        evidence,
        attestation=signatures[mode],
    )

    with pytest.raises(PermissionError):
        authenticate(
            registry, record, evidence, raw
        )


def test_attestation_rejects_wrong_signing_key(
    attestation_case
):
    registry, record, evidence, raw, _ = attestation_case

    wrong_key = Ed25519PrivateKey.generate()

    evidence = replace(
        evidence,
        attestation=wrong_key.sign(
            canonical_attestation_payload(evidence)
        ).hex(),
    )

    with pytest.raises(
        PermissionError,
        match="authentication failed",
    ):
        authenticate(
            registry, record, evidence, raw
        )


def test_attestation_rejects_modified_evidence_bytes(
    attestation_case
):
    registry, record, evidence, raw, _ = attestation_case

    with pytest.raises(
        PermissionError,
        match="digest mismatch",
    ):
        authenticate(
            registry,
            record,
            evidence,
            raw + b"tampered",
        )


def test_attestation_rejects_mutable_evidence_bytes(
    attestation_case
):
    registry, record, evidence, raw, _ = attestation_case

    with pytest.raises(ValueError):
        authenticate(
            registry,
            record,
            evidence,
            bytearray(raw),
        )


def test_attestation_rejects_cross_protocol_signature(
    attestation_case
):
    registry, record, evidence, raw, key = attestation_case

    payload = canonical_attestation_payload(evidence)

    assert payload.startswith(ATTESTATION_DOMAIN)

    alternate = (
        b"VYURAX:OTHER:PROTOCOL:V1\x00"
        + payload[len(ATTESTATION_DOMAIN):]
    )

    modified = replace(
        evidence,
        attestation=key.sign(alternate).hex(),
    )

    with pytest.raises(PermissionError):
        authenticate(
            registry, record, modified, raw
        )


@pytest.mark.parametrize("mode", [
    "disabled-verifier",
    "revoked-key",
    "conflicting-principal",
])
def test_valid_signature_does_not_override_authorization(
    attestation_case, mode
):
    registry, record, evidence, raw, _ = attestation_case

    verifier = registry.verifiers[0]
    credential = registry.credentials[0]

    changes = {}

    if mode == "disabled-verifier":
        verifier = replace(verifier, enabled=False)

    elif mode == "revoked-key":
        credential = replace(
            credential, revoked_at=NOW
        )

    else:
        changes["conflicting_principal_ids"] = (
            frozenset({verifier.principal_id})
        )

    registry = VerificationAuthorityRegistry(
        (verifier,),
        (credential,),
    )

    with pytest.raises(PermissionError):
        authenticate(
            registry,
            record,
            evidence,
            raw,
            **changes,
        )


def test_attestation_serialization_is_complete_and_deterministic(
    attestation_case
):
    _, _, evidence, _, _ = attestation_case

    first = canonical_attestation_payload(evidence)

    second = canonical_attestation_payload(
        replace(evidence)
    )

    assert first == second

    assert first.startswith(ATTESTATION_DOMAIN)

    decoded = json.loads(
        first[len(ATTESTATION_DOMAIN):]
    )

    expected = {
        field.name
        for field in fields(TrustVerificationResult)
    } - {"attestation"}

    assert set(decoded) == expected

    assert len(decoded) == 18

    modified_signature = replace(
        evidence,
        attestation="different-signature",
    )

    assert canonical_attestation_payload(
        modified_signature
    ) == first
