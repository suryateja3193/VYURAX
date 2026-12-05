"""Permanent cryptographic approval authentication regressions."""

import hashlib
import json

from dataclasses import fields, replace
from datetime import timedelta

import pytest

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core.approval_attestation import (
    APPROVAL_DOMAIN,
    aggregate_verification_evidence_digest,
    authenticate_reintegration_approval,
    canonical_approval_payload,
)

from backend.app.core.approval_authority import (
    ApprovalAuthorityRegistry,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
)

from backend.app.core.verification_attestation import (
    canonical_attestation_payload,
)

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
)

from backend.app.core.verification_binding import (
    derive_verification_run_id,
)

from backend.app.models.acrr_models import (
    ApprovalDecision,
    ReintegrationApproval,
    RemediationState,
    TrustVerificationResult,
    VerificationOutcome,
    VerificationType,
)

from test_approval_authority import (
    NOW,
    approval_case,
)


def public_bytes(key):

    return key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def sign_approval(case, approval):

    return replace(
        approval,
        authorization_proof=case["approval_key"].sign(
            canonical_approval_payload(approval)
        ).hex(),
    )


def sign_evidence(case, evidence):

    return replace(
        evidence,
        attestation=case["verification_key"].sign(
            canonical_attestation_payload(evidence)
        ).hex(),
    )


@pytest.fixture
def authenticated_approval_case(approval_case):

    case = dict(approval_case)

    record = case["record"]

    approval_key = Ed25519PrivateKey.generate()

    verification_key = Ed25519PrivateKey.generate()

    credential = replace(
        case["credential"],
        public_key=public_bytes(approval_key),
    )

    registry = case["verification_registry"]

    verifier_credential = replace(
        registry.credentials[0],
        public_key=public_bytes(verification_key),
    )

    verification_registry = VerificationAuthorityRegistry(
        registry.verifiers,
        (verifier_credential,),
    )

    approval_registry = ApprovalAuthorityRegistry(
        (case["operator"],),
        (credential,),
    )

    verification_record = replace(
        record,
        state=RemediationState.VERIFYING,
        updated_at=NOW - timedelta(minutes=10),
    )

    context = TrustGenerationContext(
        component_id=record.component_id,
        active_component_id=record.active_component_id,
        formation=record.formation,
        layer_id=record.layer_id,
        function=record.function,
        component_generation=record.component_generation,
        active_component_generation=(
            record.active_component_generation
        ),
        strategy_generation=record.strategy_generation,
        active_strategy_id="strategy-1",
        strategy_configuration_digest="d" * 64,
        policy_version=record.policy_version,
    )

    case.update({
        "approval_key": approval_key,
        "verification_key": verification_key,
        "approval_registry": approval_registry,
        "verification_registry": verification_registry,
        "verification_record": verification_record,
        "verification_sequence": 5,
        "approval_sequence": 6,
        "context": context,
    })

    run_id = derive_verification_run_id(
        case["policy"],
        verification_record,
        context,
        lifecycle_sequence=5,
    )

    evidence = []

    artifacts = {}

    for category in VerificationType:

        identity = "evidence-" + category.value

        raw = identity.encode()

        item = TrustVerificationResult(
            verification_id=identity,
            verification_run_id=run_id,
            remediation_id=record.remediation_id,
            component_id=record.component_id,
            active_component_id=record.active_component_id,
            component_generation=record.component_generation,
            active_component_generation=(
                record.active_component_generation
            ),
            strategy_generation=record.strategy_generation,
            verification_type=category,
            verifier_id="verifier-1",
            result=VerificationOutcome.PASSED,
            configuration_digest=(
                case["policy"].configuration_digest
            ),
            evidence_digest=hashlib.sha256(raw).hexdigest(),
            attestation_key_id="verification-key",
            attestation="unsigned-fixture",
            policy_version=record.policy_version,
            verified_at=NOW - timedelta(minutes=7),
            expires_at=NOW + timedelta(minutes=20),
            details="Controlled complete-run evidence",
        )

        evidence.append(
            sign_evidence(case, item)
        )

        artifacts[identity] = raw

    case["evidence"] = tuple(evidence)
    case["evidence_artifacts"] = artifacts

    approval = replace(
        case["approval"],
        verification_run_id=run_id,
        evidence_digest=(
            aggregate_verification_evidence_digest(
                case["evidence"]
            )
        ),
    )

    case["approval"] = sign_approval(
        case,
        approval,
    )

    return case


def authenticate(case, **changes):

    arguments = {
        name: case[name]
        for name in (
            "approval_registry",
            "verification_registry",
            "record",
            "verification_record",
            "verification_sequence",
            "approval_sequence",
            "context",
            "policy",
            "approval",
            "evidence",
            "evidence_artifacts",
        )
    }

    arguments.update({
        "conflicting_principal_ids": frozenset(),
        "assessment_time": NOW,
    })

    arguments.update(changes)

    return authenticate_reintegration_approval(
        **arguments
    )


@pytest.mark.parametrize("decision", list(ApprovalDecision))
def test_valid_authenticated_approval(
    authenticated_approval_case, decision
):

    case = authenticated_approval_case

    approval = sign_approval(
        case,
        replace(case["approval"], decision=decision),
    )

    assert authenticate(
        case,
        approval=approval,
    ) == approval


@pytest.mark.parametrize("field", [
    "approval_id",
    "remediation_id",
    "verification_run_id",
    "component_id",
    "active_component_id",
    "operator_id",
    "decision",
    "component_generation",
    "active_component_generation",
    "strategy_generation",
    "configuration_digest",
    "evidence_digest",
    "policy_version",
    "authorization_key_id",
    "approved_at",
    "expires_at",
    "reason",
])
def test_approval_fields_are_signature_bound(
    authenticated_approval_case, field
):

    case = authenticated_approval_case

    approval = case["approval"]

    original = getattr(approval, field)

    if field == "decision":
        value = ApprovalDecision.REJECTED

    elif field in (
        "configuration_digest",
        "evidence_digest",
    ):
        value = "f" * 64

    elif field in (
        "approved_at",
        "expires_at",
    ):
        value = original + timedelta(seconds=1)

    elif type(original) is int:
        value = original + 1

    else:
        value = original + "-changed"

    modified = replace(
        approval,
        **{field: value},
    )

    assert (
        canonical_approval_payload(modified)
        != canonical_approval_payload(approval)
    )

    with pytest.raises(InvalidSignature):

        case["approval_key"].public_key().verify(
            bytes.fromhex(
                approval.authorization_proof
            ),
            canonical_approval_payload(modified),
        )

    with pytest.raises(PermissionError):

        authenticate(
            case,
            approval=modified,
        )


@pytest.mark.parametrize("mode", [
    "short",
    "long",
    "nonhex",
    "uppercase",
    "zero",
    "wrong-key",
    "wrong-domain",
])
def test_invalid_approval_signature(
    authenticated_approval_case, mode
):

    case = authenticated_approval_case

    approval = case["approval"]

    signatures = {
        "short": "a" * 126,
        "long": "a" * 130,
        "nonhex": "g" * 128,
        "uppercase": "A" * 128,
        "zero": "0" * 128,
    }

    if mode == "wrong-key":

        signature = case["verification_key"].sign(
            canonical_approval_payload(approval)
        ).hex()

    elif mode == "wrong-domain":

        payload = canonical_approval_payload(
            approval
        )

        wrong_domain = (
            b"VYURAX:ACRR:VERIFICATION:EVIDENCE:V1\x00"
            + payload[len(APPROVAL_DOMAIN):]
        )

        signature = case["approval_key"].sign(
            wrong_domain
        ).hex()

    else:

        signature = signatures[mode]

    with pytest.raises(PermissionError):

        authenticate(
            case,
            approval=replace(
                approval,
                authorization_proof=signature,
            ),
        )


def test_approval_serialization_field_inventory(
    authenticated_approval_case,
):

    approval = authenticated_approval_case["approval"]

    payload = canonical_approval_payload(approval)

    assert payload.startswith(APPROVAL_DOMAIN)

    decoded = json.loads(
        payload[len(APPROVAL_DOMAIN):]
    )

    expected = {
        field.name
        for field in fields(ReintegrationApproval)
    } - {
        "authorization_proof",
        "consumed_at",
        "revoked_at",
    }

    assert set(decoded) == expected

    assert len(decoded) == 17

    assert payload == canonical_approval_payload(
        replace(approval)
    )

    assert payload == canonical_approval_payload(
        replace(
            approval,
            authorization_proof="different-proof",
            consumed_at=NOW,
        )
    )


def test_aggregate_digest_is_order_independent(
    authenticated_approval_case,
):

    evidence = authenticated_approval_case["evidence"]

    assert (
        aggregate_verification_evidence_digest(evidence)
        == aggregate_verification_evidence_digest(
            tuple(reversed(evidence))
        )
    )


@pytest.mark.parametrize("mode", [
    "missing-category",
    "duplicate-category",
    "duplicate-identity",
    "mixed-run",
    "mixed-configuration",
    "failed-outcome",
    "inconclusive-outcome",
    "malformed-attestation",
])
def test_aggregate_rejects_invalid_inventory(
    authenticated_approval_case, mode
):

    case = authenticated_approval_case

    evidence = list(case["evidence"])

    if mode == "missing-category":

        evidence.pop()

    elif mode == "duplicate-category":

        evidence[-1] = replace(
            evidence[-1],
            verification_type=evidence[0].verification_type,
        )

    elif mode == "duplicate-identity":

        evidence[-1] = replace(
            evidence[-1],
            verification_id=evidence[0].verification_id,
        )

    elif mode == "mixed-run":

        evidence[-1] = replace(
            evidence[-1],
            verification_run_id="different-run",
        )

    elif mode == "mixed-configuration":

        evidence[-1] = replace(
            evidence[-1],
            configuration_digest="f" * 64,
        )

    elif mode == "failed-outcome":

        evidence[-1] = replace(
            evidence[-1],
            result=VerificationOutcome.FAILED,
        )

    elif mode == "inconclusive-outcome":

        evidence[-1] = replace(
            evidence[-1],
            result=VerificationOutcome.INCONCLUSIVE,
        )

    else:

        evidence[-1] = replace(
            evidence[-1],
            attestation="malformed",
        )

    with pytest.raises(PermissionError):

        aggregate_verification_evidence_digest(
            tuple(evidence)
        )


@pytest.mark.parametrize("mode", [
    "wrong-run",
    "wrong-aggregate",
    "wrong-sequence",
    "wrong-verification-state",
    "changed-operation",
    "changed-interval",
    "wrong-current-state",
])
def test_approval_rejects_invalid_lifecycle_binding(
    authenticated_approval_case, mode
):

    case = authenticated_approval_case

    changes = {}

    if mode == "wrong-run":

        changes["approval"] = sign_approval(
            case,
            replace(
                case["approval"],
                verification_run_id="different-run",
            ),
        )

    elif mode == "wrong-aggregate":

        changes["approval"] = sign_approval(
            case,
            replace(
                case["approval"],
                evidence_digest="f" * 64,
            ),
        )

    elif mode == "wrong-sequence":

        changes["approval_sequence"] = 7

    elif mode == "wrong-verification-state":

        changes["verification_record"] = replace(
            case["verification_record"],
            state=RemediationState.REMEDIATING,
        )

    elif mode == "changed-operation":

        changes["verification_record"] = replace(
            case["verification_record"],
            remediation_id="different-remediation",
        )

    elif mode == "changed-interval":

        changes["verification_record"] = replace(
            case["verification_record"],
            updated_at=(
                case["verification_record"].updated_at
                + timedelta(seconds=1)
            ),
        )

    else:

        changes["record"] = replace(
            case["record"],
            state=RemediationState.VERIFYING,
        )

    with pytest.raises(PermissionError):

        authenticate(case, **changes)


@pytest.mark.parametrize("mode", [
    "missing-artifact",
    "extra-artifact",
    "modified-artifact",
    "mutable-artifact",
    "invalid-evidence-signature",
    "revoked-verifier",
    "disabled-verifier",
])
def test_approval_requires_authenticated_evidence(
    authenticated_approval_case, mode
):

    case = authenticated_approval_case

    artifacts = dict(case["evidence_artifacts"])

    identity = next(iter(artifacts))

    changes = {}

    if mode == "missing-artifact":

        del artifacts[identity]

    elif mode == "extra-artifact":

        artifacts["unrelated"] = b"unrelated"

    elif mode == "modified-artifact":

        artifacts[identity] += b"tampered"

    elif mode == "mutable-artifact":

        artifacts[identity] = bytearray(
            artifacts[identity]
        )

    elif mode == "invalid-evidence-signature":

        evidence = list(case["evidence"])

        evidence[0] = replace(
            evidence[0],
            attestation="0" * 128,
        )

        evidence = tuple(evidence)

        changes["evidence"] = evidence

        changes["approval"] = sign_approval(
            case,
            replace(
                case["approval"],
                evidence_digest=(
                    aggregate_verification_evidence_digest(
                        evidence
                    )
                ),
            ),
        )

    else:

        registry = case["verification_registry"]

        verifier = registry.verifiers[0]

        credential = registry.credentials[0]

        if mode == "revoked-verifier":

            credential = replace(
                credential,
                revoked_at=NOW,
            )

        else:

            verifier = replace(
                verifier,
                enabled=False,
            )

        changes["verification_registry"] = (
            VerificationAuthorityRegistry(
                (verifier,),
                (credential,),
            )
        )

    changes["evidence_artifacts"] = artifacts

    expected_error = (
        ValueError
        if mode == "mutable-artifact"
        else PermissionError
    )

    with pytest.raises(expected_error):

        authenticate(case, **changes)


@pytest.mark.parametrize("mode", [
    "after-verification-interval",
    "expired-evidence",
    "approval-outlives-evidence",
    "approval-outlives-credential",
])
def test_approval_and_evidence_time_binding(
    authenticated_approval_case, mode
):

    case = authenticated_approval_case

    evidence = list(case["evidence"])

    changes = {}

    if mode == "approval-outlives-credential":

        registry = case["approval_registry"]

        credential = replace(
            registry.credentials[0],
            expires_at=NOW + timedelta(minutes=2),
        )

        changes["approval_registry"] = (
            ApprovalAuthorityRegistry(
                registry.operators,
                (credential,),
            )
        )

    else:

        item = evidence[0]

        if mode == "after-verification-interval":

            item = replace(
                item,
                verified_at=NOW - timedelta(minutes=2),
            )

        elif mode == "expired-evidence":

            item = replace(
                item,
                expires_at=NOW,
            )

        else:

            item = replace(
                item,
                expires_at=NOW + timedelta(minutes=2),
            )

        evidence[0] = sign_evidence(
            case,
            item,
        )

        evidence = tuple(evidence)

        changes["evidence"] = evidence

        changes["approval"] = sign_approval(
            case,
            replace(
                case["approval"],
                evidence_digest=(
                    aggregate_verification_evidence_digest(
                        evidence
                    )
                ),
            ),
        )

    with pytest.raises(PermissionError):

        authenticate(case, **changes)


@pytest.mark.parametrize("mode", [
    "disabled-operator",
    "revoked-approval-key",
    "consumed-approval",
    "revoked-approval",
    "conflicting-principal",
])
def test_valid_signature_cannot_override_approval_authority(
    authenticated_approval_case, mode
):

    case = authenticated_approval_case

    registry = case["approval_registry"]

    operator = registry.operators[0]

    credential = registry.credentials[0]

    changes = {}

    if mode == "disabled-operator":

        operator = replace(
            operator,
            enabled=False,
        )

    elif mode == "revoked-approval-key":

        credential = replace(
            credential,
            revoked_at=NOW,
        )

    elif mode == "consumed-approval":

        changes["approval"] = replace(
            case["approval"],
            consumed_at=NOW,
        )

    elif mode == "revoked-approval":

        changes["approval"] = replace(
            case["approval"],
            revoked_at=NOW,
        )

    else:

        changes["conflicting_principal_ids"] = (
            frozenset({operator.principal_id})
        )

    changes["approval_registry"] = (
        ApprovalAuthorityRegistry(
            (operator,),
            (credential,),
        )
    )

    with pytest.raises(PermissionError):

        authenticate(case, **changes)
