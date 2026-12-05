"""Cryptographic reintegration approval authentication for VYURAX.

These read-only contracts authenticate supplied approval and evidence
snapshots. They do not establish durable lifecycle history, provision
administrative identities, persist or consume approvals, or restore
component trust.

Operational callers must revalidate authoritative state and invoke
these contracts within the final protected transaction.
"""

import hashlib
import hmac
import json

from dataclasses import replace
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from backend.app.core.approval_authority import (
    ApprovalAuthorityRegistry,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    validate_evidence_generation,
    require_operational_generation_capacity,
)

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
)

from backend.app.core.verification_attestation import (
    authenticate_verification_evidence,
    canonical_attestation_payload,
)

from backend.app.core.verification_binding import (
    VerificationPolicyBinding,
    derive_verification_run_id,
)

from backend.app.models.acrr_models import (
    ReintegrationApproval,
    RemediationRecord,
    RemediationState,
    TrustVerificationResult,
    VerificationOutcome,
    VerificationType,
)


APPROVAL_DOMAIN = b"VYURAX:ACRR:APPROVAL:DECISION:V1\x00"

EVIDENCE_SET_DOMAIN = b"VYURAX:ACRR:APPROVAL:EVIDENCE-SET:V1\x00"

MAX_SEQUENCE = (1 << 63) - 1


def _text(value, name, *, identifier=False):

    if type(value) is not str or "\x00" in value:
        raise ValueError(f"Invalid {name}.")

    if identifier and (
        not value or value != value.strip()
    ):
        raise ValueError(f"Invalid identifier: {name}.")

    try:
        value.encode("utf-8")

    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid UTF-8 field: {name}.") from exc

    return value


def _digest(value, name):

    if (
        type(value) is not str
        or len(value) != 64
        or any(
            character not in "0123456789abcdef"
            for character in value
        )
    ):
        raise ValueError(f"Invalid SHA-256 field: {name}.")

    return value


def _timestamp(value, name):

    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError(f"Invalid UTC timestamp: {name}.")

    return value.isoformat(timespec="microseconds")


def _integer(value, name):

    if (
        type(value) is not int
        or not 0 <= value <= MAX_SEQUENCE
    ):
        raise ValueError(f"Invalid integer field: {name}.")

    return value


def _json(payload):

    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _signature(value):

    if (
        type(value) is not str
        or len(value) != 128
        or any(
            character not in "0123456789abcdef"
            for character in value
        )
    ):
        raise PermissionError(
            "Malformed Ed25519 approval signature."
        )

    return bytes.fromhex(value)


def canonical_approval_payload(
    approval: ReintegrationApproval,
) -> bytes:
    """Serialize immutable signed approval-decision fields.

    Authorization proof is the signature itself. Consumption and
    revocation timestamps are mutable durable lifecycle metadata
    and are not part of the original signed decision.
    """

    if type(approval) is not ReintegrationApproval:
        raise ValueError("Invalid approval record.")

    approval = replace(approval)

    payload = {}

    for name in (
        "approval_id",
        "remediation_id",
        "verification_run_id",
        "component_id",
        "active_component_id",
        "operator_id",
        "policy_version",
        "authorization_key_id",
    ):

        payload[name] = _text(
            getattr(approval, name),
            name,
            identifier=True,
        )

    for name in (
        "component_generation",
        "active_component_generation",
        "strategy_generation",
    ):

        payload[name] = _integer(
            getattr(approval, name),
            name,
        )

    for name in (
        "configuration_digest",
        "evidence_digest",
    ):

        payload[name] = _digest(
            getattr(approval, name),
            name,
        )

    payload["decision"] = approval.decision.value

    payload["approved_at"] = _timestamp(
        approval.approved_at,
        "approved_at",
    )

    payload["expires_at"] = _timestamp(
        approval.expires_at,
        "expires_at",
    )

    payload["reason"] = _text(
        approval.reason,
        "reason",
    )

    return APPROVAL_DOMAIN + _json(payload)


def aggregate_verification_evidence_digest(
    evidence: tuple[TrustVerificationResult, ...],
) -> str:
    """Bind all six signed evidence records in a canonical order.

    This function checks inventory structure. A digest alone is
    not evidence authentication or authorization.
    """

    if type(evidence) is not tuple:
        raise ValueError("Evidence inventory must be immutable.")

    if len(evidence) != len(VerificationType):
        raise PermissionError(
            "Complete verification evidence is required."
        )

    if any(
        type(item) is not TrustVerificationResult
        for item in evidence
    ):
        raise ValueError("Invalid verification evidence entry.")

    evidence = tuple(
        replace(item)
        for item in evidence
    )

    categories = {
        item.verification_type
        for item in evidence
    }

    if categories != set(VerificationType):
        raise PermissionError(
            "Verification category inventory mismatch."
        )

    if len({
        item.verification_id
        for item in evidence
    }) != len(evidence):
        raise PermissionError(
            "Duplicate verification evidence identity."
        )

    common_fields = (
        "verification_run_id",
        "remediation_id",
        "component_id",
        "active_component_id",
        "component_generation",
        "active_component_generation",
        "strategy_generation",
        "configuration_digest",
        "policy_version",
    )

    reference = evidence[0]

    entries = []

    for item in sorted(
        evidence,
        key=lambda value: value.verification_type.value,
    ):

        if item.result is not VerificationOutcome.PASSED:
            raise PermissionError(
                "Unsuccessful verification evidence."
            )

        for name in common_fields:

            actual = getattr(item, name)
            expected = getattr(reference, name)

            if (
                type(actual) is not type(expected)
                or actual != expected
            ):
                raise PermissionError(
                    f"Verification inventory {name} mismatch."
                )

        # Include both the canonical signed message and signature.
        # The aggregate therefore binds the exact signed records.

        entries.append({
            "category": item.verification_type.value,
            "payload_sha256": hashlib.sha256(
                canonical_attestation_payload(item)
            ).hexdigest(),
            "signature": _signature(
                item.attestation
            ).hex(),
        })

    return hashlib.sha256(
        EVIDENCE_SET_DOMAIN + _json(entries)
    ).hexdigest()


def authenticate_reintegration_approval(
    approval_registry: ApprovalAuthorityRegistry,
    verification_registry: VerificationAuthorityRegistry,
    *,
    record: RemediationRecord,
    verification_record: RemediationRecord,
    verification_sequence: int,
    approval_sequence: int,
    context: TrustGenerationContext,
    policy: VerificationPolicyBinding,
    approval: ReintegrationApproval,
    evidence: tuple[TrustVerificationResult, ...],
    evidence_artifacts: dict[str, bytes],
    conflicting_principal_ids: frozenset[str],
    assessment_time: datetime,
) -> ReintegrationApproval:
    """Authenticate an approval against supplied lifecycle snapshots.

    The original VERIFYING interval is preserved rather than deriving
    a new run identity from the AWAITING_APPROVAL timestamp.

    The caller must prove that both supplied lifecycle snapshots and
    their sequences correspond to actual consecutive durable history.
    No persistence or reintegration permission is granted.
    """

    expected_types = (
        (approval_registry, ApprovalAuthorityRegistry),
        (verification_registry, VerificationAuthorityRegistry),
        (record, RemediationRecord),
        (verification_record, RemediationRecord),
        (context, TrustGenerationContext),
        (policy, VerificationPolicyBinding),
        (approval, ReintegrationApproval),
    )

    for value, expected_type in expected_types:

        if type(value) is not expected_type:
            raise ValueError(
                f"Invalid {expected_type.__name__}."
            )

    approval_registry = replace(approval_registry)
    verification_registry = replace(verification_registry)
    record = replace(record)
    verification_record = replace(verification_record)
    context = replace(context)
    policy = replace(policy)
    approval = replace(approval)

    _timestamp(assessment_time, "assessment_time")
    _timestamp(record.updated_at, "record.updated_at")
    _timestamp(
        verification_record.updated_at,
        "verification_record.updated_at",
    )

    if (
        type(verification_sequence) is not int
        or not 1 <= verification_sequence < MAX_SEQUENCE
        or type(approval_sequence) is not int
        or approval_sequence != verification_sequence + 1
    ):
        raise PermissionError(
            "Invalid approval lifecycle sequence binding."
        )

    if record.state is not RemediationState.AWAITING_APPROVAL:
        raise PermissionError(
            "Current remediation is not AWAITING_APPROVAL."
        )

    if verification_record.state is not RemediationState.VERIFYING:
        raise PermissionError(
            "Original remediation is not VERIFYING."
        )

    if verification_record.updated_at > record.updated_at:
        raise PermissionError(
            "Verification lifecycle timestamp mismatch."
        )

    # Require the same operation snapshot with only the legitimate
    # state and updated_at differences.

    expected_record = replace(
        verification_record,
        state=RemediationState.AWAITING_APPROVAL,
        updated_at=record.updated_at,
    )

    if record != expected_record:
        raise PermissionError(
            "Verification and approval operation snapshots differ."
        )

    validate_remediation_generation(record, context)

    require_operational_generation_capacity(context)

    run_id = derive_verification_run_id(
        policy,
        verification_record,
        context,
        lifecycle_sequence=verification_sequence,
    )

    if approval.verification_run_id != run_id:
        raise PermissionError(
            "Approval verification-run binding mismatch."
        )

    if type(evidence) is not tuple:
        raise ValueError(
            "Verification inventory must be immutable."
        )

    aggregate = aggregate_verification_evidence_digest(
        evidence
    )

    evidence = tuple(
        replace(item)
        for item in evidence
    )

    if not hmac.compare_digest(
        aggregate,
        approval.evidence_digest,
    ):
        raise PermissionError(
            "Approval aggregate evidence digest mismatch."
        )

    if type(evidence_artifacts) is not dict:
        raise ValueError("Invalid evidence artifact mapping.")

    artifacts = dict(evidence_artifacts)

    if set(artifacts) != {
        item.verification_id
        for item in evidence
    }:
        raise PermissionError(
            "Approval evidence artifact inventory mismatch."
        )

    if any(
        type(content) is not bytes
        for content in artifacts.values()
    ):
        raise ValueError("Evidence artifacts must be immutable bytes.")

    if type(conflicting_principal_ids) is not frozenset:
        raise ValueError("Invalid conflict identity context.")

    for identity in conflicting_principal_ids:

        _text(
            identity,
            "conflicting_principal_id",
            identifier=True,
        )

    conflicts = (
        policy.conflicting_principal_ids
        | conflicting_principal_ids
    )

    participating_verifier_ids = frozenset(
        item.verifier_id
        for item in evidence
    )

    credential = approval_registry.authorize_decision(
        record,
        approval,
        policy=policy,
        verification_registry=verification_registry,
        participating_verifier_ids=participating_verifier_ids,
        conflicting_principal_ids=conflicts,
        assessment_time=assessment_time,
    )

    try:

        public_key = Ed25519PublicKey.from_public_bytes(
            credential.public_key
        )

        public_key.verify(
            _signature(approval.authorization_proof),
            canonical_approval_payload(approval),
        )

    except (InvalidSignature, ValueError) as exc:
        raise PermissionError(
            "Ed25519 approval authentication failed."
        ) from exc

    for item in evidence:

        validate_evidence_generation(
            verification_record,
            item,
            context,
            expected_verification_run_id=run_id,
            expected_configuration_digest=(
                policy.configuration_digest
            ),
        )

        if item.verified_at > record.updated_at:
            raise PermissionError(
                "Evidence was issued after the verification interval."
            )

        if not (
            item.verified_at
            <= approval.approved_at
            < item.expires_at
        ):
            raise PermissionError(
                "Evidence was not valid at approval issuance."
            )

        if approval.expires_at > item.expires_at:
            raise PermissionError(
                "Approval outlives its verification evidence."
            )

        authenticate_verification_evidence(
            verification_registry,
            verification_record,
            item,
            artifacts[item.verification_id],
            conflicting_principal_ids=conflicts,
            assessment_time=assessment_time,
        )

    if approval.expires_at > credential.expires_at:
        raise PermissionError(
            "Approval outlives its authorization credential."
        )

    return approval
