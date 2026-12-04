"""Domain-separated Ed25519 authentication for VYURAX ACRR.

Authentication verifies signed evidence metadata and the supplied
evidence bytes. It does not establish the correctness of a verifier's
security assessment or authorize component reintegration.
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

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    TrustVerificationResult,
)


ATTESTATION_DOMAIN = b"VYURAX:ACRR:VERIFICATION:EVIDENCE:V1\x00"

_MAX_GENERATION = (1 << 63) - 1


def _canonical_text(value, name, *, identifier=False):
    if type(value) is not str or "\x00" in value:
        raise ValueError(f"Invalid attestation field: {name}.")

    if identifier and (
        not value or value != value.strip()
    ):
        raise ValueError(f"Invalid attestation identifier: {name}.")

    try:
        value.encode("utf-8")

    except UnicodeEncodeError as exc:
        raise ValueError(
            f"Invalid UTF-8 attestation field: {name}."
        ) from exc

    return value


def _canonical_digest(value, name):
    if (
        type(value) is not str
        or len(value) != 64
        or any(
            character not in "0123456789abcdef"
            for character in value
        )
    ):
        raise ValueError(
            f"Invalid SHA-256 attestation field: {name}."
        )

    return value


def _canonical_generation(value, name):
    if (
        type(value) is not int
        or not 0 <= value <= _MAX_GENERATION
    ):
        raise ValueError(
            f"Invalid generation attestation field: {name}."
        )

    return value


def _canonical_timestamp(value, name):
    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError(
            f"Invalid UTC attestation field: {name}."
        )

    return value.isoformat(timespec="microseconds")


def canonical_attestation_payload(
    evidence: TrustVerificationResult,
) -> bytes:
    """Serialize every evidence field except the signature itself.

    The protocol uses a fixed domain, exact field names, UTF-8,
    sorted JSON keys and canonical UTC timestamp representations.
    """

    if type(evidence) is not TrustVerificationResult:
        raise ValueError("Invalid verification evidence.")

    evidence = replace(evidence)

    payload = {}

    for name in (
        "verification_id",
        "verification_run_id",
        "remediation_id",
        "component_id",
        "active_component_id",
        "verifier_id",
        "attestation_key_id",
        "policy_version",
    ):
        payload[name] = _canonical_text(
            getattr(evidence, name),
            name,
            identifier=True,
        )

    for name in (
        "component_generation",
        "active_component_generation",
        "strategy_generation",
    ):
        payload[name] = _canonical_generation(
            getattr(evidence, name),
            name,
        )

    for name in (
        "configuration_digest",
        "evidence_digest",
    ):
        payload[name] = _canonical_digest(
            getattr(evidence, name),
            name,
        )

    payload["verification_type"] = (
        evidence.verification_type.value
    )

    payload["result"] = evidence.result.value

    payload["verified_at"] = _canonical_timestamp(
        evidence.verified_at,
        "verified_at",
    )

    payload["expires_at"] = _canonical_timestamp(
        evidence.expires_at,
        "expires_at",
    )

    payload["details"] = _canonical_text(
        evidence.details,
        "details",
    )

    return ATTESTATION_DOMAIN + json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _decode_signature(value):
    if (
        type(value) is not str
        or len(value) != 128
        or any(
            character not in "0123456789abcdef"
            for character in value
        )
    ):
        raise PermissionError(
            "Malformed Ed25519 attestation signature."
        )

    return bytes.fromhex(value)


def authenticate_verification_evidence(
    registry: VerificationAuthorityRegistry,
    record: RemediationRecord,
    evidence: TrustVerificationResult,
    evidence_bytes: bytes,
    *,
    conflicting_principal_ids: frozenset[str],
    assessment_time: datetime,
) -> TrustVerificationResult:
    """Authenticate an authorized verifier's evidence submission.

    Registry provenance, current durable lifecycle state, trusted
    conflict information, policy and assessment time remain the
    responsibility of the operational caller.

    No database mutation or trust restoration is performed.
    """

    if type(registry) is not VerificationAuthorityRegistry:
        raise ValueError("Invalid verification authority registry.")

    if type(record) is not RemediationRecord:
        raise ValueError("Invalid remediation snapshot.")

    if type(evidence) is not TrustVerificationResult:
        raise ValueError("Invalid verification evidence.")

    if type(evidence_bytes) is not bytes:
        raise ValueError("Evidence must be immutable bytes.")

    registry = replace(registry)
    record = replace(record)
    evidence = replace(evidence)

    credential = registry.authorize_evidence(
        record,
        evidence,
        conflicting_principal_ids=conflicting_principal_ids,
        assessment_time=assessment_time,
    )

    payload = canonical_attestation_payload(evidence)

    signature = _decode_signature(
        evidence.attestation
    )

    try:
        public_key = Ed25519PublicKey.from_public_bytes(
            credential.public_key
        )

        public_key.verify(signature, payload)

    except (InvalidSignature, ValueError) as exc:
        raise PermissionError(
            "Ed25519 attestation authentication failed."
        ) from exc

    actual_digest = hashlib.sha256(
        evidence_bytes
    ).hexdigest()

    if not hmac.compare_digest(
        actual_digest,
        evidence.evidence_digest,
    ):
        raise PermissionError(
            "Verification evidence digest mismatch."
        )

    return evidence
