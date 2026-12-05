"""Authenticated laboratory assessments for VYURAX ACRR.

Laboratory signatures use a dedicated domain and are not
operational TrustVerificationResult attestations.

Registry provenance, independently acquired measurements, trusted
policy provisioning, authenticated reconciliation actors and correct
caller transaction ownership remain external responsibilities.

This module never persists operational verification evidence,
advances the successful lifecycle, releases ownership or restores
component trust.
"""

import hashlib
import json
import sqlite3

from dataclasses import dataclass, replace
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from backend.app.core.assessment_policy import (
    LaboratoryAssessmentContext,
    LaboratoryAssessmentScope,
    validate_assessment_context,
)

from backend.app.core.assessment_execution import (
    LaboratoryAssessmentObservation,
    LaboratoryAssessmentResult,
    validate_laboratory_assessment_result,
)

from backend.app.core.event_store import EventStore

from backend.app.core.operation_ownership import (
    require_operation_claims,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
    VerificationOutcome,
    VerificationType,
)


ATTESTATION_DOMAIN = (
    b"VYURAX:LAB:ASSESSMENT:ATTESTATION:V1\x00"
)

RUN_DOMAIN = (
    b"VYURAX:LAB:ASSESSMENT:COMPLETE-RUN:V1\x00"
)


def _identifier(value, name):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
        or len(value) > 256
    ):
        raise ValueError(
            f"Invalid canonical identifier: {name}."
        )

    try:
        value.encode("utf-8")

    except UnicodeEncodeError as exc:

        raise ValueError(
            f"Invalid UTF-8 identifier: {name}."
        ) from exc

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
        raise ValueError(
            f"Invalid SHA-256 digest: {name}."
        )

    return value


def _timestamp(value):

    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError(
            "Exact UTC datetime required."
        )

    return value.isoformat(
        timespec="microseconds"
    )


def _canonical_json(value):

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True, slots=True)
class LaboratoryAssessmentAttestation:

    result_id: str
    key_id: str

    signed_at: datetime

    signature: bytes

    def __post_init__(self):

        _digest(
            self.result_id,
            "result_id",
        )

        _identifier(
            self.key_id,
            "key_id",
        )

        _timestamp(self.signed_at)

        if (
            type(self.signature) is not bytes
            or len(self.signature) != 64
        ):
            raise ValueError(
                "Exact Ed25519 signature bytes required."
            )


def canonical_laboratory_attestation_payload(
    result,
    *,
    key_id,
    signed_at,
):
    """Return a laboratory-only canonical signing payload."""

    if type(result) is not LaboratoryAssessmentResult:
        raise ValueError(
            "Expected laboratory assessment result."
        )

    result = replace(result)

    _identifier(key_id, "key_id")
    _timestamp(signed_at)

    if not (
        result.evaluated_at
        <= signed_at
        < result.expires_at
    ):
        raise PermissionError(
            "Attestation outside result validity."
        )

    return ATTESTATION_DOMAIN + _canonical_json({
        "classification": "LABORATORY_ONLY",
        "result_id": result.result_id,
        "assessment_id": result.assessment_id,
        "scope_id": result.scope_id,
        "policy_digest": result.policy_digest,
        "observation_id": result.observation_id,
        "reference_digest": result.reference_digest,
        "resource_id": result.resource_id,
        "verifier_id": result.verifier_id,
        "principal_id": result.principal_id,
        "category": result.category.value,
        "outcome": result.outcome.value,
        "key_id": key_id,
        "signed_at": _timestamp(signed_at),
        "expires_at": _timestamp(result.expires_at),
    })


@dataclass(frozen=True, slots=True)
class LaboratoryAssessmentSubmission:

    scope: LaboratoryAssessmentScope
    observation: LaboratoryAssessmentObservation
    result: LaboratoryAssessmentResult
    attestation: LaboratoryAssessmentAttestation

    def __post_init__(self):

        for name, expected in (
            ("scope", LaboratoryAssessmentScope),
            ("observation", LaboratoryAssessmentObservation),
            ("result", LaboratoryAssessmentResult),
            ("attestation", LaboratoryAssessmentAttestation),
        ):

            value = getattr(self, name)

            if type(value) is not expected:

                raise ValueError(
                    f"Invalid laboratory submission: {name}."
                )

            object.__setattr__(
                self,
                name,
                replace(value),
            )

        if (
            self.result.scope_id != self.scope.scope_id
            or self.result.observation_id
            != self.observation.observation_id
            or self.attestation.result_id
            != self.result.result_id
        ):
            raise PermissionError(
                "Laboratory submission identity mismatch."
            )


def authenticate_laboratory_assessment(
    submission,
    assessment,
    *,
    registry,
    policy,
    record,
    context,
    remediation_plan,
    remediation_observation,
    lifecycle_sequence,
    assessment_time,
):
    """Authenticate and recompute one laboratory assessment.

    A successful return authenticates the supplied laboratory claim.
    It does not prove that synthetic measurements reflect real security.
    """

    if type(submission) is not LaboratoryAssessmentSubmission:
        raise ValueError(
            "Expected laboratory assessment submission."
        )

    if type(registry) is not VerificationAuthorityRegistry:
        raise ValueError(
            "Expected existing verification authority registry."
        )

    if type(assessment) is not LaboratoryAssessmentContext:
        raise ValueError(
            "Expected laboratory assessment context."
        )

    submission = replace(submission)
    registry = replace(registry)
    assessment = replace(assessment)

    _timestamp(assessment_time)

    result = submission.result
    attestation = submission.attestation

    verifier = next(
        (
            item
            for item in registry.verifiers
            if item.verifier_id == result.verifier_id
        ),
        None,
    )

    credential = next(
        (
            item
            for item in registry.credentials
            if item.key_id == attestation.key_id
        ),
        None,
    )

    if verifier is None or credential is None:
        raise PermissionError(
            "Unprovisioned laboratory verifier or credential."
        )

    if credential.verifier_id != verifier.verifier_id:
        raise PermissionError(
            "Credential belongs to a different verifier."
        )

    if verifier.principal_id != result.principal_id:
        raise PermissionError(
            "Verifier principal binding mismatch."
        )

    if not (
        credential.valid_from
        <= submission.scope.authorized_at
        <= submission.observation.observed_at
        <= result.evaluated_at
        <= attestation.signed_at
        <= assessment_time
        < result.expires_at
    ):
        raise PermissionError(
            "Laboratory assessment chronology mismatch."
        )

    if assessment_time >= credential.expires_at:
        raise PermissionError(
            "Verifier credential expired."
        )

    if (
        credential.revoked_at is not None
        and credential.revoked_at <= assessment_time
    ):
        raise PermissionError(
            "Verifier credential revoked."
        )

    validated = validate_laboratory_assessment_result(
        result,
        assessment,
        submission.scope,
        submission.observation,
        policy=policy,
        record=record,
        context=context,
        remediation_plan=remediation_plan,
        remediation_observation=remediation_observation,
        verifier=verifier,
        lifecycle_sequence=lifecycle_sequence,
        assessment_time=assessment_time,
    )

    payload = canonical_laboratory_attestation_payload(
        validated,
        key_id=attestation.key_id,
        signed_at=attestation.signed_at,
    )

    try:

        Ed25519PublicKey.from_public_bytes(
            credential.public_key
        ).verify(
            attestation.signature,
            payload,
        )

    except (InvalidSignature, ValueError) as exc:

        raise PermissionError(
            "Invalid laboratory assessment signature."
        ) from exc

    return validated


@dataclass(frozen=True, slots=True)
class LaboratoryCompleteAssessmentRun:

    assessment_id: str
    policy_digest: str

    result_ids: tuple[str, ...]

    validated_at: datetime
    expires_at: datetime

    def __post_init__(self):

        _digest(
            self.assessment_id,
            "assessment_id",
        )

        _digest(
            self.policy_digest,
            "policy_digest",
        )

        if (
            type(self.result_ids) is not tuple
            or len(self.result_ids) != len(VerificationType)
        ):
            raise ValueError(
                "Complete immutable result inventory required."
            )

        for identity in self.result_ids:

            _digest(
                identity,
                "result_id",
            )

        if len(set(self.result_ids)) != len(VerificationType):

            raise ValueError(
                "Duplicate laboratory result identity."
            )

        object.__setattr__(
            self,
            "result_ids",
            tuple(sorted(self.result_ids)),
        )

        _timestamp(self.validated_at)
        _timestamp(self.expires_at)

        if self.validated_at >= self.expires_at:
            raise ValueError(
                "Complete laboratory run expired."
            )

    @property
    def run_id(self):

        return hashlib.sha256(
            RUN_DOMAIN + _canonical_json({
                "classification": "LABORATORY_ONLY",
                "assessment_id": self.assessment_id,
                "policy_digest": self.policy_digest,
                "result_ids": self.result_ids,
                "validated_at": _timestamp(
                    self.validated_at
                ),
                "expires_at": _timestamp(
                    self.expires_at
                ),
            })
        ).hexdigest()


def validate_complete_laboratory_assessment(
    submissions,
    assessment,
    **arguments,
):
    """Require one authenticated PASSED result for each category."""

    if type(assessment) is not LaboratoryAssessmentContext:
        raise ValueError(
            "Expected laboratory assessment context."
        )

    if (
        type(submissions) is not tuple
        or len(submissions) != len(VerificationType)
    ):
        raise PermissionError(
            "Complete six-category submission inventory required."
        )

    assessment = replace(assessment)

    results = {}

    for submission in submissions:

        result = authenticate_laboratory_assessment(
            submission,
            assessment,
            **arguments,
        )

        if result.category in results:

            raise PermissionError(
                "Duplicate assessment category."
            )

        if result.outcome is not VerificationOutcome.PASSED:

            raise PermissionError(
                "All laboratory assessment categories must pass."
            )

        results[result.category] = result

    if set(results) != set(VerificationType):

        raise PermissionError(
            "Incomplete laboratory assessment categories."
        )

    return LaboratoryCompleteAssessmentRun(
        assessment_id=assessment.assessment_id,
        policy_digest=assessment.policy_digest,
        result_ids=tuple(
            result.result_id
            for result in results.values()
        ),
        validated_at=arguments["assessment_time"],
        expires_at=min(
            result.expires_at
            for result in results.values()
        ),
    )


def _current_durable_record(
    store,
    connection,
    record,
    lifecycle_sequence,
):

    if type(store) is not EventStore:
        raise ValueError(
            "Expected EventStore."
        )

    if not isinstance(connection, sqlite3.Connection):
        raise ValueError(
            "Expected SQLite connection."
        )

    if not connection.in_transaction:
        raise RuntimeError(
            "Active caller transaction required."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Foreign-key enforcement required."
        )

    if type(record) is not RemediationRecord:
        raise ValueError(
            "Expected remediation record."
        )

    if (
        type(lifecycle_sequence) is not int
        or not 1 <= lifecycle_sequence <= (1 << 63) - 1
    ):
        raise ValueError(
            "Invalid lifecycle sequence."
        )

    current, history = (
        store._read_validated_remediation(
            connection,
            record.remediation_id,
        )
    )

    if (
        current != replace(record)
        or len(history) != lifecycle_sequence
    ):
        raise PermissionError(
            "Stale durable remediation snapshot."
        )

    require_operation_claims(
        connection,
        "ACRR",
        current.remediation_id,
    )

    return current, history


def validate_durable_laboratory_assessment(
    store,
    connection,
    assessment,
    *,
    policy,
    record,
    context,
    remediation_plan,
    remediation_observation,
    lifecycle_sequence,
    assessment_time,
):
    """Validate the exact current laboratory lifecycle interval.

    Caller must establish the correct EventStore connection and
    BEGIN IMMEDIATE boundary. This function is read-only.
    """

    current, history = _current_durable_record(
        store,
        connection,
        record,
        lifecycle_sequence,
    )

    if (
        current.state is not RemediationState.VERIFYING
        or lifecycle_sequence != 5
    ):
        raise PermissionError(
            "Initial laboratory VERIFYING interval required."
        )

    if type(context) is not TrustGenerationContext:
        raise ValueError(
            "Expected generation context."
        )

    context = replace(context)

    validate_remediation_generation(
        current,
        context,
    )

    require_operational_generation_capacity(
        context
    )

    store._validate_acrr_preparation_baseline(
        connection,
        current,
        context,
    )

    expected_states = (
        "PREPARED",
        "QUARANTINED",
        "EVIDENCE_PRESERVED",
        "REMEDIATING",
        "VERIFYING",
    )

    if tuple(
        item["new_state"]
        for item in history
    ) != expected_states:

        raise PermissionError(
            "Unexpected laboratory lifecycle history."
        )

    validated = validate_assessment_context(
        assessment,
        policy,
        current,
        context,
        remediation_plan,
        remediation_observation,
        lifecycle_sequence=lifecycle_sequence,
        assessment_time=assessment_time,
    )

    preserved_at = datetime.fromisoformat(
        history[2]["created_at"]
    )

    verifying_at = datetime.fromisoformat(
        history[4]["created_at"]
    )

    if remediation_plan.prepared_at != preserved_at:

        raise PermissionError(
            "Remediation plan outside durable preservation interval."
        )

    if not (
        preserved_at
        <= remediation_observation.observed_at
        <= verifying_at
    ):
        raise PermissionError(
            "Remediation observation outside durable interval."
        )

    return validated


def validate_durable_complete_laboratory_run(
    store,
    connection,
    submissions,
    assessment,
    *,
    registry,
    **arguments,
):
    """Authenticate all categories against current durable context.

    No operational evidence or successful lifecycle transition is
    persisted. The returned run is process-local laboratory data.
    """

    validated = validate_durable_laboratory_assessment(
        store,
        connection,
        assessment,
        **arguments,
    )

    run = validate_complete_laboratory_assessment(
        submissions,
        validated,
        registry=registry,
        **arguments,
    )

    validate_durable_laboratory_assessment(
        store,
        connection,
        validated,
        **arguments,
    )

    return run


def authorize_operational_verification(value):

    if type(value) not in (
        LaboratoryAssessmentSubmission,
        LaboratoryCompleteAssessmentRun,
        LaboratoryAssessmentResult,
    ):
        raise ValueError(
            "Expected laboratory verification artifact."
        )

    replace(value)

    raise PermissionError(
        "Laboratory verification cannot authorize operational progression."
    )


def reconcile_uncertain_verification(
    store,
    connection,
    *,
    record,
    lifecycle_sequence,
    actor_id,
    reason,
):
    """Persist verification uncertainty while retaining ownership.

    Actor authentication and authorization, commit and rollback
    remain the caller's responsibility.
    """

    _identifier(actor_id, "actor_id")

    if (
        type(reason) is not str
        or not reason.strip()
        or "\x00" in reason
        or len(reason) > 2048
    ):
        raise ValueError(
            "Invalid verification uncertainty reason."
        )

    reason.encode("utf-8")

    current, _ = _current_durable_record(
        store,
        connection,
        record,
        lifecycle_sequence,
    )

    if current.state not in (
        RemediationState.VERIFYING,
        RemediationState.REQUIRES_RECONCILIATION,
    ):
        raise PermissionError(
            "State outside verification reconciliation scope."
        )

    return store._persist_remediation_reconciliation(
        connection,
        expected_record=current,
        expected_sequence=lifecycle_sequence,
        actor_id=actor_id,
        reason="Verification uncertainty: " + reason,
    )
