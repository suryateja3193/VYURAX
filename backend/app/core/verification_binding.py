"""ACRR authenticated evidence binding and persistence.

Trusted policy and identity configuration must originate from
an administrative trust boundary independent of evidence input.

These interfaces do not provision that administrative authority,
restore component trust, or authorize reintegration.
"""

import hashlib
import json
import sqlite3

from dataclasses import dataclass, replace
from datetime import datetime, timezone

from backend.app.core.event_store import EventStore

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
)

from backend.app.core.verification_attestation import (
    authenticate_verification_evidence,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
    TrustVerificationResult,
)


_RUN_DOMAIN = b"VYURAX:ACRR:VERIFICATION:RUN:V1\x00"

_MAX_SEQUENCE = (1 << 63) - 1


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


def _digest(value, name):
    if (
        type(value) is not str
        or len(value) != 64
        or any(
            character not in "0123456789abcdef"
            for character in value
        )
    ):
        raise ValueError(f"Invalid {name}.")


def _sequence(value):
    if (
        type(value) is not int
        or not 1 <= value <= _MAX_SEQUENCE
    ):
        raise ValueError("Invalid lifecycle sequence.")


def _timestamp(value):
    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError("Invalid canonical UTC timestamp.")

    return value.isoformat(timespec="microseconds")


def _canonical_json(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True, slots=True)
class VerificationPolicyBinding:
    """Trusted configuration snapshot scoped to one component.

    Construction alone does not establish administrative
    provenance, freshness, or durable policy authority.
    """

    deployment_id: str
    policy_version: str
    component_id: str
    configuration_digest: str
    conflicting_principal_ids: frozenset[str]

    def __post_init__(self):

        for name in (
            "deployment_id",
            "policy_version",
            "component_id",
        ):
            _identifier(getattr(self, name), name)

        _digest(
            self.configuration_digest,
            "configuration_digest",
        )

        if type(self.conflicting_principal_ids) is not frozenset:
            raise ValueError(
                "Conflict identities must be immutable."
            )

        for identity in self.conflicting_principal_ids:
            _identifier(
                identity,
                "conflicting_principal_id",
            )


def derive_verification_run_id(
    policy: VerificationPolicyBinding,
    record: RemediationRecord,
    context: TrustGenerationContext,
    *,
    lifecycle_sequence: int,
) -> str:
    """Derive a deterministic run identifier for a lifecycle interval.

    The supplied policy must come from a trusted configuration source.

    One policy/context combination produces one run identifier for
    each lifecycle sequence. This is not a durable run registry.
    """

    if type(policy) is not VerificationPolicyBinding:
        raise ValueError("Invalid verification policy binding.")

    if type(record) is not RemediationRecord:
        raise ValueError("Invalid remediation record.")

    if type(context) is not TrustGenerationContext:
        raise ValueError("Invalid trust generation context.")

    policy = replace(policy)
    record = replace(record)
    context = replace(context)

    _sequence(lifecycle_sequence)

    if record.state is not RemediationState.VERIFYING:
        raise PermissionError("Remediation is not VERIFYING.")

    validate_remediation_generation(
        record,
        context,
    )

    require_operational_generation_capacity(context)

    if policy.component_id != record.component_id:
        raise PermissionError("Policy component scope mismatch.")

    if (
        policy.policy_version != record.policy_version
        or policy.policy_version != context.policy_version
    ):
        raise PermissionError("Policy version mismatch.")

    payload = {
        "deployment_id": policy.deployment_id,
        "policy_version": policy.policy_version,
        "configuration_digest": policy.configuration_digest,
        "conflicting_principal_ids": sorted(
            policy.conflicting_principal_ids
        ),
        "remediation_id": record.remediation_id,
        "recovery_id": record.recovery_id,
        "component_id": record.component_id,
        "active_component_id": record.active_component_id,
        "formation": record.formation,
        "layer_id": record.layer_id,
        "function": record.function,
        "component_generation": record.component_generation,
        "active_component_generation": (
            record.active_component_generation
        ),
        "strategy_generation": record.strategy_generation,
        "active_strategy_id": context.active_strategy_id,
        "strategy_configuration_digest": (
            context.strategy_configuration_digest
        ),
        "lifecycle_sequence": lifecycle_sequence,
        "lifecycle_state": record.state.value,
        "lifecycle_updated_at": _timestamp(record.updated_at),
        "remediation_created_at": _timestamp(record.created_at),
    }

    return hashlib.sha256(
        _RUN_DOMAIN + _canonical_json(payload)
    ).hexdigest()


def _validate_transaction(connection):
    if not isinstance(connection, sqlite3.Connection):
        raise ValueError("A SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError("An active transaction is required.")

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Foreign-key enforcement is required."
        )


def _resolve_current_binding(
    store,
    connection,
    record,
    context,
    policy,
    lifecycle_sequence,
):
    if type(store) is not EventStore:
        raise ValueError("Invalid EventStore.")

    _validate_transaction(connection)

    run_id = derive_verification_run_id(
        policy,
        record,
        context,
        lifecycle_sequence=lifecycle_sequence,
    )

    current, history = store._read_validated_remediation(
        connection,
        record.remediation_id,
    )

    if current is None or current != record:
        raise PermissionError(
            "Current durable remediation differs from expectation."
        )

    if len(history) != lifecycle_sequence:
        raise PermissionError(
            "Current lifecycle sequence differs from expectation."
        )

    return run_id


def persist_authenticated_verification_evidence(
    store: EventStore,
    connection: sqlite3.Connection,
    *,
    registry: VerificationAuthorityRegistry,
    policy: VerificationPolicyBinding,
    record: RemediationRecord,
    context: TrustGenerationContext,
    lifecycle_sequence: int,
    evidence: TrustVerificationResult,
    evidence_bytes: bytes,
) -> TrustVerificationResult:
    """Authenticate and persist evidence in a caller-owned transaction.

    The caller must establish BEGIN IMMEDIATE and supply current,
    independently trusted policy and registry snapshots.

    The function does not commit the caller's transaction.
    """

    if type(registry) is not VerificationAuthorityRegistry:
        raise ValueError("Invalid authority registry.")

    if type(policy) is not VerificationPolicyBinding:
        raise ValueError("Invalid policy binding.")

    if type(record) is not RemediationRecord:
        raise ValueError("Invalid remediation record.")

    if type(context) is not TrustGenerationContext:
        raise ValueError("Invalid trust context.")

    if type(evidence) is not TrustVerificationResult:
        raise ValueError("Invalid verification evidence.")

    if type(evidence_bytes) is not bytes:
        raise ValueError("Evidence must be immutable bytes.")

    registry = replace(registry)
    policy = replace(policy)
    record = replace(record)
    context = replace(context)
    evidence = replace(evidence)

    run_id = _resolve_current_binding(
        store,
        connection,
        record,
        context,
        policy,
        lifecycle_sequence,
    )

    if evidence.verification_run_id != run_id:
        raise PermissionError("Verification-run binding mismatch.")

    if (
        evidence.configuration_digest
        != policy.configuration_digest
    ):
        raise PermissionError(
            "Trusted configuration digest mismatch."
        )

    authenticated = authenticate_verification_evidence(
        registry,
        record,
        evidence,
        evidence_bytes,
        conflicting_principal_ids=(
            policy.conflicting_principal_ids
        ),
        assessment_time=datetime.now(timezone.utc),
    )

    connection.execute(
        "SAVEPOINT acrr_authenticated_evidence"
    )

    try:
        persisted = store._persist_verification_evidence(
            connection,
            expected_record=record,
            expected_sequence=lifecycle_sequence,
            evidence=authenticated,
            context=context,
            expected_verification_run_id=run_id,
            expected_configuration_digest=(
                policy.configuration_digest
            ),
        )

        current_run_id = _resolve_current_binding(
            store,
            connection,
            record,
            context,
            policy,
            lifecycle_sequence,
        )

        if current_run_id != run_id:
            raise PermissionError(
                "Verification binding changed during persistence."
            )

        authenticate_verification_evidence(
            registry,
            record,
            persisted,
            evidence_bytes,
            conflicting_principal_ids=(
                policy.conflicting_principal_ids
            ),
            assessment_time=datetime.now(timezone.utc),
        )

        connection.execute(
            "RELEASE SAVEPOINT acrr_authenticated_evidence"
        )

    except BaseException:
        connection.execute(
            "ROLLBACK TO SAVEPOINT acrr_authenticated_evidence"
        )

        connection.execute(
            "RELEASE SAVEPOINT acrr_authenticated_evidence"
        )

        raise

    return persisted


def validate_authenticated_verification_run(
    store: EventStore,
    connection: sqlite3.Connection,
    *,
    registry: VerificationAuthorityRegistry,
    policy: VerificationPolicyBinding,
    record: RemediationRecord,
    context: TrustGenerationContext,
    lifecycle_sequence: int,
    evidence_artifacts: dict[str, bytes],
) -> tuple[TrustVerificationResult, ...]:
    """Reauthenticate every category in a complete durable run.

    No database mutation or reintegration authorization is performed.
    The caller must obtain trusted policy and registry snapshots.
    """

    if type(registry) is not VerificationAuthorityRegistry:
        raise ValueError("Invalid authority registry.")

    if type(evidence_artifacts) is not dict:
        raise ValueError("Invalid evidence artifact mapping.")

    registry = replace(registry)

    artifacts = dict(evidence_artifacts)

    for identity, content in artifacts.items():
        _identifier(identity, "verification_id")

        if type(content) is not bytes:
            raise ValueError("Evidence must be immutable bytes.")

    run_id = _resolve_current_binding(
        store,
        connection,
        record,
        context,
        policy,
        lifecycle_sequence,
    )

    results = store._validate_complete_verification_run(
        connection,
        expected_record=record,
        expected_sequence=lifecycle_sequence,
        context=context,
        expected_verification_run_id=run_id,
        expected_configuration_digest=(
            policy.configuration_digest
        ),
    )

    expected_ids = {
        item.verification_id
        for item in results
    }

    if set(artifacts) != expected_ids:
        raise PermissionError(
            "Evidence artifact inventory mismatch."
        )

    for evidence in results:
        authenticate_verification_evidence(
            registry,
            record,
            evidence,
            artifacts[evidence.verification_id],
            conflicting_principal_ids=(
                policy.conflicting_principal_ids
            ),
            assessment_time=datetime.now(timezone.utc),
        )

    final_results = store._validate_complete_verification_run(
        connection,
        expected_record=record,
        expected_sequence=lifecycle_sequence,
        context=context,
        expected_verification_run_id=run_id,
        expected_configuration_digest=(
            policy.configuration_digest
        ),
    )

    if final_results != results:
        raise PermissionError(
            "Verification evidence changed during authentication."
        )

    final_time = datetime.now(timezone.utc)

    for evidence in final_results:
        authenticate_verification_evidence(
            registry,
            record,
            evidence,
            artifacts[evidence.verification_id],
            conflicting_principal_ids=(
                policy.conflicting_principal_ids
            ),
            assessment_time=final_time,
        )

    return final_results
