"""Transactional ACRR approval management.

These interfaces operate within caller-owned BEGIN IMMEDIATE
transactions. Callers must supply trusted administrative registry,
policy, configuration, execution-authority and conflict snapshots.

No method executes reintegration, changes component trust, releases
operation ownership or commits the caller's transaction.
"""

import sqlite3
import uuid

from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import datetime, timezone

from backend.app.core.approval_attestation import (
    aggregate_verification_evidence_digest,
    authenticate_reintegration_approval,
    canonical_approval_payload,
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

from backend.app.core.verification_binding import (
    derive_verification_run_id,
    validate_authenticated_verification_run,
)

from backend.app.models.acrr_models import (
    ApprovalDecision,
    ReintegrationApproval,
    RemediationRecord,
    RemediationState,
    validate_remediation_transition,
)


MAX_SEQUENCE = (1 << 63) - 1


def _identifier(value):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
    ):
        raise ValueError("Invalid canonical identifier.")

    value.encode("utf-8")

    return value


def _utc(value):

    if type(value) is not str:
        raise ValueError("Invalid persisted timestamp.")

    timestamp = datetime.fromisoformat(value)

    if (
        timestamp.tzinfo is None
        or timestamp.utcoffset()
        != timezone.utc.utcoffset(timestamp)
    ):
        raise ValueError("Expected UTC timestamp.")

    return timestamp.astimezone(timezone.utc)


def _transaction(store, connection):

    if type(store) is not EventStore:
        raise ValueError("Expected EventStore.")

    if not isinstance(connection, sqlite3.Connection):
        raise ValueError("Expected SQLite connection.")

    if not connection.in_transaction:
        raise RuntimeError("Active caller transaction required.")

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError("Foreign-key enforcement required.")


@contextmanager
def _atomic(connection):

    name = "acrr_approval_" + uuid.uuid4().hex

    connection.execute(f"SAVEPOINT {name}")

    try:

        yield

        connection.execute(f"RELEASE SAVEPOINT {name}")

    except BaseException:

        connection.execute(
            f"ROLLBACK TO SAVEPOINT {name}"
        )

        connection.execute(
            f"RELEASE SAVEPOINT {name}"
        )

        raise


def _snapshot(connection, tables):

    return {
        table: tuple(sorted(
            (
                tuple(row)
                for row in connection.execute(
                    f"SELECT * FROM {table}"
                )
            ),
            key=repr,
        ))
        for table in tables
    }


PROTECTED_TABLES = (
    "security_components",
    "recovery_journal",
    "component_operation_claims",
    "defensive_strategy_revisions",
    "remediation_verification_evidence",
)


def _assert_snapshot(connection, before):

    if _snapshot(connection, tuple(before)) != before:
        raise RuntimeError(
            "Protected database state changed."
        )


def _current(
    store,
    connection,
    record,
    sequence,
    context,
):

    _transaction(store, connection)

    if type(record) is not RemediationRecord:
        raise ValueError("Expected remediation record.")

    if type(context) is not TrustGenerationContext:
        raise ValueError("Expected trust generation context.")

    if (
        type(sequence) is not int
        or not 1 <= sequence <= MAX_SEQUENCE
    ):
        raise ValueError("Invalid lifecycle sequence.")

    current, history = store._read_validated_remediation(
        connection,
        record.remediation_id,
    )

    if current != record or len(history) != sequence:
        raise PermissionError(
            "Stale durable remediation snapshot."
        )

    validate_remediation_generation(
        current, context
    )

    require_operational_generation_capacity(
        context
    )

    require_operation_claims(
        connection,
        "ACRR",
        current.remediation_id,
    )

    store._validate_acrr_preparation_baseline(
        connection,
        current,
        context,
    )

    return current, history


def _transition(
    store,
    connection,
    record,
    history,
    context,
    target,
    actor_id,
    reason,
    timestamp,
):

    _identifier(actor_id)

    if (
        type(reason) is not str
        or not reason.strip()
        or "\x00" in reason
    ):
        raise ValueError("Invalid lifecycle reason.")

    reason.encode("utf-8")

    allowed = {
        RemediationState.VERIFYING:
            RemediationState.AWAITING_APPROVAL,

        RemediationState.AWAITING_APPROVAL:
            RemediationState.REINTEGRATING,
    }

    if allowed.get(record.state) is not target:
        raise PermissionError(
            "Transition outside approval scope."
        )

    validate_remediation_transition(
        record.state,
        target,
    )

    if len(history) >= MAX_SEQUENCE:
        raise PermissionError(
            "Lifecycle sequence exhausted."
        )

    if timestamp < record.updated_at:
        raise RuntimeError(
            "Lifecycle clock regression."
        )

    timestamp_text = timestamp.isoformat()

    entry = {
        "remediation_id": record.remediation_id,
        "transition_sequence": len(history) + 1,
        "previous_state": record.state.value,
        "new_state": target.value,
        "reason": reason,
        "actor_id": actor_id,
        "created_at": timestamp_text,
    }

    cursor = connection.execute(
        """
        UPDATE remediation_journal
        SET state = ?, updated_at = ?
        WHERE remediation_id = ?
          AND state = ?
          AND updated_at = ?
        """,
        (
            target.value,
            timestamp_text,
            record.remediation_id,
            record.state.value,
            history[-1]["created_at"],
        ),
    )

    if cursor.rowcount != 1:
        raise RuntimeError(
            "Lifecycle transition write failed."
        )

    columns = ", ".join(entry)
    placeholders = ", ".join("?" for _ in entry)

    cursor = connection.execute(
        f"INSERT INTO remediation_state_history "
        f"({columns}) VALUES ({placeholders})",
        tuple(entry.values()),
    )

    if cursor.rowcount != 1:
        raise RuntimeError(
            "Lifecycle history write failed."
        )

    updated = replace(
        record,
        state=target,
        updated_at=timestamp,
    )

    actual, actual_history = _current(
        store,
        connection,
        updated,
        len(history) + 1,
        context,
    )

    if actual_history != history + (entry,):
        raise RuntimeError(
            "Lifecycle history readback mismatch."
        )

    return actual


def prepare_approval_interval(
    store,
    connection,
    *,
    record,
    context,
    lifecycle_sequence,
    verification_registry,
    policy,
    evidence_artifacts,
    actor_id,
    reason,
):
    """Freeze a complete authenticated verification interval.

    The caller must independently authenticate and authorize
    the actor initiating this lifecycle transition.
    """

    _transaction(store, connection)

    with _atomic(connection):

        current, history = _current(
            store,
            connection,
            record,
            lifecycle_sequence,
            context,
        )

        if current.state is not RemediationState.VERIFYING:
            raise PermissionError(
                "Expected VERIFYING lifecycle."
            )

        before = _snapshot(
            connection,
            PROTECTED_TABLES + ("remediation_approvals",),
        )

        artifacts = dict(evidence_artifacts)

        evidence = validate_authenticated_verification_run(
            store,
            connection,
            registry=verification_registry,
            policy=policy,
            record=current,
            context=context,
            lifecycle_sequence=lifecycle_sequence,
            evidence_artifacts=artifacts,
        )

        aggregate_verification_evidence_digest(
            evidence
        )

        timestamp = datetime.now(timezone.utc)

        if any(
            not item.verified_at <= timestamp < item.expires_at
            for item in evidence
        ):
            raise PermissionError(
                "Evidence expired before approval preparation."
            )

        updated = _transition(
            store,
            connection,
            current,
            history,
            context,
            RemediationState.AWAITING_APPROVAL,
            actor_id,
            reason,
            timestamp,
        )

        _assert_snapshot(connection, before)

        return updated


def read_approval(
    store,
    connection,
    approval_id,
):
    """Read a structurally validated durable approval.

    Historical retrieval does not authenticate a signature or
    establish current authorization eligibility.
    """

    _transaction(store, connection)

    _identifier(approval_id)

    row = connection.execute(
        """
        SELECT * FROM remediation_approvals
        WHERE approval_id = ?
        """,
        (approval_id,),
    ).fetchone()

    if row is None:
        return None

    try:

        values = dict(row)

        values["decision"] = ApprovalDecision(
            values["decision"]
        )

        for name in (
            "approved_at",
            "expires_at",
            "consumed_at",
            "revoked_at",
        ):

            if values[name] is not None:
                values[name] = _utc(values[name])

        approval = ReintegrationApproval(**values)

        canonical_approval_payload(approval)

        _identifier(approval.authorization_proof)

        record, history = (
            store._read_validated_remediation(
                connection,
                approval.remediation_id,
            )
        )

        if record is None:
            raise ValueError("Missing approval parent.")

        for name in (
            "component_id",
            "active_component_id",
            "component_generation",
            "active_component_generation",
            "strategy_generation",
            "policy_version",
        ):

            if getattr(approval, name) != getattr(record, name):
                raise ValueError(
                    "Historical approval binding mismatch."
                )

        if approval.approved_at < record.created_at:
            raise ValueError(
                "Approval predates remediation."
            )

        if approval.consumed_at is not None:

            matching = [
                entry for entry in history
                if entry["previous_state"]
                    == "AWAITING_APPROVAL"
                and entry["new_state"] == "REINTEGRATING"
                and _utc(entry["created_at"])
                    == approval.consumed_at
                and entry["reason"]
                    == "Consumed approval: "
                    + approval.approval_id
            ]

            if len(matching) != 1:
                raise ValueError(
                    "Consumed approval lacks matching history."
                )

        return approval

    except (
        TypeError,
        ValueError,
        KeyError,
        OverflowError,
    ) as exc:

        raise RuntimeError(
            "Invalid durable approval record."
        ) from exc


def _approval_context(
    store,
    connection,
    *,
    record,
    context,
    lifecycle_sequence,
    policy,
    approval,
    approval_registry,
    verification_registry,
    evidence_artifacts,
    conflicting_principal_ids,
    assessment_time,
):

    current, history = _current(
        store,
        connection,
        record,
        lifecycle_sequence,
        context,
    )

    if (
        current.state is not RemediationState.AWAITING_APPROVAL
        or len(history) < 2
        or history[-1]["previous_state"] != "VERIFYING"
        or history[-2]["new_state"] != "VERIFYING"
    ):
        raise PermissionError(
            "Invalid durable approval lifecycle interval."
        )

    verification_record = replace(
        current,
        state=RemediationState.VERIFYING,
        updated_at=_utc(
            history[-2]["created_at"]
        ),
    )

    run_id = derive_verification_run_id(
        policy,
        verification_record,
        context,
        lifecycle_sequence=lifecycle_sequence - 1,
    )

    evidence = (
        store._read_validated_verification_evidence(
            connection,
            current.remediation_id,
            verification_run_id=run_id,
        )
    )

    if type(conflicting_principal_ids) is not frozenset:
        raise ValueError("Invalid conflict context.")

    conflicts = (
        conflicting_principal_ids
        | frozenset(
            entry["actor_id"]
            for entry in history
        )
    )

    authenticated = authenticate_reintegration_approval(
        approval_registry,
        verification_registry,
        record=current,
        verification_record=verification_record,
        verification_sequence=lifecycle_sequence - 1,
        approval_sequence=lifecycle_sequence,
        context=context,
        policy=policy,
        approval=approval,
        evidence=evidence,
        evidence_artifacts=evidence_artifacts,
        conflicting_principal_ids=conflicts,
        assessment_time=assessment_time,
    )

    return authenticated, current, history


def _run_approvals(
    store,
    connection,
    approval,
):

    rows = connection.execute(
        """
        SELECT approval_id
        FROM remediation_approvals
        WHERE remediation_id = ?
          AND verification_run_id = ?
        ORDER BY approval_id
        """,
        (
            approval.remediation_id,
            approval.verification_run_id,
        ),
    ).fetchall()

    return tuple(
        read_approval(
            store,
            connection,
            row["approval_id"],
        )
        for row in rows
    )


def persist_authenticated_approval(
    store,
    connection,
    *,
    approval,
    **binding,
):
    """Persist one authenticated decision per verification run.

    A rejected, expired or revoked decision cannot be replaced
    by another decision in the same verification interval.
    """

    _transaction(store, connection)

    with _atomic(connection):

        timestamp = datetime.now(timezone.utc)

        authenticated, current, history = _approval_context(
            store,
            connection,
            approval=approval,
            assessment_time=timestamp,
            **binding,
        )

        if read_approval(
            store,
            connection,
            authenticated.approval_id,
        ) is not None:
            raise PermissionError(
                "Approval identity already exists."
            )

        if _run_approvals(
            store,
            connection,
            authenticated,
        ):
            raise PermissionError(
                "Verification run already has a decision."
            )

        before = _snapshot(
            connection,
            PROTECTED_TABLES + (
                "remediation_journal",
                "remediation_state_history",
            ),
        )

        values = asdict(authenticated)

        values["decision"] = (
            authenticated.decision.value
        )

        for name in (
            "approved_at",
            "expires_at",
        ):

            values[name] = values[name].isoformat()

        columns = ", ".join(values)

        placeholders = ", ".join(
            "?" for _ in values
        )

        cursor = connection.execute(
            f"INSERT INTO remediation_approvals "
            f"({columns}) VALUES ({placeholders})",
            tuple(values.values()),
        )

        if cursor.rowcount != 1:
            raise RuntimeError(
                "Approval persistence failed."
            )

        persisted = read_approval(
            store,
            connection,
            authenticated.approval_id,
        )

        if persisted != authenticated:
            raise RuntimeError(
                "Approval persistence readback mismatch."
            )

        final_time = datetime.now(timezone.utc)

        if final_time < timestamp:
            raise RuntimeError(
                "Approval transaction clock regression."
            )

        _approval_context(
            store,
            connection,
            approval=persisted,
            assessment_time=final_time,
            **binding,
        )

        if _run_approvals(
            store, connection, persisted
        ) != (persisted,):
            raise RuntimeError(
                "Approval run inventory mismatch."
            )

        _assert_snapshot(connection, before)

        return persisted


def revoke_approval(
    store,
    connection,
    *,
    expected_approval,
):
    """Irreversibly invalidate an unused approved decision.

    The caller must independently authenticate and authorize
    the revocation action. Revocation remains possible after
    credential expiry or generation drift.

    This interface grants no permission to reintegrate.
    """

    _transaction(store, connection)

    if type(expected_approval) is not ReintegrationApproval:
        raise ValueError("Expected approval snapshot.")

    expected_approval = replace(expected_approval)

    with _atomic(connection):

        current = read_approval(
            store,
            connection,
            expected_approval.approval_id,
        )

        if current != expected_approval:
            raise PermissionError(
                "Stale approval snapshot."
            )

        if (
            current.decision is not ApprovalDecision.APPROVED
            or current.consumed_at is not None
            or current.revoked_at is not None
        ):
            raise PermissionError(
                "Approval cannot be revoked."
            )

        before = _snapshot(
            connection,
            PROTECTED_TABLES + (
                "remediation_journal",
                "remediation_state_history",
            ),
        )

        timestamp = datetime.now(timezone.utc)

        if timestamp < current.approved_at:
            raise RuntimeError(
                "Revocation clock regression."
            )

        cursor = connection.execute(
            """
            UPDATE remediation_approvals
            SET revoked_at = ?
            WHERE approval_id = ?
              AND decision = 'APPROVED'
              AND consumed_at IS NULL
              AND revoked_at IS NULL
            """,
            (
                timestamp.isoformat(),
                current.approval_id,
            ),
        )

        if cursor.rowcount != 1:
            raise RuntimeError(
                "Approval revocation failed."
            )

        expected = replace(
            current,
            revoked_at=timestamp,
        )

        result = read_approval(
            store,
            connection,
            current.approval_id,
        )

        if result != expected:
            raise RuntimeError(
                "Approval revocation readback mismatch."
            )

        _assert_snapshot(connection, before)

        return result


def consume_authenticated_approval(
    store,
    connection,
    *,
    expected_approval,
    actor_id,
    **binding,
):
    """Consume authorization and enter REINTEGRATING atomically.

    The caller must separately authenticate the executing actor.
    The resulting state does not authorize component activation
    outside the future protected reintegration workflow.
    """

    _transaction(store, connection)

    _identifier(actor_id)

    if type(expected_approval) is not ReintegrationApproval:
        raise ValueError("Expected approval snapshot.")

    expected_approval = replace(expected_approval)

    with _atomic(connection):

        approval = read_approval(
            store,
            connection,
            expected_approval.approval_id,
        )

        if approval != expected_approval:
            raise PermissionError(
                "Stale approval snapshot."
            )

        timestamp = datetime.now(timezone.utc)

        if not approval.is_available_at(timestamp):
            raise PermissionError(
                "Approval is unavailable."
            )

        if _run_approvals(
            store,
            connection,
            approval,
        ) != (approval,):
            raise PermissionError(
                "Conflicting approval decisions exist."
            )

        authenticated, current, history = _approval_context(
            store,
            connection,
            approval=approval,
            assessment_time=timestamp,
            **binding,
        )

        before = _snapshot(
            connection,
            PROTECTED_TABLES,
        )

        approvals_before = _snapshot(
            connection,
            ("remediation_approvals",),
        )

        final_time = datetime.now(timezone.utc)

        if final_time < timestamp:
            raise RuntimeError(
                "Approval consumption clock regression."
            )

        _approval_context(
            store,
            connection,
            approval=authenticated,
            assessment_time=final_time,
            **binding,
        )

        consumption_time = datetime.now(timezone.utc)

        if (
            consumption_time < final_time
            or not authenticated.is_available_at(
                consumption_time
            )
        ):
            raise PermissionError(
                "Approval expired before consumption."
            )

        _assert_snapshot(
            connection,
            approvals_before,
        )

        cursor = connection.execute(
            """
            UPDATE remediation_approvals
            SET consumed_at = ?
            WHERE approval_id = ?
              AND decision = 'APPROVED'
              AND consumed_at IS NULL
              AND revoked_at IS NULL
            """,
            (
                consumption_time.isoformat(),
                authenticated.approval_id,
            ),
        )

        if cursor.rowcount != 1:
            raise RuntimeError(
                "Approval consumption failed."
            )

        updated = _transition(
            store,
            connection,
            current,
            history,
            binding["context"],
            RemediationState.REINTEGRATING,
            actor_id,
            "Consumed approval: "
            + authenticated.approval_id,
            consumption_time,
        )

        consumed = read_approval(
            store,
            connection,
            authenticated.approval_id,
        )

        if consumed != replace(
            authenticated,
            consumed_at=consumption_time,
        ):
            raise RuntimeError(
                "Approval consumption readback mismatch."
            )

        _assert_snapshot(connection, before)

        if datetime.now(timezone.utc) >= consumed.expires_at:
            raise PermissionError(
                "Approval expired during consumption."
            )

        return consumed, updated
