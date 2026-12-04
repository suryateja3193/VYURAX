"""Transactional shared ASLFR and ACRR component ownership."""

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import uuid4


ASLFR_UNRESOLVED = frozenset({
    "PREPARED", "REQUIRES_RECONCILIATION",
})
ASLFR_TERMINAL = frozenset({"COMPLETED", "ABORTED"})

ACRR_UNRESOLVED = frozenset({
    "PREPARED", "QUARANTINED", "EVIDENCE_PRESERVED",
    "REMEDIATING", "VERIFYING", "AWAITING_APPROVAL",
    "REINTEGRATING", "REQUIRES_RECONCILIATION",
})
ACRR_TERMINAL = frozenset({"COMPLETED", "FAILED"})


def _identifier(value):
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
    ):
        raise ValueError("Invalid operation ownership identifier.")

    value.encode("utf-8")
    return value


def _transaction(connection):
    if not callable(getattr(connection, "execute", None)):
        raise TypeError("SQLite-compatible connection required.")

    if not connection.in_transaction:
        raise RuntimeError("Active ownership transaction required.")

    if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
        raise RuntimeError("Foreign-key enforcement required.")


@contextmanager
def _savepoint(connection):
    """Preserve the caller transaction on helper-level failure."""
    _transaction(connection)
    name = "ownership_" + uuid4().hex
    connection.execute(f"SAVEPOINT {name}")

    try:
        yield
        connection.execute(f"RELEASE SAVEPOINT {name}")
    except BaseException:
        connection.execute(f"ROLLBACK TO SAVEPOINT {name}")
        connection.execute(f"RELEASE SAVEPOINT {name}")
        raise


def _parent(connection, operation_type, operation_id):
    _transaction(connection)
    _identifier(operation_id)

    if operation_type == "ASLFR":
        row = connection.execute(
            """
            SELECT state, active_component_id, standby_component_id
            FROM recovery_journal
            WHERE recovery_id = ?
            """,
            (operation_id,),
        ).fetchone()
        unresolved = ASLFR_UNRESOLVED
        terminal = ASLFR_TERMINAL

    elif operation_type == "ACRR":
        row = connection.execute(
            """
            SELECT state, component_id
            FROM remediation_journal
            WHERE remediation_id = ?
            """,
            (operation_id,),
        ).fetchone()
        unresolved = ACRR_UNRESOLVED
        terminal = ACRR_TERMINAL

    else:
        raise ValueError("Invalid operation type.")

    if row is None:
        raise ValueError("Operation parent does not exist.")

    state = row[0]
    ids = tuple(sorted(_identifier(row[i]) for i in range(1, len(row))))

    if len(ids) != len(set(ids)):
        raise RuntimeError("Invalid operation participant identity.")

    if state not in unresolved | terminal:
        raise RuntimeError("Invalid operation journal state.")

    return state, ids, unresolved, terminal


def _owned_rows(connection, operation_type, operation_id):
    column = (
        "recovery_id" if operation_type == "ASLFR"
        else "remediation_id"
    )

    return connection.execute(
        f"""
        SELECT component_id, operation_type,
               recovery_id, remediation_id, claimed_at
        FROM component_operation_claims
        WHERE {column} = ?
        ORDER BY component_id
        """,
        (operation_id,),
    ).fetchall()


def _verify_claims(rows, operation_type, operation_id, ids):
    expected_parent = (
        (operation_id, None) if operation_type == "ASLFR"
        else (None, operation_id)
    )

    if tuple(row[0] for row in rows) != ids:
        raise PermissionError("Incomplete or conflicting operation claims.")

    for row in rows:
        if (
            row[1] != operation_type
            or (row[2], row[3]) != expected_parent
        ):
            raise PermissionError("Operation claim identity mismatch.")

        _identifier(row[4])


def _reject_conflicts(connection, operation_type, operation_id, ids):
    """Check both journals, including unresolved legacy records."""
    for component_id in ids:
        recovery = connection.execute(
            """
            SELECT recovery_id
            FROM recovery_journal
            WHERE state IN ('PREPARED', 'REQUIRES_RECONCILIATION')
              AND (active_component_id = ? OR standby_component_id = ?)
            """,
            (component_id, component_id),
        ).fetchall()

        remediation = connection.execute(
            """
            SELECT remediation_id
            FROM remediation_journal
            WHERE component_id = ?
              AND state NOT IN ('COMPLETED', 'FAILED')
            """,
            (component_id,),
        ).fetchall()

        for kind, records in (
            ("ASLFR", recovery), ("ACRR", remediation)
        ):
            if any(
                kind != operation_type or row[0] != operation_id
                for row in records
            ):
                raise PermissionError(
                    f"Conflicting unresolved ownership: {component_id}"
                )

        claim = connection.execute(
            """
            SELECT operation_type, recovery_id, remediation_id
            FROM component_operation_claims
            WHERE component_id = ?
            """,
            (component_id,),
        ).fetchone()

        expected = (
            (operation_type, operation_id, None)
            if operation_type == "ASLFR"
            else (operation_type, None, operation_id)
        )

        if claim is not None and tuple(claim) != expected:
            raise PermissionError(
                f"Component already claimed: {component_id}"
            )


def acquire_operation_claims(connection, operation_type, operation_id):
    """Acquire the complete participant set in a caller transaction.

    The caller must use BEGIN IMMEDIATE and commit the operation
    intent and claims together. This helper never commits.
    """
    with _savepoint(connection):
        state, ids, unresolved, _ = _parent(
            connection, operation_type, operation_id
        )

        if state not in unresolved:
            raise PermissionError("Terminal operations cannot acquire claims.")

        _reject_conflicts(connection, operation_type, operation_id, ids)

        existing = _owned_rows(connection, operation_type, operation_id)

        if existing:
            _verify_claims(existing, operation_type, operation_id, ids)
            return ids

        recovery_id = operation_id if operation_type == "ASLFR" else None
        remediation_id = operation_id if operation_type == "ACRR" else None
        timestamp = datetime.now(timezone.utc).isoformat()

        for component_id in ids:
            cursor = connection.execute(
                """
                INSERT INTO component_operation_claims (
                    component_id, operation_type, recovery_id,
                    remediation_id, claimed_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    component_id, operation_type, recovery_id,
                    remediation_id, timestamp,
                ),
            )

            if cursor.rowcount != 1:
                raise RuntimeError("Operation claim insertion failed.")

        rows = _owned_rows(connection, operation_type, operation_id)
        _verify_claims(rows, operation_type, operation_id, ids)

        if any(row[4] != timestamp for row in rows):
            raise RuntimeError("Operation claim readback mismatch.")

        return ids


def require_operation_claims(connection, operation_type, operation_id):
    """Require complete and currently valid unresolved ownership."""
    state, ids, unresolved, _ = _parent(
        connection, operation_type, operation_id
    )

    if state not in unresolved:
        raise PermissionError("Operation is not unresolved.")

    _reject_conflicts(connection, operation_type, operation_id, ids)

    _verify_claims(
        _owned_rows(connection, operation_type, operation_id),
        operation_type, operation_id, ids,
    )
    return ids


def release_operation_claims(connection, operation_type, operation_id):
    """Release complete claims only after a terminal journal transition.

    The caller must commit the terminal outcome and release together.
    A missing owned claim set returns False without deleting another
    operation's claims.
    """
    with _savepoint(connection):
        state, ids, _, terminal = _parent(
            connection, operation_type, operation_id
        )

        if state not in terminal:
            raise PermissionError("Unresolved ownership cannot be released.")

        rows = _owned_rows(connection, operation_type, operation_id)

        if not rows:
            return False

        _verify_claims(rows, operation_type, operation_id, ids)

        column = (
            "recovery_id" if operation_type == "ASLFR"
            else "remediation_id"
        )

        cursor = connection.execute(
            f"""
            DELETE FROM component_operation_claims
            WHERE operation_type = ? AND {column} = ?
            """,
            (operation_type, operation_id),
        )

        if cursor.rowcount != len(ids):
            raise RuntimeError("Operation claim release failed.")

        if _owned_rows(connection, operation_type, operation_id):
            raise RuntimeError("Operation claims remain after release.")

        return True


def restricted_operation_components(connection, component_ids):
    """Identify all requested components with durable ownership.

    Include claims and unresolved journals to protect legacy
    operations whose claim rows have not yet been backfilled.
    """
    _transaction(connection)
    restricted = set()

    for component_id in component_ids:
        _identifier(component_id)

        row = connection.execute(
            """
            SELECT 1 FROM component_operation_claims
            WHERE component_id = ?
            UNION ALL
            SELECT 1 FROM recovery_journal
            WHERE state IN ('PREPARED', 'REQUIRES_RECONCILIATION')
              AND (active_component_id = ? OR standby_component_id = ?)
            UNION ALL
            SELECT 1 FROM remediation_journal
            WHERE component_id = ?
              AND state NOT IN ('COMPLETED', 'FAILED')
            LIMIT 1
            """,
            (component_id,) * 4,
        ).fetchone()

        if row is not None:
            restricted.add(component_id)

    return restricted


def check_operation_conflicts(connection, operation_type, operation_id):
    """Check journal and claim conflicts without acquiring ownership."""
    _, ids, _, _ = _parent(connection, operation_type, operation_id)
    _reject_conflicts(connection, operation_type, operation_id, ids)
