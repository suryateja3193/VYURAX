"""Regression tests for durable ACRR reintegration approvals."""

import sqlite3
from contextlib import closing

import pytest

from backend.app.core.event_store import EventStore


TIMESTAMP = "2026-12-03T12:00:00+00:00"
APPROVED_AT = "2026-12-03T12:10:00+00:00"
DISPOSITION_AT = "2026-12-03T12:20:00+00:00"
LATER_AT = "2026-12-03T12:30:00+00:00"
EXPIRES_AT = "2026-12-03T13:00:00+00:00"


def insert_record(connection, table, record, replace=False):
    """Insert a controlled test fixture."""

    fields = ", ".join(record)

    parameters = ", ".join(
        f":{field}" for field in record
    )

    operation = (
        "INSERT OR REPLACE"
        if replace
        else "INSERT"
    )

    connection.execute(
        f"{operation} INTO {table} "
        f"({fields}) VALUES ({parameters})",
        record,
    )


@pytest.fixture
def connection(tmp_path):
    """Provide an isolated database with approval parent records."""

    database = tmp_path / "reintegration-approval.sqlite3"

    EventStore(database)

    with closing(sqlite3.connect(
        database,
        isolation_level=None,
    )) as connection:

        connection.execute("PRAGMA foreign_keys = ON")

        connection.executemany("""
            INSERT INTO security_components (
                component_id,
                layer_id,
                formation,
                function,
                role,
                status,
                standby_for,
                config_verified,
                updated_at,
                component_generation
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, [
            (
                "component-target",
                1,
                "primary",
                "perimeter-defense",
                "standby",
                "fenced",
                "component-active",
                0,
                TIMESTAMP,
                3,
            ),
            (
                "component-active",
                1,
                "primary",
                "perimeter-defense",
                "active",
                "healthy",
                None,
                1,
                TIMESTAMP,
                2,
            ),
        ])

        insert_record(connection, "recovery_journal", {
            "recovery_id": "recovery-001",
            "active_component_id": "component-target",
            "standby_component_id": "component-active",
            "formation": "primary",
            "layer_id": 1,
            "previous_status": "compromised",
            "state": "COMPLETED",
            "reason": "Controlled recovery fixture",
            "created_at": TIMESTAMP,
            "updated_at": TIMESTAMP,
        })

        insert_record(connection, "remediation_journal", {
            "remediation_id": "remediation-001",
            "recovery_id": "recovery-001",
            "component_id": "component-target",
            "active_component_id": "component-active",
            "formation": "primary",
            "layer_id": 1,
            "function": "perimeter-defense",
            "state": "AWAITING_APPROVAL",
            "component_generation": 3,
            "active_component_generation": 2,
            "strategy_generation": 1,
            "policy_version": "policy-v1",
            "reason": "Controlled remediation fixture",
            "created_at": TIMESTAMP,
            "updated_at": TIMESTAMP,
            "completed_at": None,
            "failure_reason": None,
        })

        insert_record(
            connection,
            "remediation_verification_evidence",
            {
                "verification_id": "verification-001",
                "verification_run_id": "run-001",
                "remediation_id": "remediation-001",
                "component_id": "component-target",
                "active_component_id": "component-active",
                "component_generation": 3,
                "active_component_generation": 2,
                "strategy_generation": 1,
                "verification_type": "CONFIGURATION_INTEGRITY",
                "verifier_id": "independent-verifier-001",
                "result": "PASSED",
                "configuration_digest": "a" * 64,
                "evidence_digest": "b" * 64,
                "attestation_key_id": "verification-key-001",
                "attestation": "synthetic-attestation",
                "policy_version": "policy-v1",
                "verified_at": TIMESTAMP,
                "expires_at": EXPIRES_AT,
                "details": "Controlled evidence fixture",
            },
        )

        assert connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 1

        assert connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] == 1

        yield connection


def make_approval(**changes):
    """Construct a synthetic operator authorization record."""

    record = {
        "approval_id": "approval-001",
        "remediation_id": "remediation-001",
        "verification_run_id": "run-001",
        "component_id": "component-target",
        "active_component_id": "component-active",
        "operator_id": "operator-001",
        "decision": "APPROVED",
        "component_generation": 3,
        "active_component_generation": 2,
        "strategy_generation": 1,
        "configuration_digest": "a" * 64,
        "evidence_digest": "b" * 64,
        "policy_version": "policy-v1",
        "authorization_key_id": "authorization-key-001",
        "authorization_proof": "synthetic-authorization-proof",
        "approved_at": APPROVED_AT,
        "expires_at": EXPIRES_AT,
        "reason": "Controlled authorization fixture",
        "consumed_at": None,
        "revoked_at": None,
    }

    record.update(changes)

    return record


def insert_approval(connection, replace=False, **changes):
    insert_record(
        connection,
        "remediation_approvals",
        make_approval(**changes),
        replace=replace,
    )


def read_approvals(connection):
    return connection.execute("""
        SELECT *
        FROM remediation_approvals
        ORDER BY approval_id
    """).fetchall()


def update_approval(connection, **changes):
    assignments = ", ".join(
        f"{field} = ?" for field in changes
    )

    connection.execute(
        f"UPDATE remediation_approvals "
        f"SET {assignments} "
        "WHERE approval_id = 'approval-001'",
        tuple(changes.values()),
    )


@pytest.mark.parametrize(
    "decision",
    ["APPROVED", "REJECTED"],
)
def test_supported_approval_decision(
    connection,
    decision,
):
    insert_approval(connection, decision=decision)

    assert connection.execute("""
        SELECT decision, consumed_at, revoked_at
        FROM remediation_approvals
    """).fetchone() == (
        decision,
        None,
        None,
    )

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {"decision": "INVALID"},
            id="invalid_decision",
        ),
        pytest.param(
            {"component_generation": -1},
            id="negative_component_generation",
        ),
        pytest.param(
            {"component_generation": 1.5},
            id="fractional_component_generation",
        ),
        pytest.param(
            {"active_component_generation": -1},
            id="negative_active_generation",
        ),
        pytest.param(
            {"active_component_generation": 1.5},
            id="fractional_active_generation",
        ),
        pytest.param(
            {"strategy_generation": -1},
            id="negative_strategy_generation",
        ),
        pytest.param(
            {"strategy_generation": 1.5},
            id="fractional_strategy_generation",
        ),
        pytest.param(
            {"active_component_id": "component-target"},
            id="identical_component_pair",
        ),
        pytest.param(
            {
                "component_id": "component-active",
                "active_component_id": "component-target",
            },
            id="reversed_component_identity",
        ),
        pytest.param(
            {"remediation_id": "missing-remediation"},
            id="missing_parent_remediation",
        ),
        pytest.param(
            {"component_id": "missing-target"},
            id="missing_target_component",
        ),
        pytest.param(
            {"active_component_id": "missing-active"},
            id="missing_active_component",
        ),
        pytest.param(
            {"verification_run_id": "missing-run"},
            id="missing_verification_run",
        ),
        pytest.param(
            {"component_generation": 4},
            id="component_generation_mismatch",
        ),
        pytest.param(
            {"active_component_generation": 3},
            id="active_generation_mismatch",
        ),
        pytest.param(
            {"strategy_generation": 2},
            id="strategy_generation_mismatch",
        ),
        pytest.param(
            {"configuration_digest": "c" * 64},
            id="configuration_digest_mismatch",
        ),
        pytest.param(
            {"policy_version": "policy-v2"},
            id="policy_version_mismatch",
        ),
        pytest.param(
            {"consumed_at": DISPOSITION_AT},
            id="already_consumed_on_creation",
        ),
        pytest.param(
            {"revoked_at": DISPOSITION_AT},
            id="already_revoked_on_creation",
        ),
        pytest.param(
            {
                "consumed_at": DISPOSITION_AT,
                "revoked_at": DISPOSITION_AT,
            },
            id="conflicting_initial_disposition",
        ),
    ],
)
def test_invalid_approval_record_rejected(
    connection,
    changes,
):
    with pytest.raises(sqlite3.IntegrityError):
        insert_approval(connection, **changes)

    assert read_approvals(connection) == []


@pytest.mark.parametrize(
    "field",
    ["configuration_digest", "evidence_digest"],
)
@pytest.mark.parametrize(
    "digest",
    [
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        "a" * 64 + chr(0),
    ],
    ids=[
        "short",
        "long",
        "uppercase",
        "non_hexadecimal",
        "embedded_null",
    ],
)
def test_invalid_approval_digest_rejected(
    connection,
    field,
    digest,
):
    with pytest.raises(sqlite3.IntegrityError):
        insert_approval(
            connection,
            **{field: digest},
        )

    assert read_approvals(connection) == []


@pytest.mark.parametrize("replace", [False, True])
def test_duplicate_approval_identity_rejected(
    connection,
    replace,
):
    insert_approval(connection)

    before = read_approvals(connection)

    with pytest.raises(sqlite3.IntegrityError):

        insert_approval(
            connection,
            replace=replace,
            reason="Replacement authorization",
        )

    assert read_approvals(connection) == before


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {"operator_id": "operator-002"},
            id="operator_identity",
        ),
        pytest.param(
            {"decision": "REJECTED"},
            id="authorization_decision",
        ),
        pytest.param(
            {"authorization_key_id": "replacement-key"},
            id="authorization_key",
        ),
        pytest.param(
            {"authorization_proof": "replacement-proof"},
            id="authorization_proof",
        ),
        pytest.param(
            {"evidence_digest": "c" * 64},
            id="evidence_digest",
        ),
        pytest.param(
            {"reason": "Modified authorization reason"},
            id="authorization_reason",
        ),
        pytest.param(
            {"approved_at": TIMESTAMP},
            id="approval_timestamp",
        ),
        pytest.param(
            {"expires_at": LATER_AT},
            id="expiration_timestamp",
        ),
    ],
)
def test_signed_approval_fields_are_immutable(
    connection,
    changes,
):
    insert_approval(connection)

    before = read_approvals(connection)

    # Attempt to modify signed fields during an otherwise
    # permitted approval-consumption operation.

    with pytest.raises(sqlite3.IntegrityError):

        update_approval(
            connection,
            consumed_at=DISPOSITION_AT,
            **changes,
        )

    assert read_approvals(connection) == before


@pytest.mark.parametrize(
    "field",
    ["consumed_at", "revoked_at"],
)
def test_valid_approval_disposition(
    connection,
    field,
):
    insert_approval(connection)

    update_approval(
        connection,
        **{field: DISPOSITION_AT},
    )

    expected = (
        (DISPOSITION_AT, None)
        if field == "consumed_at"
        else (None, DISPOSITION_AT)
    )

    assert connection.execute("""
        SELECT consumed_at, revoked_at
        FROM remediation_approvals
    """).fetchone() == expected

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize(
    "field",
    ["consumed_at", "revoked_at"],
)
def test_rejected_approval_cannot_be_disposed(
    connection,
    field,
):
    insert_approval(
        connection,
        decision="REJECTED",
    )

    before = read_approvals(connection)

    with pytest.raises(sqlite3.IntegrityError):

        update_approval(
            connection,
            **{field: DISPOSITION_AT},
        )

    assert read_approvals(connection) == before


@pytest.mark.parametrize(
    "field",
    ["consumed_at", "revoked_at"],
)
@pytest.mark.parametrize(
    "operation",
    ["clear", "overwrite", "switch"],
)
def test_disposed_approval_cannot_be_reused(
    connection,
    field,
    operation,
):
    insert_approval(connection)

    update_approval(
        connection,
        **{field: DISPOSITION_AT},
    )

    before = read_approvals(connection)

    opposite = (
        "revoked_at"
        if field == "consumed_at"
        else "consumed_at"
    )

    if operation == "clear":

        changes = {field: None}

    elif operation == "overwrite":

        changes = {field: LATER_AT}

    else:

        changes = {
            field: None,
            opposite: LATER_AT,
        }

    with pytest.raises(sqlite3.IntegrityError):
        update_approval(connection, **changes)

    assert read_approvals(connection) == before


def test_conflicting_disposition_rejected(connection):
    insert_approval(connection)

    before = read_approvals(connection)

    with pytest.raises(sqlite3.IntegrityError):

        update_approval(
            connection,
            consumed_at=DISPOSITION_AT,
            revoked_at=DISPOSITION_AT,
        )

    assert read_approvals(connection) == before


def test_approval_deletion_rejected(connection):
    insert_approval(connection)

    before = read_approvals(connection)

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute("""
            DELETE FROM remediation_approvals
            WHERE approval_id = 'approval-001'
        """)

    assert read_approvals(connection) == before

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]
