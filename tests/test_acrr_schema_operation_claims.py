"""Regression tests for shared ASLFR and ACRR operation claims."""

import sqlite3
from contextlib import closing

import pytest

from backend.app.core.event_store import EventStore


TIMESTAMP = "2026-12-03T12:00:00+00:00"
LATER_AT = "2026-12-03T12:10:00+00:00"


def insert_record(connection, table, record, replace=False):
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
    """Provide isolated component and operation parent records."""

    database = tmp_path / "operation-claims.sqlite3"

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
            (
                "component-unrelated",
                2,
                "primary",
                "network-segmentation",
                "active",
                "healthy",
                None,
                1,
                TIMESTAMP,
                0,
            ),
        ])

        insert_record(connection, "recovery_journal", {
            "recovery_id": "recovery-completed",
            "active_component_id": "component-target",
            "standby_component_id": "component-active",
            "formation": "primary",
            "layer_id": 1,
            "previous_status": "compromised",
            "state": "COMPLETED",
            "reason": "Historical recovery fixture",
            "created_at": TIMESTAMP,
            "updated_at": TIMESTAMP,
        })

        insert_record(connection, "recovery_journal", {
            "recovery_id": "recovery-prepared",
            "active_component_id": "component-active",
            "standby_component_id": "component-target",
            "formation": "primary",
            "layer_id": 1,
            "previous_status": "unavailable",
            "state": "PREPARED",
            "reason": "Controlled ownership fixture",
            "created_at": TIMESTAMP,
            "updated_at": TIMESTAMP,
        })

        insert_record(connection, "remediation_journal", {
            "remediation_id": "remediation-001",
            "recovery_id": "recovery-completed",
            "component_id": "component-target",
            "active_component_id": "component-active",
            "formation": "primary",
            "layer_id": 1,
            "function": "perimeter-defense",
            "state": "PREPARED",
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

        assert connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 1

        assert connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] == 1

        yield connection


def make_claim(operation_type="ASLFR", **changes):
    """Construct a synthetic operation-ownership claim."""

    record = {
        "component_id": "component-target",
        "operation_type": operation_type,
        "recovery_id": (
            "recovery-prepared"
            if operation_type == "ASLFR"
            else None
        ),
        "remediation_id": (
            "remediation-001"
            if operation_type == "ACRR"
            else None
        ),
        "claimed_at": TIMESTAMP,
    }

    record.update(changes)

    return record


def insert_claim(connection, record, replace=False):
    insert_record(
        connection,
        "component_operation_claims",
        record,
        replace=replace,
    )


def read_claims(connection):
    return connection.execute("""
        SELECT component_id,
               operation_type,
               recovery_id,
               remediation_id,
               claimed_at
        FROM component_operation_claims
        ORDER BY component_id
    """).fetchall()


@pytest.mark.parametrize(
    "component_id",
    ["component-active", "component-target"],
)
def test_aslfr_claim_accepts_recovery_component(
    connection,
    component_id,
):
    insert_claim(
        connection,
        make_claim(
            "ASLFR",
            component_id=component_id,
        ),
    )

    assert read_claims(connection) == [
        (
            component_id,
            "ASLFR",
            "recovery-prepared",
            None,
            TIMESTAMP,
        ),
    ]


def test_acrr_claim_accepts_remediation_target(connection):
    insert_claim(
        connection,
        make_claim("ACRR"),
    )

    assert read_claims(connection) == [
        (
            "component-target",
            "ACRR",
            None,
            "remediation-001",
            TIMESTAMP,
        ),
    ]


@pytest.mark.parametrize(
    "operation_type,changes",
    [
        pytest.param(
            "INVALID",
            {},
            id="invalid_operation_type",
        ),
        pytest.param(
            "ASLFR",
            {"recovery_id": None},
            id="aslfr_without_parent",
        ),
        pytest.param(
            "ACRR",
            {"remediation_id": None},
            id="acrr_without_parent",
        ),
        pytest.param(
            "ASLFR",
            {"remediation_id": "remediation-001"},
            id="aslfr_with_both_parents",
        ),
        pytest.param(
            "ACRR",
            {"recovery_id": "recovery-prepared"},
            id="acrr_with_both_parents",
        ),
        pytest.param(
            "ASLFR",
            {
                "recovery_id": None,
                "remediation_id": "remediation-001",
            },
            id="aslfr_with_wrong_parent_type",
        ),
        pytest.param(
            "ACRR",
            {
                "recovery_id": "recovery-prepared",
                "remediation_id": None,
            },
            id="acrr_with_wrong_parent_type",
        ),
        pytest.param(
            "ASLFR",
            {"recovery_id": "missing-recovery"},
            id="missing_recovery",
        ),
        pytest.param(
            "ACRR",
            {"remediation_id": "missing-remediation"},
            id="missing_remediation",
        ),
        pytest.param(
            "ASLFR",
            {"component_id": "missing-component"},
            id="missing_component",
        ),
        pytest.param(
            "ASLFR",
            {"component_id": "component-unrelated"},
            id="unrelated_aslfr_component",
        ),
        pytest.param(
            "ACRR",
            {"component_id": "component-active"},
            id="acrr_active_partner_claim",
        ),
        pytest.param(
            "ACRR",
            {"component_id": "component-unrelated"},
            id="unrelated_acrr_component",
        ),
    ],
)
def test_invalid_claim_rejected(
    connection,
    operation_type,
    changes,
):
    with pytest.raises(sqlite3.IntegrityError):

        insert_claim(
            connection,
            make_claim(operation_type, **changes),
        )

    assert read_claims(connection) == []


@pytest.mark.parametrize(
    "state",
    ["COMPLETED", "ABORTED"],
)
def test_terminal_aslfr_recovery_cannot_acquire_claim(
    connection,
    state,
):
    connection.execute("""
        UPDATE recovery_journal
        SET state = ?
        WHERE recovery_id = 'recovery-prepared'
    """, (state,))

    with pytest.raises(sqlite3.IntegrityError):
        insert_claim(connection, make_claim("ASLFR"))

    assert read_claims(connection) == []


def test_unresolved_aslfr_reconciliation_claim_accepted(
    connection,
):
    connection.execute("""
        UPDATE recovery_journal
        SET state = 'REQUIRES_RECONCILIATION'
        WHERE recovery_id = 'recovery-prepared'
    """)

    insert_claim(connection, make_claim("ASLFR"))

    assert len(read_claims(connection)) == 1


@pytest.mark.parametrize(
    "state",
    ["COMPLETED", "FAILED"],
)
def test_terminal_acrr_remediation_cannot_acquire_claim(
    connection,
    state,
):
    completed_at = (
        LATER_AT
        if state == "COMPLETED"
        else None
    )

    failure_reason = (
        "Controlled failure"
        if state == "FAILED"
        else None
    )

    connection.execute("""
        UPDATE remediation_journal
        SET state = ?,
            completed_at = ?,
            failure_reason = ?,
            updated_at = ?
        WHERE remediation_id = 'remediation-001'
    """, (
        state,
        completed_at,
        failure_reason,
        LATER_AT,
    ))

    with pytest.raises(sqlite3.IntegrityError):
        insert_claim(connection, make_claim("ACRR"))

    assert read_claims(connection) == []


def test_unresolved_acrr_reconciliation_claim_accepted(
    connection,
):
    connection.execute("""
        UPDATE remediation_journal
        SET state = 'REQUIRES_RECONCILIATION',
            failure_reason = 'Uncertain operation outcome',
            updated_at = ?
        WHERE remediation_id = 'remediation-001'
    """, (LATER_AT,))

    insert_claim(connection, make_claim("ACRR"))

    assert len(read_claims(connection)) == 1


@pytest.mark.parametrize(
    "existing_owner",
    ["ASLFR", "ACRR"],
)
@pytest.mark.parametrize(
    "requested_owner",
    ["ASLFR", "ACRR"],
)
def test_duplicate_component_ownership_rejected(
    connection,
    existing_owner,
    requested_owner,
):
    insert_claim(
        connection,
        make_claim(existing_owner),
    )

    before = read_claims(connection)

    with pytest.raises(sqlite3.IntegrityError):

        insert_claim(
            connection,
            make_claim(requested_owner),
        )

    assert read_claims(connection) == before


@pytest.mark.parametrize(
    "requested_owner",
    ["ASLFR", "ACRR"],
)
def test_existing_claim_replacement_rejected(
    connection,
    requested_owner,
):
    insert_claim(connection, make_claim("ASLFR"))

    before = read_claims(connection)

    with pytest.raises(sqlite3.IntegrityError):

        insert_claim(
            connection,
            make_claim(
                requested_owner,
                claimed_at=LATER_AT,
            ),
            replace=True,
        )

    assert read_claims(connection) == before


@pytest.mark.parametrize(
    "statement,parameters",
    [
        pytest.param(
            "UPDATE component_operation_claims "
            "SET claimed_at = ?",
            (LATER_AT,),
            id="claim_timestamp_modification",
        ),
        pytest.param(
            "UPDATE component_operation_claims "
            "SET component_id = ?",
            ("component-active",),
            id="component_identity_modification",
        ),
        pytest.param(
            "UPDATE component_operation_claims "
            "SET operation_type = 'ACRR', "
            "recovery_id = NULL, "
            "remediation_id = 'remediation-001'",
            (),
            id="operation_owner_modification",
        ),
    ],
)
def test_existing_claim_update_rejected(
    connection,
    statement,
    parameters,
):
    insert_claim(connection, make_claim("ASLFR"))

    before = read_claims(connection)

    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(statement, parameters)

    assert read_claims(connection) == before


def test_released_claim_allows_new_ownership(connection):
    insert_claim(connection, make_claim("ASLFR"))

    connection.execute("""
        DELETE FROM component_operation_claims
        WHERE component_id = 'component-target'
    """)

    assert read_claims(connection) == []

    insert_claim(connection, make_claim("ACRR"))

    assert read_claims(connection) == [
        (
            "component-target",
            "ACRR",
            None,
            "remediation-001",
            TIMESTAMP,
        ),
    ]


def test_distinct_component_claims_can_coexist(connection):
    insert_claim(
        connection,
        make_claim(
            "ASLFR",
            component_id="component-active",
        ),
    )

    insert_claim(
        connection,
        make_claim(
            "ASLFR",
            component_id="component-target",
        ),
    )

    assert len(read_claims(connection)) == 2

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]


def test_claim_acquisition_rolls_back_atomically(connection):
    before = read_claims(connection)

    connection.execute("BEGIN IMMEDIATE")

    insert_claim(
        connection,
        make_claim(
            "ASLFR",
            component_id="component-active",
        ),
    )

    insert_claim(
        connection,
        make_claim(
            "ASLFR",
            component_id="component-target",
        ),
    )

    assert len(read_claims(connection)) == 2

    connection.rollback()

    assert read_claims(connection) == before

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []
