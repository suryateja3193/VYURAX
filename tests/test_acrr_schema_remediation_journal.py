"""Regression tests for ACRR remediation journal constraints."""

import sqlite3
from contextlib import closing

import pytest

from backend.app.core.event_store import EventStore


TIMESTAMP = "2026-12-03T12:00:00+00:00"
COMPLETED_AT = "2026-12-03T12:10:00+00:00"


@pytest.fixture
def connection(tmp_path):
    """Provide an isolated version-1 database with recovery fixtures."""

    database = tmp_path / "remediation-journal.sqlite3"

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

        connection.execute("""
            INSERT INTO recovery_journal (
                recovery_id,
                active_component_id,
                standby_component_id,
                formation,
                layer_id,
                previous_status,
                state,
                reason,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "recovery-001",
            "component-target",
            "component-active",
            "primary",
            1,
            "compromised",
            "COMPLETED",
            "Controlled ASLFR recovery fixture",
            TIMESTAMP,
            TIMESTAMP,
        ))

        assert connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 1

        assert connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] == 1

        yield connection


def make_record(**changes):
    """Construct a valid remediation journal fixture."""

    record = {
        "remediation_id": "remediation-001",
        "recovery_id": "recovery-001",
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
    }

    record.update(changes)

    return record


def insert_record(connection, **changes):
    record = make_record(**changes)

    fields = ", ".join(record)

    parameters = ", ".join(
        f":{field}" for field in record
    )

    connection.execute(
        f"INSERT INTO remediation_journal "
        f"({fields}) VALUES ({parameters})",
        record,
    )


def count_records(connection):
    return connection.execute("""
        SELECT COUNT(*)
        FROM remediation_journal
    """).fetchone()[0]


def test_valid_prepared_record_persisted(connection):
    insert_record(connection)

    row = connection.execute("""
        SELECT remediation_id,
               recovery_id,
               component_id,
               active_component_id,
               formation,
               layer_id,
               state,
               component_generation,
               active_component_generation,
               strategy_generation
        FROM remediation_journal
    """).fetchone()

    assert row == (
        "remediation-001",
        "recovery-001",
        "component-target",
        "component-active",
        "primary",
        1,
        "PREPARED",
        3,
        2,
        1,
    )

    assert count_records(connection) == 1

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {"remediation_id": ""},
            id="empty_remediation_id",
        ),
        pytest.param(
            {"formation": "unknown"},
            id="invalid_formation",
        ),
        pytest.param(
            {"layer_id": 0},
            id="layer_zero",
        ),
        pytest.param(
            {"layer_id": 9},
            id="layer_nine",
        ),
        pytest.param(
            {"layer_id": 1.5},
            id="fractional_layer",
        ),
        pytest.param(
            {"active_component_id": "component-target"},
            id="identical_component_pair",
        ),
        pytest.param(
            {"state": "INVALID"},
            id="invalid_lifecycle_state",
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
            {"state": "COMPLETED"},
            id="completion_without_timestamp",
        ),
        pytest.param(
            {"completed_at": COMPLETED_AT},
            id="premature_completion_timestamp",
        ),
        pytest.param(
            {"state": "FAILED"},
            id="failure_without_reason",
        ),
        pytest.param(
            {"state": "REQUIRES_RECONCILIATION"},
            id="reconciliation_without_reason",
        ),
        pytest.param(
            {"failure_reason": "Unexpected failure"},
            id="failure_reason_in_prepared_state",
        ),
    ],
)
def test_invalid_journal_record_rejected(
    connection,
    changes,
):
    with pytest.raises(sqlite3.IntegrityError):
        insert_record(connection, **changes)

    assert count_records(connection) == 0


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {"recovery_id": "missing-recovery"},
            id="missing_recovery",
        ),
        pytest.param(
            {"component_id": "missing-target"},
            id="missing_target_component",
        ),
        pytest.param(
            {"active_component_id": "missing-active"},
            id="missing_active_component",
        ),
    ],
)
def test_invalid_foreign_key_rejected(
    connection,
    changes,
):
    with pytest.raises(sqlite3.IntegrityError):
        insert_record(connection, **changes)

    assert count_records(connection) == 0


def test_duplicate_remediation_identity_rejected(
    connection,
):
    insert_record(
        connection,
        state="COMPLETED",
        completed_at=COMPLETED_AT,
        updated_at=COMPLETED_AT,
    )

    with pytest.raises(sqlite3.IntegrityError):
        insert_record(
            connection,
            state="COMPLETED",
            completed_at=COMPLETED_AT,
            updated_at=COMPLETED_AT,
        )

    assert count_records(connection) == 1


def test_duplicate_unresolved_remediation_rejected(
    connection,
):
    insert_record(connection)

    with pytest.raises(sqlite3.IntegrityError):
        insert_record(
            connection,
            remediation_id="remediation-002",
        )

    assert count_records(connection) == 1

    assert connection.execute("""
        SELECT remediation_id, state
        FROM remediation_journal
    """).fetchall() == [
        ("remediation-001", "PREPARED"),
    ]


@pytest.mark.parametrize(
    "terminal_record",
    [
        pytest.param(
            {
                "state": "COMPLETED",
                "completed_at": COMPLETED_AT,
                "updated_at": COMPLETED_AT,
            },
            id="completed_remediation",
        ),
        pytest.param(
            {
                "state": "FAILED",
                "failure_reason": "Controlled failure",
                "updated_at": COMPLETED_AT,
            },
            id="failed_remediation",
        ),
    ],
)
def test_terminal_record_allows_new_unresolved_record(
    connection,
    terminal_record,
):
    insert_record(connection, **terminal_record)

    insert_record(
        connection,
        remediation_id="remediation-002",
        created_at=COMPLETED_AT,
        updated_at=COMPLETED_AT,
    )

    records = connection.execute("""
        SELECT remediation_id, state
        FROM remediation_journal
        ORDER BY remediation_id
    """).fetchall()

    assert records == [
        (
            "remediation-001",
            terminal_record["state"],
        ),
        (
            "remediation-002",
            "PREPARED",
        ),
    ]

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]
