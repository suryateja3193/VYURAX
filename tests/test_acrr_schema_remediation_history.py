"""Regression tests for append-only ACRR remediation history."""

import sqlite3
from contextlib import closing

import pytest

from backend.app.core.event_store import EventStore


TIMESTAMP = "2026-12-03T12:00:00+00:00"


@pytest.fixture
def connection(tmp_path):
    """Provide an isolated database with a valid remediation parent."""

    database = tmp_path / "remediation-history.sqlite3"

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
            "Controlled recovery fixture",
            TIMESTAMP,
            TIMESTAMP,
        ))

        connection.execute("""
            INSERT INTO remediation_journal (
                remediation_id,
                recovery_id,
                component_id,
                active_component_id,
                formation,
                layer_id,
                function,
                state,
                component_generation,
                active_component_generation,
                strategy_generation,
                policy_version,
                reason,
                created_at,
                updated_at,
                completed_at,
                failure_reason
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?
            )
        """, (
            "remediation-001",
            "recovery-001",
            "component-target",
            "component-active",
            "primary",
            1,
            "perimeter-defense",
            "PREPARED",
            3,
            2,
            1,
            "policy-v1",
            "Controlled remediation fixture",
            TIMESTAMP,
            TIMESTAMP,
            None,
            None,
        ))

        assert connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 1

        assert connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] == 1

        yield connection


def insert_history(connection, replace=False, **changes):
    """Insert a synthetic lifecycle-history record."""

    record = {
        "remediation_id": "remediation-001",
        "transition_sequence": 1,
        "previous_state": None,
        "new_state": "PREPARED",
        "reason": "Controlled history fixture",
        "actor_id": "test-system",
        "created_at": TIMESTAMP,
    }

    record.update(changes)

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
        f"{operation} INTO remediation_state_history "
        f"({fields}) VALUES ({parameters})",
        record,
    )


def read_history(connection):
    return connection.execute("""
        SELECT *
        FROM remediation_state_history
        ORDER BY remediation_id, transition_sequence
    """).fetchall()


def test_valid_initial_history_record(connection):
    insert_history(connection)

    records = connection.execute("""
        SELECT remediation_id,
               transition_sequence,
               previous_state,
               new_state
        FROM remediation_state_history
    """).fetchall()

    assert records == [
        (
            "remediation-001",
            1,
            None,
            "PREPARED",
        ),
    ]

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


def test_valid_contiguous_history_progression(connection):
    insert_history(connection)

    insert_history(
        connection,
        transition_sequence=2,
        previous_state="PREPARED",
        new_state="QUARANTINED",
    )

    insert_history(
        connection,
        transition_sequence=3,
        previous_state="QUARANTINED",
        new_state="EVIDENCE_PRESERVED",
    )

    records = connection.execute("""
        SELECT transition_sequence,
               previous_state,
               new_state
        FROM remediation_state_history
        ORDER BY transition_sequence
    """).fetchall()

    assert records == [
        (1, None, "PREPARED"),
        (2, "PREPARED", "QUARANTINED"),
        (3, "QUARANTINED", "EVIDENCE_PRESERVED"),
    ]


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {"transition_sequence": 0},
            id="sequence_zero",
        ),
        pytest.param(
            {"transition_sequence": 2},
            id="initial_sequence_skipped",
        ),
        pytest.param(
            {"transition_sequence": 1.5},
            id="fractional_sequence",
        ),
        pytest.param(
            {"previous_state": "QUARANTINED"},
            id="initial_previous_state_present",
        ),
        pytest.param(
            {"new_state": "QUARANTINED"},
            id="invalid_initial_state",
        ),
        pytest.param(
            {"new_state": "INVALID"},
            id="unknown_lifecycle_state",
        ),
        pytest.param(
            {"remediation_id": "missing-remediation"},
            id="missing_parent_remediation",
        ),
    ],
)
def test_invalid_initial_history_rejected(
    connection,
    changes,
):
    with pytest.raises(sqlite3.IntegrityError):
        insert_history(connection, **changes)

    assert read_history(connection) == []


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {"transition_sequence": 1},
            id="duplicate_sequence",
        ),
        pytest.param(
            {"transition_sequence": 3},
            id="sequence_gap",
        ),
        pytest.param(
            {"previous_state": "VERIFYING"},
            id="incorrect_previous_state",
        ),
        pytest.param(
            {"previous_state": None},
            id="missing_previous_state",
        ),
        pytest.param(
            {"new_state": "PREPARED"},
            id="identical_previous_and_new_state",
        ),
    ],
)
def test_invalid_subsequent_history_rejected(
    connection,
    changes,
):
    insert_history(connection)

    before = read_history(connection)

    record = {
        "transition_sequence": 2,
        "previous_state": "PREPARED",
        "new_state": "QUARANTINED",
    }

    record.update(changes)

    with pytest.raises(sqlite3.IntegrityError):
        insert_history(connection, **record)

    assert read_history(connection) == before


def test_existing_history_update_rejected(connection):
    insert_history(connection)

    before = read_history(connection)

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute("""
            UPDATE remediation_state_history
            SET reason = 'Modified history'
            WHERE remediation_id = 'remediation-001'
        """)

    assert read_history(connection) == before


def test_existing_history_deletion_rejected(connection):
    insert_history(connection)

    before = read_history(connection)

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute("""
            DELETE FROM remediation_state_history
            WHERE remediation_id = 'remediation-001'
        """)

    assert read_history(connection) == before


def test_existing_history_replacement_rejected(connection):
    insert_history(connection)

    before = read_history(connection)

    with pytest.raises(sqlite3.IntegrityError):

        insert_history(
            connection,
            replace=True,
            reason="Replacement history",
        )

    assert read_history(connection) == before


def test_history_cannot_continue_after_terminal_state(
    connection,
):
    insert_history(connection)

    insert_history(
        connection,
        transition_sequence=2,
        previous_state="PREPARED",
        new_state="FAILED",
        reason="Controlled remediation failure",
    )

    before = read_history(connection)

    with pytest.raises(sqlite3.IntegrityError):

        insert_history(
            connection,
            transition_sequence=3,
            previous_state="FAILED",
            new_state="VERIFYING",
        )

    assert read_history(connection) == before

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]
