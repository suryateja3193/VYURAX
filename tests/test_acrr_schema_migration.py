"""Permanent regression tests for ACRR database migration."""

import sqlite3
from contextlib import closing
from unittest.mock import patch

import pytest

from backend.app.core import acrr_schema
from backend.app.core.event_store import EventStore


TIMESTAMP = "2026-12-03T12:00:00+00:00"


def capture_database(database):
    """Capture application schema and persisted records."""

    with closing(sqlite3.connect(database)) as connection:

        tables = [
            row[0]
            for row in connection.execute("""
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                AND name NOT LIKE 'sqlite_%'
                ORDER BY name
            """)
        ]

        return {
            "user_version": connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0],

            "schema_version": connection.execute(
                "PRAGMA schema_version"
            ).fetchone()[0],

            "schema_objects": connection.execute("""
                SELECT type, name, tbl_name, sql
                FROM sqlite_master
                ORDER BY type, name
            """).fetchall(),

            "records": {
                table: connection.execute(
                    f'SELECT * FROM "{table}" ORDER BY rowid'
                ).fetchall()
                for table in tables
            },
        }


@pytest.fixture
def legacy_database(tmp_path):
    """Construct an isolated, populated version-0 database."""

    database = tmp_path / "legacy.sqlite3"

    with patch(
        "backend.app.core.event_store.migrate_version_zero_to_one",
        return_value=None,
    ):
        EventStore(database)

    with closing(sqlite3.connect(database)) as connection:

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
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, [
            (
                "component-active",
                1,
                "primary",
                "perimeter-defense",
                "active",
                "compromised",
                None,
                0,
                TIMESTAMP,
            ),
            (
                "component-standby",
                1,
                "primary",
                "perimeter-defense",
                "standby",
                "healthy",
                "component-active",
                1,
                TIMESTAMP,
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
            "component-active",
            "component-standby",
            "primary",
            1,
            "compromised",
            "PREPARED",
            "Migration regression fixture",
            TIMESTAMP,
            TIMESTAMP,
        ))

        connection.execute("""
            INSERT INTO event_outbox (
                event_id,
                event_data,
                status,
                attempts,
                created_at,
                delivered_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            "event-001",
            "{}",
            "DELIVERED",
            1,
            TIMESTAMP,
            TIMESTAMP,
        ))

        connection.execute("""
            INSERT INTO event_inbox (
                event_id,
                event_data,
                fingerprint,
                accepted_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            "event-001",
            "{}",
            "a" * 64,
            TIMESTAMP,
        ))

        connection.execute("""
            INSERT INTO firewall_action_audit (
                audit_id,
                action_id,
                state,
                action,
                target_ip,
                formation,
                component_id,
                layer_id,
                policy_id,
                operator_id,
                details,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "audit-001",
            "action-001",
            "PROPOSED",
            "BLOCK_HOST",
            "192.0.2.10",
            "primary",
            "component-active",
            1,
            "policy-001",
            None,
            "Migration regression fixture",
            TIMESTAMP,
        ))

        connection.execute("""
            INSERT INTO suricata_eve_checkpoints (
                sensor_id,
                device_id,
                inode_id,
                offset,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            "sensor-001",
            1,
            2,
            100,
            TIMESTAMP,
        ))

        connection.execute("""
            INSERT INTO suricata_processed_records (
                sensor_id,
                device_id,
                inode_id,
                start_offset,
                end_offset,
                record_hash,
                outcome,
                event_id,
                processed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            "sensor-001",
            1,
            2,
            0,
            100,
            "b" * 64,
            "EVENT_CREATED",
            "event-001",
            TIMESTAMP,
        ))

        connection.commit()

    baseline = capture_database(database)

    assert baseline["user_version"] == 0
    assert set(baseline["records"]) == (
        acrr_schema.LEGACY_TABLE_NAMES
    )

    assert all(
        baseline["records"][table]
        for table in acrr_schema.LEGACY_TABLE_NAMES
    )

    return database


def assert_database_integrity(database):
    with closing(sqlite3.connect(database)) as connection:

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchall() == [("ok",)]

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


def test_fresh_database_initializes_version_one(tmp_path):
    database = tmp_path / "fresh.sqlite3"

    store = EventStore(database)

    snapshot = capture_database(database)

    assert snapshot["user_version"] == 1

    assert set(snapshot["records"]) == (
        acrr_schema.LEGACY_TABLE_NAMES
        | acrr_schema.ACRR_TABLE_NAMES
    )

    assert len(snapshot["records"]) == 13

    assert all(
        not records
        for records in snapshot["records"].values()
    )

    assert sum(
        row[0] == "index" and row[3] is not None
        for row in snapshot["schema_objects"]
    ) == 19

    assert sum(
        row[0] == "trigger"
        for row in snapshot["schema_objects"]
    ) == 27

    assert store.get_components() == []

    assert_database_integrity(database)


def test_legacy_migration_preserves_all_records(
    legacy_database,
):
    before = capture_database(legacy_database)

    store = EventStore(legacy_database)

    after = capture_database(legacy_database)

    assert before["user_version"] == 0
    assert after["user_version"] == 1

    for table in acrr_schema.LEGACY_TABLE_NAMES:

        if table == "security_components":

            assert [
                row[:-1]
                for row in after["records"][table]
            ] == before["records"][table]

            assert all(
                row[-1] == 0
                for row in after["records"][table]
            )

        else:

            assert (
                after["records"][table]
                == before["records"][table]
            )

    assert all(
        after["records"][table] == []
        for table in acrr_schema.ACRR_TABLE_NAMES
    )

    assert len(store.get_components()) == 2

    assert len(
        store.get_recovery_records("PREPARED")
    ) == 1

    assert store.get_outbox_status() == {
        "pending": 0,
        "delivered": 1,
    }

    assert_database_integrity(legacy_database)


def test_version_one_initialization_is_idempotent(
    legacy_database,
):
    EventStore(legacy_database)

    with closing(sqlite3.connect(
        legacy_database
    )) as connection:

        connection.execute("""
            UPDATE security_components
            SET component_generation = 7
            WHERE component_id = 'component-active'
        """)

        connection.commit()

    baseline = capture_database(legacy_database)

    with patch(
        "backend.app.core.event_store.migrate_version_zero_to_one",
        side_effect=AssertionError(
            "Unexpected repeated migration"
        ),
    ) as migration:

        for _ in range(3):

            EventStore(legacy_database)

            assert (
                capture_database(legacy_database)
                == baseline
            )

        migration.assert_not_called()


@pytest.mark.parametrize(
    "failure_stage",
    ["schema_creation", "version_advancement"],
)
def test_failed_migration_rolls_back(
    legacy_database,
    failure_stage,
):
    baseline = capture_database(legacy_database)

    if failure_stage == "schema_creation":

        original = (
            acrr_schema.create_defensive_strategy_revisions_schema
        )

        target = (
            "backend.app.core.acrr_schema."
            "create_defensive_strategy_revisions_schema"
        )

    else:

        original = (
            acrr_schema.migrate_version_zero_to_one
        )

        target = (
            "backend.app.core.event_store."
            "migrate_version_zero_to_one"
        )

    def fail(connection):

        original(connection)

        assert connection.in_transaction

        if failure_stage == "version_advancement":

            assert connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0] == 1

        raise RuntimeError("Injected migration failure")

    with patch(target, side_effect=fail):

        with pytest.raises(
            RuntimeError,
            match="Injected migration failure",
        ):
            EventStore(legacy_database)

    assert (
        capture_database(legacy_database)
        == baseline
    )

    assert_database_integrity(legacy_database)

    EventStore(legacy_database)

    assert capture_database(
        legacy_database
    )["user_version"] == 1


def test_failed_fresh_initialization_rolls_back(tmp_path):
    database = tmp_path / "fresh-failure.sqlite3"

    original = acrr_schema.migrate_version_zero_to_one

    def fail(connection):

        original(connection)

        assert connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 1

        raise RuntimeError("Injected fresh initialization failure")

    with patch(
        "backend.app.core.event_store.migrate_version_zero_to_one",
        side_effect=fail,
    ):

        with pytest.raises(
            RuntimeError,
            match="Injected fresh initialization failure",
        ):
            EventStore(database)

    snapshot = capture_database(database)

    assert snapshot["user_version"] == 0
    assert snapshot["schema_objects"] == []
    assert snapshot["records"] == {}


@pytest.mark.parametrize("version", [2, 999])
def test_unsupported_version_rejected(
    legacy_database,
    version,
):
    with closing(sqlite3.connect(
        legacy_database
    )) as connection:

        connection.execute(
            f"PRAGMA user_version = {version}"
        )

        connection.commit()

    baseline = capture_database(legacy_database)

    with pytest.raises(
        RuntimeError,
        match="Unsupported database schema version",
    ):
        EventStore(legacy_database)

    assert (
        capture_database(legacy_database)
        == baseline
    )


@pytest.mark.parametrize(
    "trigger,expected_error",
    [
        (
            "trg_remediation_history_no_update",
            "ACRR schema objects do not match",
        ),
        (
            "trg_firewall_audit_no_update",
            "Required legacy protection objects are missing",
        ),
    ],
)
def test_missing_protection_trigger_rejected(
    tmp_path,
    trigger,
    expected_error,
):
    database = tmp_path / "missing-trigger.sqlite3"

    EventStore(database)

    with closing(sqlite3.connect(database)) as connection:

        connection.execute(
            f'DROP TRIGGER "{trigger}"'
        )

        connection.commit()

    baseline = capture_database(database)

    with pytest.raises(
        RuntimeError,
        match=expected_error,
    ):
        EventStore(database)

    assert capture_database(database) == baseline


@pytest.mark.parametrize(
    "statement,expected_error",
    [
        (
            "CREATE TABLE remediation_journal (invalid TEXT)",
            "Unexpected ACRR tables",
        ),
        (
            "ALTER TABLE security_components "
            "ADD COLUMN component_generation INTEGER",
            "Unexpected component-generation column",
        ),
    ],
)
def test_partial_legacy_schema_rejected(
    legacy_database,
    statement,
    expected_error,
):
    with closing(sqlite3.connect(
        legacy_database
    )) as connection:

        connection.execute(statement)
        connection.commit()

    baseline = capture_database(legacy_database)

    with pytest.raises(
        RuntimeError,
        match=expected_error,
    ):
        EventStore(legacy_database)

    assert (
        capture_database(legacy_database)
        == baseline
    )
