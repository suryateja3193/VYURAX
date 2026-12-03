"""Regression tests for ACRR schema validation and fail-closed startup."""

import sqlite3
from contextlib import closing
from unittest.mock import patch

import pytest

from backend.app.core import acrr_schema
from backend.app.core.event_store import EventStore


TIMESTAMP = "2026-12-03T12:00:00+00:00"


@pytest.fixture
def database(tmp_path):
    """Provide an isolated version-1 database."""

    path = tmp_path / "schema-validation.sqlite3"

    EventStore(path)

    with closing(sqlite3.connect(path)) as connection:

        connection.execute("""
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
        """, (
            "component-001",
            1,
            "primary",
            "perimeter-defense",
            "active",
            "healthy",
            None,
            1,
            TIMESTAMP,
            5,
        ))

        connection.commit()

    return path


@pytest.fixture
def connection(database):
    with closing(sqlite3.connect(
        database,
        isolation_level=None,
    )) as connection:

        connection.execute("PRAGMA foreign_keys = ON")

        yield connection


def capture_database(database):
    """Capture persisted schema, versions and application records."""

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


def assert_initialization_rejected(
    database,
    expected_error,
):
    """Reject invalid initialization without silently repairing data."""

    before = capture_database(database)

    with pytest.raises(
        RuntimeError,
        match=expected_error,
    ):
        EventStore(database)

    assert capture_database(database) == before


def test_schema_validator_rejects_invalid_connection():
    with pytest.raises(TypeError):
        acrr_schema.validate_version_one_schema(None)


def test_schema_validator_requires_transaction(connection):
    with pytest.raises(
        RuntimeError,
        match="active transaction",
    ):
        acrr_schema.validate_version_one_schema(connection)


def test_schema_validator_requires_foreign_keys(connection):
    connection.execute("PRAGMA foreign_keys = OFF")
    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        RuntimeError,
        match="foreign-key enforcement",
    ):
        acrr_schema.validate_version_one_schema(connection)

    connection.rollback()


def test_version_reader_rejects_invalid_connection():
    with pytest.raises(TypeError):
        acrr_schema.read_supported_schema_version(None)


def test_version_reader_requires_transaction(connection):
    with pytest.raises(RuntimeError):
        acrr_schema.read_supported_schema_version(connection)


@pytest.mark.parametrize("version", [0, 1])
def test_supported_schema_version_accepted(
    connection,
    version,
):
    connection.execute("BEGIN IMMEDIATE")

    connection.execute(
        f"PRAGMA user_version = {version}"
    )

    assert (
        acrr_schema.read_supported_schema_version(
            connection
        ) == version
    )

    connection.rollback()


@pytest.mark.parametrize("version", [2, 999])
def test_unsupported_schema_version_rejected(
    connection,
    version,
):
    connection.execute("BEGIN IMMEDIATE")

    connection.execute(
        f"PRAGMA user_version = {version}"
    )

    with pytest.raises(
        RuntimeError,
        match="Unsupported database schema version",
    ):
        acrr_schema.read_supported_schema_version(
            connection
        )

    connection.rollback()


def test_staged_version_zero_schema_can_be_validated(tmp_path):
    database = tmp_path / "staged-migration.sqlite3"

    with patch(
        "backend.app.core.event_store.migrate_version_zero_to_one",
        return_value=None,
    ):
        EventStore(database)

    before = capture_database(database)

    assert before["user_version"] == 0

    with closing(sqlite3.connect(
        database,
        isolation_level=None,
    )) as connection:

        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")

        acrr_schema.extend_component_generation_schema(
            connection
        )

        creators = (
            acrr_schema.create_remediation_journal_schema,
            acrr_schema.create_remediation_history_schema,
            acrr_schema.create_verification_evidence_schema,
            acrr_schema.create_reintegration_approval_schema,
            acrr_schema.create_component_operation_claims_schema,
            acrr_schema.create_defensive_strategy_revisions_schema,
        )

        for create_schema in creators:
            create_schema(connection)

        acrr_schema.validate_version_one_schema(connection)

        assert connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 0

        assert connection.in_transaction

        connection.rollback()

    assert capture_database(database) == before


def test_repeated_validation_does_not_modify_database(
    database,
    connection,
):
    before = capture_database(database)

    connection.execute("BEGIN IMMEDIATE")

    changes_before = connection.total_changes

    for _ in range(3):
        acrr_schema.validate_version_one_schema(connection)

    assert connection.total_changes == changes_before

    assert connection.in_transaction

    connection.commit()

    assert capture_database(database) == before


@pytest.mark.parametrize(
    "statements,expected_error",
    [
        pytest.param(
            ["DROP TABLE defensive_strategy_revisions"],
            "Required database tables are missing",
            id="missing_acrr_table",
        ),
        pytest.param(
            ["DROP TABLE event_inbox"],
            "Required database tables are missing",
            id="missing_legacy_table",
        ),
        pytest.param(
            ["DROP INDEX idx_remediation_journal_state"],
            "ACRR schema objects do not match",
            id="missing_acrr_index",
        ),
        pytest.param(
            ["DROP TRIGGER trg_remediation_history_no_update"],
            "ACRR schema objects do not match",
            id="missing_acrr_trigger",
        ),
        pytest.param(
            [
                "DROP TRIGGER trg_strategy_revision_no_delete",
                """
                CREATE TRIGGER trg_strategy_revision_no_delete
                BEFORE DELETE ON defensive_strategy_revisions
                BEGIN
                    SELECT 1;
                END
                """,
            ],
            "ACRR schema objects do not match",
            id="modified_security_trigger",
        ),
        pytest.param(
            [
                """
                CREATE INDEX unexpected_acrr_index
                ON remediation_journal(reason)
                """,
            ],
            "ACRR schema objects do not match",
            id="unexpected_acrr_index",
        ),
        pytest.param(
            [
                "ALTER TABLE security_components "
                "ADD COLUMN unexpected_column TEXT",
            ],
            "Unexpected version-1 security_components",
            id="unexpected_component_column",
        ),
        pytest.param(
            [
                "ALTER TABLE security_components "
                "RENAME COLUMN component_generation "
                "TO invalid_generation",
            ],
            "Unexpected version-1 security_components",
            id="renamed_generation_column",
        ),
        pytest.param(
            [
                "DROP INDEX "
                "idx_security_components_formation_layer",
            ],
            "Required legacy protection objects are missing",
            id="missing_legacy_index",
        ),
    ],
)
def test_invalid_schema_rejected_without_repair(
    database,
    statements,
    expected_error,
):
    with closing(sqlite3.connect(database)) as connection:

        for statement in statements:
            connection.execute(statement)

        connection.commit()

    assert_initialization_rejected(
        database,
        expected_error,
    )


@pytest.mark.parametrize(
    "statement,expected_error",
    [
        pytest.param(
            """
            UPDATE security_components
            SET component_generation = -1
            """,
            "Invalid persisted component generations",
            id="invalid_component_generation",
        ),
        pytest.param(
            """
            UPDATE security_components
            SET status = 'invalid-status'
            """,
            "Database structural integrity validation failed",
            id="invalid_component_status",
        ),
    ],
)
def test_invalid_persisted_data_rejected(
    database,
    statement,
    expected_error,
):
    with closing(sqlite3.connect(database)) as connection:

        # Deliberately bypass CHECK constraints only in this
        # isolated fixture to simulate persisted invalid data.
        connection.execute(
            "PRAGMA ignore_check_constraints = ON"
        )

        connection.execute(statement)

        connection.commit()

        connection.execute(
            "PRAGMA ignore_check_constraints = OFF"
        )

    assert_initialization_rejected(
        database,
        expected_error,
    )


def test_orphaned_history_record_rejected(database):
    with closing(sqlite3.connect(database)) as connection:

        # Deliberately bypass referential integrity in an
        # isolated fixture to simulate an orphaned record.
        connection.execute("PRAGMA foreign_keys = OFF")

        connection.execute("""
            INSERT INTO remediation_state_history (
                remediation_id,
                transition_sequence,
                previous_state,
                new_state,
                reason,
                actor_id,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            "missing-remediation",
            1,
            None,
            "PREPARED",
            "Controlled referential-integrity fixture",
            "test-system",
            TIMESTAMP,
        ))

        connection.commit()

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    assert_initialization_rejected(
        database,
        "Database foreign-key violations detected",
    )
