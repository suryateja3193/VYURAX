"""Regression tests for component-generation schema constraints."""

import sqlite3
from contextlib import closing
from unittest.mock import patch

import pytest

from backend.app.core.event_store import EventStore
from backend.app.core.acrr_schema import (
    extend_component_generation_schema,
)


TIMESTAMP = "2026-12-03T12:00:00+00:00"


def insert_component(
    connection,
    component_id="component-001",
):
    """Insert a component using the original legacy columns."""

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
            updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        component_id,
        1,
        "primary",
        "perimeter-defense",
        "active",
        "compromised",
        None,
        0,
        TIMESTAMP,
    ))


def read_columns(connection):
    return tuple(
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(security_components)"
        )
    )


@pytest.fixture
def legacy_connection(tmp_path):
    """Provide an isolated version-0 database connection."""

    database = tmp_path / "legacy-generation.sqlite3"

    with patch(
        "backend.app.core.event_store.migrate_version_zero_to_one",
        return_value=None,
    ):
        EventStore(database)

    with closing(sqlite3.connect(
        database,
        isolation_level=None,
    )) as connection:

        connection.execute("PRAGMA foreign_keys = ON")

        insert_component(connection)

        assert connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 0

        assert len(read_columns(connection)) == 9

        yield connection


@pytest.fixture
def migrated_connection(tmp_path):
    """Provide an isolated version-1 database connection."""

    database = tmp_path / "migrated-generation.sqlite3"

    EventStore(database)

    with closing(sqlite3.connect(
        database,
        isolation_level=None,
    )) as connection:

        connection.execute("PRAGMA foreign_keys = ON")

        insert_component(connection)

        assert connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 1

        yield connection


def test_extension_preserves_legacy_component_attributes(
    legacy_connection,
):
    before = legacy_connection.execute("""
        SELECT *
        FROM security_components
    """).fetchone()

    legacy_connection.execute("BEGIN IMMEDIATE")

    extend_component_generation_schema(
        legacy_connection
    )

    after = legacy_connection.execute("""
        SELECT *
        FROM security_components
    """).fetchone()

    assert after[:-1] == before
    assert after[-1] == 0

    assert len(read_columns(legacy_connection)) == 10

    assert legacy_connection.execute(
        "PRAGMA user_version"
    ).fetchone()[0] == 0

    assert legacy_connection.in_transaction

    legacy_connection.rollback()


def test_extension_rolls_back_completely(
    legacy_connection,
):
    original_columns = read_columns(
        legacy_connection
    )

    original_records = legacy_connection.execute("""
        SELECT *
        FROM security_components
    """).fetchall()

    legacy_connection.execute("BEGIN IMMEDIATE")

    extend_component_generation_schema(
        legacy_connection
    )

    legacy_connection.execute("""
        UPDATE security_components
        SET component_generation = 10
    """)

    legacy_connection.rollback()

    assert read_columns(
        legacy_connection
    ) == original_columns

    assert legacy_connection.execute("""
        SELECT *
        FROM security_components
    """).fetchall() == original_records

    assert legacy_connection.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]


def test_invalid_connection_rejected():
    with pytest.raises(
        TypeError,
        match="valid SQLite connection",
    ):
        extend_component_generation_schema(None)


def test_extension_requires_active_transaction(
    legacy_connection,
):
    with pytest.raises(
        RuntimeError,
        match="active transaction",
    ):
        extend_component_generation_schema(
            legacy_connection
        )


def test_extension_requires_foreign_key_enforcement(
    legacy_connection,
):
    legacy_connection.execute(
        "PRAGMA foreign_keys = OFF"
    )

    legacy_connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        RuntimeError,
        match="foreign-key enforcement",
    ):
        extend_component_generation_schema(
            legacy_connection
        )

    legacy_connection.rollback()


def test_extension_rejects_version_one_database(
    migrated_connection,
):
    migrated_connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        RuntimeError,
        match="legacy schema version 0",
    ):
        extend_component_generation_schema(
            migrated_connection
        )

    migrated_connection.rollback()


def test_duplicate_generation_extension_rejected(
    legacy_connection,
):
    legacy_connection.execute("BEGIN IMMEDIATE")

    extend_component_generation_schema(
        legacy_connection
    )

    with pytest.raises(
        RuntimeError,
        match="Unexpected component-generation column",
    ):
        extend_component_generation_schema(
            legacy_connection
        )

    legacy_connection.rollback()


def test_unexpected_legacy_column_rejected(
    legacy_connection,
):
    legacy_connection.execute("BEGIN IMMEDIATE")

    legacy_connection.execute("""
        ALTER TABLE security_components
        ADD COLUMN unexpected_column TEXT
    """)

    with pytest.raises(
        RuntimeError,
        match="Unexpected legacy security_components",
    ):
        extend_component_generation_schema(
            legacy_connection
        )

    legacy_connection.rollback()


@pytest.mark.parametrize(
    "generation",
    [
        -1,
        1.5,
        None,
        "invalid",
        b"invalid",
    ],
    ids=[
        "negative",
        "fractional",
        "null",
        "non_numeric",
        "binary",
    ],
)
def test_invalid_component_generation_rejected(
    migrated_connection,
    generation,
):
    with pytest.raises(sqlite3.IntegrityError):

        migrated_connection.execute("""
            UPDATE security_components
            SET component_generation = ?
            WHERE component_id = 'component-001'
        """, (generation,))

    assert migrated_connection.execute("""
        SELECT component_generation
        FROM security_components
        WHERE component_id = 'component-001'
    """).fetchone() == (0,)


@pytest.mark.parametrize(
    "generation",
    [0, 1, 9223372036854775807],
    ids=[
        "zero",
        "positive",
        "maximum_sqlite_integer",
    ],
)
def test_valid_component_generation_accepted(
    migrated_connection,
    generation,
):
    migrated_connection.execute("""
        UPDATE security_components
        SET component_generation = ?
        WHERE component_id = 'component-001'
    """, (generation,))

    assert migrated_connection.execute("""
        SELECT component_generation,
               typeof(component_generation)
        FROM security_components
        WHERE component_id = 'component-001'
    """).fetchone() == (
        generation,
        "integer",
    )


def test_legacy_insert_receives_default_generation(
    migrated_connection,
):
    insert_component(
        migrated_connection,
        "component-002",
    )

    assert migrated_connection.execute("""
        SELECT component_generation
        FROM security_components
        WHERE component_id = 'component-002'
    """).fetchone() == (0,)


def test_generation_column_metadata(
    migrated_connection,
):
    columns = migrated_connection.execute(
        "PRAGMA table_xinfo(security_components)"
    ).fetchall()

    assert len(columns) == 10

    assert columns[-1][1:] == (
        "component_generation",
        "INTEGER",
        1,
        "0",
        0,
        0,
    )


def test_generation_update_preserves_component_trust_state(
    migrated_connection,
):
    before = migrated_connection.execute("""
        SELECT *
        FROM security_components
        WHERE component_id = 'component-001'
    """).fetchone()

    migrated_connection.execute("""
        UPDATE security_components
        SET component_generation = 5
        WHERE component_id = 'component-001'
    """)

    after = migrated_connection.execute("""
        SELECT *
        FROM security_components
        WHERE component_id = 'component-001'
    """).fetchone()

    assert after[:-1] == before[:-1]
    assert after[-1] == 5

    assert migrated_connection.execute("""
        SELECT status, config_verified
        FROM security_components
        WHERE component_id = 'component-001'
    """).fetchone() == (
        "compromised",
        0,
    )
