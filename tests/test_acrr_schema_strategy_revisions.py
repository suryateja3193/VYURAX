"""Regression tests for durable defensive strategy revisions."""

import sqlite3
from contextlib import closing

import pytest

from backend.app.core.event_store import EventStore


TIMESTAMP = "2026-12-03T12:00:00+00:00"
LATER_AT = "2026-12-03T12:10:00+00:00"


@pytest.fixture
def connection(tmp_path):
    """Provide an isolated version-1 database."""

    database = tmp_path / "strategy-revisions.sqlite3"

    EventStore(database)

    with closing(sqlite3.connect(
        database,
        isolation_level=None,
    )) as connection:

        connection.execute("PRAGMA foreign_keys = ON")

        assert connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 1

        assert connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] == 1

        yield connection


def make_revision(**changes):
    """Construct a synthetic strategy revision record."""

    record = {
        "formation": "primary",
        "layer_id": 1,
        "strategy_generation": 0,
        "active_strategy_id": None,
        "configuration_digest": None,
        "updated_at": TIMESTAMP,
    }

    record.update(changes)

    return record


def insert_revision(connection, replace=False, **changes):
    record = make_revision(**changes)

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
        f"{operation} INTO defensive_strategy_revisions "
        f"({fields}) VALUES ({parameters})",
        record,
    )


def update_revision(connection, **changes):
    assignments = ", ".join(
        f"{field} = ?" for field in changes
    )

    connection.execute(
        f"UPDATE defensive_strategy_revisions "
        f"SET {assignments} "
        "WHERE formation = 'primary' "
        "AND layer_id = 1",
        tuple(changes.values()),
    )


def read_revisions(connection):
    return connection.execute("""
        SELECT formation,
               layer_id,
               strategy_generation,
               active_strategy_id,
               configuration_digest,
               updated_at
        FROM defensive_strategy_revisions
        ORDER BY formation, layer_id
    """).fetchall()


def establish_binding(connection):
    insert_revision(connection)

    update_revision(
        connection,
        strategy_generation=1,
        active_strategy_id="strategy-001",
        configuration_digest="a" * 64,
        updated_at=LATER_AT,
    )


def test_initial_unknown_strategy_binding(connection):
    insert_revision(connection)

    assert read_revisions(connection) == [
        (
            "primary",
            1,
            0,
            None,
            None,
            TIMESTAMP,
        ),
    ]


@pytest.mark.parametrize(
    "changes",
    [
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
            {"strategy_generation": -1},
            id="negative_generation",
        ),
        pytest.param(
            {"strategy_generation": 0.5},
            id="fractional_generation",
        ),
        pytest.param(
            {"strategy_generation": None},
            id="null_generation",
        ),
        pytest.param(
            {"active_strategy_id": "strategy-001"},
            id="identity_without_digest",
        ),
        pytest.param(
            {"configuration_digest": "a" * 64},
            id="digest_without_identity",
        ),
        pytest.param(
            {
                "active_strategy_id": "",
                "configuration_digest": "a" * 64,
            },
            id="empty_strategy_identity",
        ),
        pytest.param(
            {
                "active_strategy_id": "strategy-001",
                "configuration_digest": "a" * 63,
            },
            id="short_digest",
        ),
        pytest.param(
            {
                "active_strategy_id": "strategy-001",
                "configuration_digest": "a" * 65,
            },
            id="long_digest",
        ),
        pytest.param(
            {
                "active_strategy_id": "strategy-001",
                "configuration_digest": "A" * 64,
            },
            id="uppercase_digest",
        ),
        pytest.param(
            {
                "active_strategy_id": "strategy-001",
                "configuration_digest": "g" * 64,
            },
            id="non_hexadecimal_digest",
        ),
        pytest.param(
            {
                "active_strategy_id": "strategy-001",
                "configuration_digest": "a" * 64 + chr(0),
            },
            id="embedded_null_in_digest",
        ),
        pytest.param(
            {
                "active_strategy_id": "strategy-001" + chr(0),
                "configuration_digest": "a" * 64,
            },
            id="embedded_null_in_identity",
        ),
        pytest.param(
            {"updated_at": ""},
            id="empty_timestamp",
        ),
    ],
)
def test_invalid_revision_rejected(
    connection,
    changes,
):
    with pytest.raises(sqlite3.IntegrityError):
        insert_revision(connection, **changes)

    assert read_revisions(connection) == []


@pytest.mark.parametrize("replace", [False, True])
def test_duplicate_revision_rejected(
    connection,
    replace,
):
    establish_binding(connection)

    before = read_revisions(connection)

    with pytest.raises(sqlite3.IntegrityError):
        insert_revision(
            connection,
            replace=replace,
        )

    assert read_revisions(connection) == before


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {"strategy_generation": 0},
            id="generation_rollback",
        ),
        pytest.param(
            {"strategy_generation": 3},
            id="generation_skipping",
        ),
        pytest.param(
            {"active_strategy_id": "strategy-002"},
            id="identity_change_without_advancement",
        ),
        pytest.param(
            {"configuration_digest": "b" * 64},
            id="digest_change_without_advancement",
        ),
        pytest.param(
            {
                "formation": "secondary",
                "strategy_generation": 2,
            },
            id="formation_identity_change",
        ),
        pytest.param(
            {
                "layer_id": 2,
                "strategy_generation": 2,
            },
            id="layer_identity_change",
        ),
        pytest.param(
            {"strategy_generation": 1},
            id="unchanged_generation",
        ),
    ],
)
def test_invalid_revision_update_rejected(
    connection,
    changes,
):
    establish_binding(connection)

    before = read_revisions(connection)

    with pytest.raises(sqlite3.IntegrityError):
        update_revision(connection, **changes)

    assert read_revisions(connection) == before


def test_revision_deletion_rejected(connection):
    establish_binding(connection)

    before = read_revisions(connection)

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute("""
            DELETE FROM defensive_strategy_revisions
            WHERE formation = 'primary'
              AND layer_id = 1
        """)

    assert read_revisions(connection) == before


def test_valid_strategy_revision_progression(connection):
    establish_binding(connection)

    assert read_revisions(connection)[0][2:5] == (
        1,
        "strategy-001",
        "a" * 64,
    )

    update_revision(
        connection,
        strategy_generation=2,
        active_strategy_id="strategy-002",
        configuration_digest="b" * 64,
        updated_at=LATER_AT,
    )

    assert read_revisions(connection)[0][2:5] == (
        2,
        "strategy-002",
        "b" * 64,
    )

    update_revision(
        connection,
        strategy_generation=3,
        active_strategy_id=None,
        configuration_digest=None,
        updated_at=LATER_AT,
    )

    assert read_revisions(connection)[0][2:5] == (
        3,
        None,
        None,
    )


def test_invalidated_generation_cannot_be_reset(connection):
    establish_binding(connection)

    update_revision(
        connection,
        strategy_generation=2,
        active_strategy_id=None,
        configuration_digest=None,
    )

    before = read_revisions(connection)

    with pytest.raises(sqlite3.IntegrityError):
        update_revision(
            connection,
            strategy_generation=0,
        )

    assert read_revisions(connection) == before


def test_all_formation_layer_revisions_are_independent(
    connection,
):
    for formation in ("primary", "secondary"):

        for layer_id in range(1, 9):

            insert_revision(
                connection,
                formation=formation,
                layer_id=layer_id,
            )

    assert len(read_revisions(connection)) == 16

    update_revision(
        connection,
        strategy_generation=1,
        active_strategy_id="strategy-001",
        configuration_digest="a" * 64,
        updated_at=LATER_AT,
    )

    records = read_revisions(connection)

    assert len(records) == 16

    for record in records:

        formation, layer_id, generation = record[:3]

        if (formation, layer_id) == ("primary", 1):

            assert generation == 1
            assert record[3] == "strategy-001"
            assert record[4] == "a" * 64

        else:

            assert generation == 0
            assert record[3] is None
            assert record[4] is None

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]


def test_strategy_revision_update_rolls_back(connection):
    establish_binding(connection)

    before = read_revisions(connection)

    connection.execute("BEGIN IMMEDIATE")

    update_revision(
        connection,
        strategy_generation=2,
        active_strategy_id="strategy-002",
        configuration_digest="b" * 64,
    )

    assert read_revisions(connection)[0][2:5] == (
        2,
        "strategy-002",
        "b" * 64,
    )

    connection.rollback()

    assert read_revisions(connection) == before
