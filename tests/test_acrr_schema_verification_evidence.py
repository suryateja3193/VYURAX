"""Regression tests for immutable ACRR verification evidence."""

import sqlite3
from contextlib import closing

import pytest

from backend.app.core.event_store import EventStore


TIMESTAMP = "2026-12-03T12:00:00+00:00"
EXPIRES_AT = "2026-12-03T13:00:00+00:00"


VERIFICATION_TYPES = (
    "CONFIGURATION_INTEGRITY",
    "SOFTWARE_INTEGRITY",
    "CREDENTIAL_SECURITY",
    "ISOLATION_VERIFICATION",
    "FUNCTIONAL_HEALTH",
    "SECURITY_ASSESSMENT",
)


@pytest.fixture
def connection(tmp_path):
    """Provide an isolated database with verification parent fixtures."""

    database = tmp_path / "verification-evidence.sqlite3"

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
            "VERIFYING",
            3,
            2,
            1,
            "policy-v1",
            "Controlled verification fixture",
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


def make_evidence(**changes):
    """Construct a synthetic verification evidence record."""

    record = {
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
        "details": "Controlled verification evidence fixture",
    }

    record.update(changes)

    return record


def insert_evidence(connection, replace=False, **changes):
    record = make_evidence(**changes)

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
        f"{operation} INTO remediation_verification_evidence "
        f"({fields}) VALUES ({parameters})",
        record,
    )


def read_evidence(connection):
    return connection.execute("""
        SELECT *
        FROM remediation_verification_evidence
        ORDER BY verification_id
    """).fetchall()


@pytest.mark.parametrize(
    "verification_type",
    VERIFICATION_TYPES,
)
def test_supported_verification_category(
    connection,
    verification_type,
):
    insert_evidence(
        connection,
        verification_type=verification_type,
    )

    stored = connection.execute("""
        SELECT verification_type,
               component_generation,
               active_component_generation,
               strategy_generation,
               configuration_digest,
               evidence_digest
        FROM remediation_verification_evidence
    """).fetchone()

    assert stored == (
        verification_type,
        3,
        2,
        1,
        "a" * 64,
        "b" * 64,
    )

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


@pytest.mark.parametrize(
    "result",
    ["PASSED", "FAILED", "INCONCLUSIVE"],
)
def test_supported_verification_outcome(
    connection,
    result,
):
    insert_evidence(connection, result=result)

    assert connection.execute("""
        SELECT result
        FROM remediation_verification_evidence
    """).fetchone() == (result,)


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {"verification_type": "INVALID"},
            id="invalid_verification_type",
        ),
        pytest.param(
            {"result": "INVALID"},
            id="invalid_verification_result",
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
            {"remediation_id": "missing-remediation"},
            id="missing_parent_remediation",
        ),
        pytest.param(
            {"component_id": "missing-component"},
            id="missing_target_component",
        ),
        pytest.param(
            {"active_component_id": "missing-component"},
            id="missing_active_component",
        ),
        pytest.param(
            {
                "component_id": "component-active",
                "active_component_id": "component-target",
            },
            id="reversed_parent_component_identity",
        ),
    ],
)
def test_invalid_evidence_record_rejected(
    connection,
    changes,
):
    with pytest.raises(sqlite3.IntegrityError):
        insert_evidence(connection, **changes)

    assert read_evidence(connection) == []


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
        "short_digest",
        "long_digest",
        "uppercase_digest",
        "non_hexadecimal_digest",
        "embedded_null",
    ],
)
def test_invalid_digest_rejected(
    connection,
    field,
    digest,
):
    with pytest.raises(sqlite3.IntegrityError):
        insert_evidence(
            connection,
            **{field: digest},
        )

    assert read_evidence(connection) == []


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {"verification_run_id": "run-002"},
            id="duplicate_verification_identity",
        ),
        pytest.param(
            {"verification_id": "verification-002"},
            id="duplicate_run_category",
        ),
    ],
)
def test_duplicate_evidence_rejected(
    connection,
    changes,
):
    insert_evidence(connection)

    before = read_evidence(connection)

    with pytest.raises(sqlite3.IntegrityError):
        insert_evidence(connection, **changes)

    assert read_evidence(connection) == before


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param(
            {"verification_run_id": "run-002"},
            id="replace_existing_identity",
        ),
        pytest.param(
            {"verification_id": "verification-002"},
            id="replace_existing_run_category",
        ),
    ],
)
def test_evidence_replacement_rejected(
    connection,
    changes,
):
    insert_evidence(connection)

    before = read_evidence(connection)

    with pytest.raises(sqlite3.IntegrityError):
        insert_evidence(
            connection,
            replace=True,
            **changes,
        )

    assert read_evidence(connection) == before


def test_existing_evidence_update_rejected(connection):
    insert_evidence(connection)

    before = read_evidence(connection)

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute("""
            UPDATE remediation_verification_evidence
            SET result = 'FAILED'
            WHERE verification_id = 'verification-001'
        """)

    assert read_evidence(connection) == before


def test_existing_evidence_deletion_rejected(connection):
    insert_evidence(connection)

    before = read_evidence(connection)

    with pytest.raises(sqlite3.IntegrityError):

        connection.execute("""
            DELETE FROM remediation_verification_evidence
            WHERE verification_id = 'verification-001'
        """)

    assert read_evidence(connection) == before


def test_independent_verification_runs_and_categories(
    connection,
):
    insert_evidence(connection)

    insert_evidence(
        connection,
        verification_id="verification-002",
        verification_type="SOFTWARE_INTEGRITY",
    )

    insert_evidence(
        connection,
        verification_id="verification-003",
        verification_run_id="run-002",
    )

    records = connection.execute("""
        SELECT verification_id,
               verification_run_id,
               verification_type
        FROM remediation_verification_evidence
        ORDER BY verification_id
    """).fetchall()

    assert records == [
        (
            "verification-001",
            "run-001",
            "CONFIGURATION_INTEGRITY",
        ),
        (
            "verification-002",
            "run-001",
            "SOFTWARE_INTEGRITY",
        ),
        (
            "verification-003",
            "run-002",
            "CONFIGURATION_INTEGRITY",
        ),
    ]

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert connection.execute(
        "PRAGMA integrity_check"
    ).fetchall() == [("ok",)]
