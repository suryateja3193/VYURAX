"""Populated historical monitoring integration regression.

All data is generated through disposable laboratory fixtures.
Monitoring never executes remediation or authorizes trust.
"""

from pathlib import Path
import json

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.acrr_monitoring import (
    ACRRMonitoringReader,
)

from backend.app.core.orchestration_policy import (
    LaboratoryExecutionIntent,
)

from backend.app.models.acrr_models import (
    RemediationState,
    VerificationOutcome,
)

from test_operation_ownership import (
    database,
    _prepare_evidence_persistence_fixture,
    _verification_evidence_fixture,
    _commit_retrieval_evidence,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)

from test_verification_binding import binding_case

from test_approval_transactions import (
    prepared_approval_case,
    transaction_case,
    persist,
    revoke,
    consume,
)

from test_quarantine_integration import integration_case
from test_orchestration_engine import engine_case
from test_orchestration_journal import journal_case, execute

from test_acrr_monitoring import (
    remediation_reader,
    fingerprint,
)


@pytest.mark.parametrize(
    "outcome",
    list(VerificationOutcome),
)
def test_populated_durable_verification_evidence(
    database,
    outcome,
):

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(
        record,
        result=outcome,
    )

    _commit_retrieval_evidence(
        connection,
        store,
        record,
        evidence,
    )

    before = _evidence_persistence_inventory(
        connection
    )

    before_hash = fingerprint(store.database_path)

    snapshot = ACRRMonitoringReader(store).snapshot()

    source = snapshot["sources"][
        "verification_evidence"
    ]

    assert source["status"] == "available"

    assert source["data"]["total"] == 1

    result = source["data"]["records"][0]

    assert result["verification_id"] == (
        evidence.verification_id
    )

    assert result["verification_run_id"] == (
        evidence.verification_run_id
    )

    assert result["remediation_id"] == (
        record.remediation_id
    )

    assert result["result"] == outcome.value

    assert result["authentication_established"] is False

    assert result["authorization_established"] is False

    serialized = json.dumps(snapshot)

    assert evidence.attestation not in serialized
    assert evidence.details not in serialized
    assert evidence.attestation_key_id not in serialized
    assert evidence.verifier_id not in serialized

    assert _evidence_persistence_inventory(
        connection
    ) == before

    assert fingerprint(store.database_path) == before_hash

    _assert_database_integrity(connection)


@pytest.mark.parametrize(
    "disposition",
    ["RECORDED", "REVOKED", "CONSUMED"],
)
def test_populated_durable_approval_monitoring(
    transaction_case,
    disposition,
):

    case = transaction_case

    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        persist(case)

        if disposition == "REVOKED":

            revoke(case)

        elif disposition == "CONSUMED":

            consume(case)

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    before = _evidence_persistence_inventory(
        connection
    )

    before_hash = fingerprint(
        case["store"].database_path
    )

    snapshot = ACRRMonitoringReader(
        case["store"]
    ).snapshot()

    evidence = snapshot["sources"][
        "verification_evidence"
    ]

    approvals = snapshot["sources"]["approvals"]

    assert evidence["status"] == "available"
    assert evidence["data"]["total"] == 6

    assert approvals["status"] == "available"
    assert approvals["data"]["total"] == 1

    result = approvals["data"]["records"][0]

    assert result["approval_id"] == (
        case["approval"].approval_id
    )

    assert result["decision"] == (
        case["approval"].decision.value
    )

    assert result["disposition"] == disposition

    assert result["authentication_established"] is False
    assert result["authorization_established"] is False

    serialized = json.dumps(snapshot)

    assert case["approval"].authorization_proof not in serialized

    assert case["approval"].operator_id not in serialized

    assert case["approval"].authorization_key_id not in serialized

    assert case["approval"].reason not in serialized

    assert _evidence_persistence_inventory(
        connection
    ) == before

    assert fingerprint(
        case["store"].database_path
    ) == before_hash

    _assert_database_integrity(connection)


def test_populated_evidence_and_approval_share_snapshot(
    transaction_case,
):

    case = transaction_case

    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        persist(case)

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    before = _evidence_persistence_inventory(
        connection
    )

    snapshot = ACRRMonitoringReader(
        case["store"]
    ).snapshot()

    sources = snapshot["sources"]

    assert sources["remediations"]["status"] == (
        "available"
    )

    assert sources["ownership"]["status"] == "available"

    evidence = sources["verification_evidence"][
        "data"
    ]["records"]

    approval = sources["approvals"]["data"][
        "records"
    ][0]

    remediation = sources["remediations"]["data"][
        "records"
    ][0]

    assert len(evidence) == 6

    assert remediation["state"] == "AWAITING_APPROVAL"

    assert {
        item["remediation_id"]
        for item in evidence
    } == {remediation["remediation_id"]}

    assert {
        item["verification_run_id"]
        for item in evidence
    } == {approval["verification_run_id"]}

    assert approval["remediation_id"] == (
        remediation["remediation_id"]
    )

    assert snapshot["operational_authorization"] is False

    assert _evidence_persistence_inventory(
        connection
    ) == before


@pytest.mark.parametrize(
    "corruption",
    ["missing-parent", "extra-participant"],
)
def test_complete_acrr_ownership_inventory(
    remediation_reader,
    corruption,
):

    case = remediation_reader

    # Deliberate corruption is restricted to disposable
    # fixture databases. No runtime database is involved.

    with closing(case["store"]._connect()) as connection:

        row = connection.execute(
            """
            SELECT * FROM component_operation_claims
            WHERE operation_type = 'ACRR'
            """
        ).fetchone()

        assert row is not None

        values = dict(row)

        connection.execute("PRAGMA foreign_keys = OFF")

        if corruption == "missing-parent":

            connection.execute(
                "DELETE FROM component_operation_claims"
            )

            values["remediation_id"] = (
                "missing-monitoring-parent"
            )

        else:

            parent = connection.execute(
                """
                SELECT active_component_id
                FROM remediation_journal
                WHERE remediation_id = ?
                """,
                (values["remediation_id"],),
            ).fetchone()

            values["component_id"] = parent[0]

        # Inject an otherwise schema-conforming row to
        # exercise historical ownership validation.

        columns = ", ".join(values)

        placeholders = ", ".join(
            "?" for _ in values
        )

        import sqlite3
        from pathlib import Path

        # This fixture is permitted to operate only within
        # an isolated pytest-generated database directory.
        database_path = Path(
            case["store"].database_path
        ).resolve(strict=True)

        assert database_path.is_relative_to(
            Path("/home/kali/VYURAX-pytest-tmp")
        )

        assert database_path.name != (
            "vyurax-runtime.sqlite3"
        )

        main_database = next(
            row[2]
            for row in connection.execute(
                "PRAGMA database_list"
            )
            if row[1] == "main"
        )

        assert Path(main_database).resolve() == (
            database_path
        )

        statement = (
            f"INSERT INTO component_operation_claims "
            f"({columns}) VALUES ({placeholders})"
        )

        parameters = tuple(values.values())

        # Establish that the actual production safeguard
        # rejects this invalid ownership record.

        with pytest.raises(
            sqlite3.IntegrityError,
            match="Invalid ACRR component operation claim",
        ):

            connection.execute(
                statement,
                parameters,
            )

        # Preserve the complete schema inventory before
        # constructing the deliberately corrupted fixture.

        def schema_inventory():

            return tuple(
                tuple(row)
                for row in connection.execute(
                    """
                    SELECT type, name, tbl_name, sql
                    FROM sqlite_master
                    ORDER BY type, name
                    """
                )
            )

        schema_before = schema_inventory()

        trigger_name = (
            "trg_component_claim_acrr_identity"
        )

        trigger = connection.execute(
            """
            SELECT sql
            FROM sqlite_master
            WHERE type = 'trigger'
              AND name = ?
              AND tbl_name = 'component_operation_claims'
            """,
            (trigger_name,),
        ).fetchone()

        assert trigger is not None

        trigger_sql = trigger["sql"]

        assert (
            "Invalid ACRR component operation claim"
            in trigger_sql
        )

        # Model pre-existing corruption in this disposable
        # test database. Restore the original trigger
        # before committing the synthetic corrupted state.

        connection.execute("BEGIN IMMEDIATE")

        try:

            connection.execute(
                "DROP TRIGGER "
                "trg_component_claim_acrr_identity"
            )

            cursor = connection.execute(
                statement,
                parameters,
            )

            assert cursor.rowcount == 1

            connection.execute(trigger_sql)

            assert schema_inventory() == schema_before

            connection.commit()

        except BaseException:

            connection.rollback()

            raise

        connection.execute("PRAGMA foreign_keys = ON")

        assert connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] == 1

        assert schema_inventory() == schema_before

        # Confirm that the deliberately invalid record
        # actually exists before invoking monitoring.

        injected = connection.execute(
            """
            SELECT component_id, remediation_id
            FROM component_operation_claims
            WHERE component_id = ?
            """,
            (values["component_id"],),
        ).fetchone()

        assert injected is not None

        assert injected["remediation_id"] == (
            values["remediation_id"]
        )

    before = _evidence_persistence_inventory(
        case["connection"]
    )

    source = case["reader"].snapshot()["sources"][
        "ownership"
    ]

    assert source["status"] == "invalid"
    assert source["data"] is None

    assert _evidence_persistence_inventory(
        case["connection"]
    ) == before


@pytest.mark.parametrize(
    "corruption",
    [
        "remediation",
        "recovery",
        "sequence",
        "state",
    ],
)
def test_historical_orchestration_parent_binding(
    journal_case,
    corruption,
):

    case = journal_case

    request = case["request"]

    changes = {}

    if corruption == "remediation":

        changes["remediation_id"] = (
            "missing-monitoring-remediation"
        )

    elif corruption == "recovery":

        changes["recovery_id"] = (
            "missing-monitoring-recovery"
        )

    elif corruption == "sequence":

        changes["expected_sequence"] = 2

    else:

        from backend.app.core.orchestration_policy import (
            OrchestrationAction,
        )

        changes.update({
            "expected_state": RemediationState.QUARANTINED,
            "action": OrchestrationAction.ASSESS_EVIDENCE_PRESERVATION,
        })

    altered_request = replace(
        request,
        **changes,
    )

    altered_intent = LaboratoryExecutionIntent(
        altered_request
    )

    # Insert a structurally valid reservation directly
    # through the laboratory storage contract.
    # It is deliberately not an eligible execution request.

    journal = case["journal"]

    with journal._transaction() as connection:

        journal._reserve(
            connection,
            altered_intent,
            case["arguments"]["assessment_time"],
        )

    before = journal.inventory()

    snapshot = ACRRMonitoringReader(case["store"], laboratory_root=Path(case["store"].database_path).parent).snapshot()

    source = snapshot["sources"]["orchestration"]

    assert source["status"] == "invalid"
    assert source["data"] is None

    assert journal.inventory() == before


def test_valid_historical_orchestration_preserved(
    journal_case,
):

    case = journal_case

    result = execute(case)

    before = case["journal"].inventory()

    snapshot = ACRRMonitoringReader(case["store"], laboratory_root=Path(case["store"].database_path).parent).snapshot()

    source = snapshot["sources"]["orchestration"]

    assert source["status"] == "available"

    assert source["data"]["total"] == 1

    record = source["data"]["records"][0]

    assert record["request_id"] == result.request_id

    assert record["state"] == "VALIDATED"

    assert record["mode"] == "SIMULATION"

    assert record["authorization_established"] is False

    assert case["journal"].inventory() == before


@pytest.mark.parametrize(
    "source_name",
    [
        "verification_evidence",
        "approvals",
        "ownership",
        "orchestration",
    ],
)
def test_dependent_history_capacity_enforced(
    journal_case,
    monkeypatch,
    source_name,
):

    import backend.app.core.acrr_monitoring as monitoring

    case = journal_case

    monkeypatch.setattr(
        monitoring,
        "MAX_MONITORING_HISTORY",
        0,
    )

    snapshot = ACRRMonitoringReader(case["store"], laboratory_root=Path(case["store"].database_path).parent).snapshot()

    source = snapshot["sources"][source_name]

    assert source["status"] == "invalid"

    assert source["data"] is None
