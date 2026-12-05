"""Permanent read-only ACRR monitoring regression."""

import hashlib
import json
import sqlite3

from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.app.core.event_store import EventStore

from backend.app.core.acrr_monitoring import (
    ACRRMonitoringReader,
    _approval_metadata,
    _evidence_metadata,
)

from backend.app.core.orchestration_journal import (
    JournalState,
)

from backend.app.models.acrr_models import (
    ApprovalDecision,
    VerificationOutcome,
    VerificationType,
)

from test_operation_ownership import (
    database,
    _prepare_retrieval_fixture,
    _ownership_inventory,
    _assert_database_integrity,
)

from test_quarantine_integration import integration_case
from test_orchestration_engine import engine_case

from test_orchestration_journal import (
    journal_case,
    execute,
)


@pytest.fixture
def empty_reader(tmp_path):

    store = EventStore(
        tmp_path / "empty-monitoring.sqlite3"
    )

    return store, ACRRMonitoringReader(store)


@pytest.fixture
def remediation_reader(database):

    connection, store = _prepare_retrieval_fixture(
        database
    )

    return {
        "connection": connection,
        "store": store,
        "reader": ACRRMonitoringReader(store),
    }


def fingerprint(path):

    return hashlib.sha256(
        Path(path).read_bytes()
    ).hexdigest()


def test_empty_monitoring_sources(empty_reader):

    store, reader = empty_reader

    before = fingerprint(store.database_path)

    snapshot = reader.snapshot()

    assert snapshot["read_only"] is True

    assert snapshot["operational_authorization"] is False

    assert snapshot["available_sources"] == 4
    assert snapshot["total_sources"] == 5

    for name in (
        "remediations",
        "verification_evidence",
        "approvals",
        "ownership",
    ):

        assert snapshot["sources"][name]["status"] == (
            "available"
        )

    assert snapshot["sources"]["remediations"]["data"][
        "total"
    ] == 0

    assert snapshot["sources"]["orchestration"] == {
        "status": "unavailable",
        "data": None,
        "error": "LABORATORY_JOURNAL_NOT_CONFIGURED",
    }

    assert fingerprint(store.database_path) == before

    json.dumps(snapshot, allow_nan=False)


def test_validated_remediation_and_history(remediation_reader):

    case = remediation_reader

    before = _ownership_inventory(case["connection"])

    snapshot = case["reader"].snapshot()

    source = snapshot["sources"]["remediations"]

    assert source["status"] == "available"

    data = source["data"]

    assert data["total"] == 1
    assert data["unresolved"] == 1
    assert data["state_counts"]["PREPARED"] == 1

    record = data["records"][0]

    assert record["remediation_id"] == "retrieval-test"
    assert record["state"] == "PREPARED"
    assert record["terminal"] is False
    assert record["lifecycle_sequence"] == 1

    assert len(record["history"]) == 1
    assert record["history"][0]["new_state"] == "PREPARED"

    assert "reason" not in record
    assert "actor_id" not in record["history"][0]

    assert _ownership_inventory(
        case["connection"]
    ) == before

    _assert_database_integrity(case["connection"])


def test_validated_ownership_visibility(remediation_reader):

    case = remediation_reader

    source = case["reader"].snapshot()["sources"][
        "ownership"
    ]

    assert source["status"] == "available"

    assert source["data"]["unresolved_remediations"] == 1

    assert source["data"]["records"][0][
        "remediation_id"
    ] == "retrieval-test"

    assert source["data"]["records"][0][
        "claim_validation"
    ] == "STRUCTURALLY_VALID"


def test_read_only_transaction_guards(empty_reader):

    _, reader = empty_reader

    with reader._transaction() as connection:

        assert connection.in_transaction

        assert connection.execute(
            "PRAGMA query_only"
        ).fetchone()[0] == 1

        assert connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] == 1

        with pytest.raises(sqlite3.OperationalError):

            connection.execute(
                "CREATE TABLE monitoring_write_probe(id INTEGER)"
            )

        # The SQLite URI itself must enforce read-only access
        # even if query_only is disabled in this test.

        connection.execute("PRAGMA query_only = OFF")

        with pytest.raises(sqlite3.OperationalError):

            connection.execute(
                "CREATE TABLE monitoring_write_probe(id INTEGER)"
            )


def test_missing_ownership_reported_invalid(remediation_reader):

    case = remediation_reader

    with closing(case["store"]._connect()) as connection:

        connection.execute(
            "DELETE FROM component_operation_claims"
        )

    before = _ownership_inventory(case["connection"])

    snapshot = case["reader"].snapshot()

    assert snapshot["sources"]["ownership"]["status"] == (
        "invalid"
    )

    assert snapshot["sources"]["ownership"]["data"] is None

    assert snapshot["operational_authorization"] is False

    assert _ownership_inventory(
        case["connection"]
    ) == before


def test_orchestration_validation_metadata(journal_case):

    case = journal_case

    execute(case)

    reader = ACRRMonitoringReader(case["store"], laboratory_root=Path(case["store"].database_path).parent)

    before = case["journal"].inventory()

    source = reader.snapshot()["sources"][
        "orchestration"
    ]

    assert source["status"] == "available"

    assert source["data"]["classification"] == (
        "CONTROLLED_LABORATORY"
    )

    assert source["data"]["total"] == 1

    record = source["data"]["records"][0]

    assert record["state"] == "VALIDATED"
    assert record["mode"] == "SIMULATION"
    assert record["authorization_established"] is False

    assert "request_nonce" not in record
    assert "actor_id" not in record
    assert "context_digest" not in record

    assert case["journal"].inventory() == before


@pytest.mark.parametrize(
    "state",
    [
        JournalState.PREPARED,
        JournalState.DISPATCHING,
    ],
)
def test_monitoring_does_not_recover_or_execute(
    journal_case,
    state,
):

    case = journal_case

    journal = case["journal"]

    now = case["arguments"]["assessment_time"]

    with journal._transaction() as connection:

        journal._reserve(
            connection,
            case["intent"],
            now,
        )

        if state is JournalState.DISPATCHING:

            journal._transition(
                connection,
                case["request"].request_id,
                JournalState.PREPARED,
                JournalState.DISPATCHING,
                now,
            )

    before = journal.inventory()

    source = ACRRMonitoringReader(case["store"], laboratory_root=Path(case["store"].database_path).parent).snapshot()["sources"]["orchestration"]

    assert source["status"] == "available"

    assert source["data"]["records"][0][
        "state"
    ] == state.value

    assert journal.inventory() == before


def test_monitoring_reports_corrupted_journal(journal_case):

    case = journal_case

    execute(case)

    with closing(case["store"]._connect()) as connection:

        connection.execute(
            """
            UPDATE laboratory_orchestration_journal
            SET row_digest = ?
            """,
            ("0" * 64,),
        )

    source = ACRRMonitoringReader(case["store"], laboratory_root=Path(case["store"].database_path).parent).snapshot()["sources"]["orchestration"]

    assert source == {
        "status": "invalid",
        "data": None,
        "error": "SOURCE_VALIDATION_FAILED",
    }


def test_monitoring_rejects_database_substitution(empty_reader):

    store, reader = empty_reader

    original = Path(store.database_path)

    moved = original.with_name(
        "original-monitoring.sqlite3"
    )

    original.rename(moved)

    try:

        EventStore(original)

        snapshot = reader.snapshot()

        assert snapshot["available_sources"] == 0

        assert all(
            source["status"] == "unavailable"
            for source in snapshot["sources"].values()
        )

    finally:

        original.unlink()
        moved.rename(original)


def test_missing_database_not_created(empty_reader):

    store, reader = empty_reader

    path = Path(store.database_path)

    path.unlink()

    snapshot = reader.snapshot()

    assert snapshot["available_sources"] == 0
    assert not path.exists()


def test_invalid_dependency_denied():

    with pytest.raises(ValueError):

        ACRRMonitoringReader(object())


def test_monitoring_source_capacity(
    remediation_reader,
    monkeypatch,
):

    import backend.app.core.acrr_monitoring as monitoring

    case = remediation_reader

    monkeypatch.setattr(
        monitoring,
        "MAX_MONITORING_RECORDS",
        0,
    )

    source = case["reader"].snapshot()["sources"][
        "remediations"
    ]

    assert source["status"] == "invalid"
    assert source["data"] is None


def test_evidence_projection_excludes_sensitive_fields():

    now = datetime.now(timezone.utc)

    evidence = SimpleNamespace(
        verification_id="verification",
        verification_run_id="run",
        remediation_id="remediation",
        verification_type=next(iter(VerificationType)),
        result=next(iter(VerificationOutcome)),
        verified_at=now - timedelta(minutes=2),
        expires_at=now - timedelta(minutes=1),
        attestation="SECRET_ATTESTATION",
        details="SECRET_EVIDENCE_DETAILS",
        attestation_key_id="SECRET_KEY_ID",
        verifier_id="SECRET_VERIFIER_ID",
    )

    result = _evidence_metadata(evidence, now)

    serialized = json.dumps(result)

    assert "SECRET_" not in serialized

    assert result["expired_at_collection"] is True

    assert result["authentication_established"] is False

    assert result["authorization_established"] is False


@pytest.mark.parametrize(
    "disposition",
    [
        "REVOKED",
        "CONSUMED",
        "NOT_YET_EFFECTIVE",
        "EXPIRED",
        "RECORDED",
    ],
)
def test_approval_projection_and_disposition(disposition):

    now = datetime.now(timezone.utc)

    approval = SimpleNamespace(
        approval_id="approval",
        remediation_id="remediation",
        verification_run_id="verification-run",
        decision=next(iter(ApprovalDecision)),
        approved_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(minutes=1),
        consumed_at=None,
        revoked_at=None,
        authorization_proof="SECRET_AUTHORIZATION",
        operator_id="SECRET_OPERATOR",
        authorization_key_id="SECRET_KEY_ID",
        reason="SECRET_REASON",
    )

    if disposition == "REVOKED":

        approval.revoked_at = now

    elif disposition == "CONSUMED":

        approval.consumed_at = now

    elif disposition == "NOT_YET_EFFECTIVE":

        approval.approved_at = now + timedelta(seconds=5)

    elif disposition == "EXPIRED":

        approval.expires_at = now

    result = _approval_metadata(approval, now)

    assert result["disposition"] == disposition

    assert result["authentication_established"] is False

    assert result["authorization_established"] is False

    assert "SECRET_" not in json.dumps(result)


def test_monitoring_result_is_detached(remediation_reader):

    reader = remediation_reader["reader"]

    first = reader.snapshot()

    first["sources"]["remediations"]["data"][
        "records"
    ].clear()

    second = reader.snapshot()

    assert len(second["sources"]["remediations"]["data"][
        "records"
    ]) == 1
