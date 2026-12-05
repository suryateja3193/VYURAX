"""Durable, simulation-only orchestration journal tests."""

from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from backend.app.core.event_store import EventStore

from backend.app.core import orchestration_engine

from backend.app.core.orchestration_engine import (
    OrchestrationOutcome,
    validate_durable_orchestration_intent,
)

from backend.app.core.orchestration_journal import (
    JournalState,
    LaboratoryOrchestrationJournal,
    authorize_operational_journal_result,
)

from backend.app.core.orchestration_policy import (
    build_execution_intent,
    build_orchestration_request,
)

from test_operation_ownership import (
    database,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)

from test_quarantine_policy import quarantine_case
from test_quarantine_integration import integration_case

from test_orchestration_engine import engine_case


@pytest.fixture
def journal_case(engine_case):

    case = engine_case

    store = case["store"]

    journal = LaboratoryOrchestrationJournal(
        store,
        laboratory_root=Path(store.database_path).parent,
        initialize=True,
    )

    return {
        **case,
        "journal": journal,
    }


def reopen(case):

    store = EventStore(case["store"].database_path)

    return LaboratoryOrchestrationJournal(
        store,
        laboratory_root=Path(store.database_path).parent,
    )


def execute(case, journal=None, **changes):

    arguments = {
        **case["arguments"],
        "intent": case["intent"],
        "request": case["request"],
        "payload": case["payload"],
    }

    arguments.update(changes)

    selected = case["journal"] if journal is None else journal

    return selected.execute(**arguments)


def test_durable_success_and_reopen(journal_case):

    case = journal_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    adapter_before = case["adapter"].snapshot()

    result = execute(case)

    assert result.outcome is OrchestrationOutcome.VALIDATED

    journal = reopen(case)

    entry = journal.get(result.request_id)

    assert entry.state is JournalState.VALIDATED
    assert entry.result_id == result.result_id
    assert entry.artifact_id == case["plan"].plan_id
    assert entry.intent == case["intent"]

    assert journal.inventory() == (entry,)

    assert journal.recover_interrupted(
        assessment_time=case["arguments"]["assessment_time"]
    ) == ()

    assert _evidence_persistence_inventory(connection) == before
    assert case["adapter"].snapshot() == adapter_before

    _assert_database_integrity(connection)


def test_persistent_duplicate_rejection(journal_case):

    case = journal_case

    first = execute(case)

    journal = reopen(case)

    with pytest.raises(PermissionError):
        execute(case, journal)

    assert journal.get(first.request_id).result_id == first.result_id
    assert len(journal.inventory()) == 1


def test_persistent_interval_conflict(journal_case):

    case = journal_case

    execute(case)

    request = build_orchestration_request(
        **case["arguments"],
        actor_id="laboratory-orchestrator",
        request_nonce="another-request",
    )

    intent = build_execution_intent(
        request,
        **case["arguments"],
    )

    with pytest.raises(PermissionError):

        execute(
            case,
            reopen(case),
            request=request,
            intent=intent,
        )

    assert len(reopen(case).inventory()) == 1


def test_persistent_uncertainty(
    journal_case,
    monkeypatch,
):

    case = journal_case

    before = _evidence_persistence_inventory(
        case["connection"]
    )

    def interrupted(*args, **kwargs):

        raise RuntimeError("Controlled dispatch interruption")

    monkeypatch.setattr(
        orchestration_engine,
        "validate_durable_quarantine_context",
        interrupted,
    )

    with pytest.raises(
        RuntimeError,
        match="Controlled dispatch interruption",
    ):

        execute(case)

    journal = reopen(case)

    entry = journal.get(case["request"].request_id)

    assert entry.state is JournalState.UNCERTAIN
    assert entry.artifact_id is None
    assert entry.result_id is None

    with pytest.raises(PermissionError):
        execute(case, journal)

    assert _evidence_persistence_inventory(
        case["connection"]
    ) == before


@pytest.mark.parametrize(
    "interrupted_state",
    [JournalState.PREPARED, JournalState.DISPATCHING],
)
def test_restart_recovers_interrupted_reservation(
    journal_case,
    interrupted_state,
):

    case = journal_case
    journal = case["journal"]

    now = case["arguments"]["assessment_time"]

    with journal._transaction() as connection:

        validated = validate_durable_orchestration_intent(
            case["store"],
            connection,
            case["intent"],
            case["request"],
            **case["arguments"],
        )

        journal._reserve(connection, validated, now)

        if interrupted_state is JournalState.DISPATCHING:

            journal._transition(
                connection,
                case["request"].request_id,
                JournalState.PREPARED,
                JournalState.DISPATCHING,
                now,
            )

    reopened = reopen(case)

    assert reopened.inventory()[0].state is interrupted_state

    before = _evidence_persistence_inventory(
        case["connection"]
    )

    changed = reopened.recover_interrupted(
        assessment_time=now + timedelta(seconds=1),
    )

    assert len(changed) == 1
    assert changed[0].state is JournalState.UNCERTAIN

    assert reopen(case).inventory() == changed

    assert reopened.recover_interrupted(
        assessment_time=now + timedelta(seconds=2),
    ) == ()

    with pytest.raises(PermissionError):
        execute(case, reopened)

    assert _evidence_persistence_inventory(
        case["connection"]
    ) == before


def test_reservation_transaction_rollback(journal_case):

    case = journal_case
    journal = case["journal"]

    with pytest.raises(RuntimeError, match="Injected rollback"):

        with journal._transaction() as connection:

            journal._reserve(
                connection,
                case["intent"],
                case["arguments"]["assessment_time"],
            )

            raise RuntimeError("Injected rollback")

    assert reopen(case).inventory() == ()

    assert execute(case).outcome is OrchestrationOutcome.VALIDATED


def test_missing_claims_reject_reservation(journal_case):

    case = journal_case
    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        connection.execute(
            "DELETE FROM component_operation_claims"
        )

        connection.commit()

    except BaseException:

        connection.rollback()
        raise

    with pytest.raises(
        (ValueError, RuntimeError, PermissionError)
    ):

        execute(case)

    assert reopen(case).inventory() == ()


def test_expired_request_reject_reservation(journal_case):

    case = journal_case

    with pytest.raises(PermissionError):

        execute(
            case,
            assessment_time=case["request"].expires_at,
        )

    assert reopen(case).inventory() == ()


def test_corrupted_row_rejected(journal_case):

    case = journal_case

    result = execute(case)

    with closing(case["store"]._connect()) as connection:

        connection.execute(
            """
            UPDATE laboratory_orchestration_journal
            SET context_digest = ?
            WHERE request_id = ?
            """,
            ("f" * 64, result.request_id),
        )

    with pytest.raises(RuntimeError, match="digest mismatch"):

        reopen(case).get(result.request_id)


def test_schema_substitution_rejected(journal_case):

    case = journal_case

    with closing(case["store"]._connect()) as connection:

        connection.execute(
            """
            ALTER TABLE laboratory_orchestration_journal
            ADD COLUMN substituted TEXT
            """
        )

    with pytest.raises(RuntimeError, match="schema mismatch"):

        case["journal"].inventory()


def test_operational_authorization_denied(journal_case):

    case = journal_case

    result = execute(case)

    entry = reopen(case).get(result.request_id)

    with pytest.raises(PermissionError):

        authorize_operational_journal_result(entry)


def test_explicit_initialization_required(engine_case):

    case = engine_case
    store = case["store"]
    root = Path(store.database_path).parent

    with pytest.raises(PermissionError):

        LaboratoryOrchestrationJournal(
            store,
            laboratory_root=root,
        )

    LaboratoryOrchestrationJournal(
        store,
        laboratory_root=root,
        initialize=True,
    )

    with pytest.raises(PermissionError):

        LaboratoryOrchestrationJournal(
            store,
            laboratory_root=root,
            initialize=True,
        )


def test_wrong_laboratory_root_denied(
    journal_case,
    tmp_path,
):

    wrong = tmp_path / "unrelated-root"

    wrong.mkdir()

    with pytest.raises(PermissionError):

        LaboratoryOrchestrationJournal(
            journal_case["store"],
            laboratory_root=wrong,
        )


def test_store_path_substitution_denied(journal_case):

    case = journal_case

    store = case["store"]

    original = store.database_path

    try:

        store.database_path = str(
            Path(original).with_name("different.sqlite3")
        )

        with pytest.raises(PermissionError):

            case["journal"].inventory()

    finally:

        store.database_path = original


def test_restart_clock_regression_rolls_back(journal_case):

    case = journal_case
    journal = case["journal"]

    now = case["arguments"]["assessment_time"]

    with journal._transaction() as connection:

        journal._reserve(
            connection,
            case["intent"],
            now,
        )

    with pytest.raises(PermissionError):

        journal.recover_interrupted(
            assessment_time=now - timedelta(seconds=1),
        )

    assert reopen(case).inventory()[0].state is JournalState.PREPARED


def test_invalid_payload_does_not_reserve(journal_case):

    case = journal_case

    with pytest.raises(ValueError):

        execute(case, payload=object())

    assert reopen(case).inventory() == ()
