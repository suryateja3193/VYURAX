"""Security regression for controlled laboratory orchestration."""

import shutil
import sqlite3

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from threading import Barrier

import pytest

from backend.app.core.event_store import EventStore

from backend.app.core.orchestration_coordinator import (
    LaboratoryOrchestrationCoordinator,
)

from backend.app.core.orchestration_engine import (
    OrchestrationOutcome,
)

from backend.app.core.orchestration_journal import (
    JournalState,
    LaboratoryOrchestrationJournal,
)

from backend.app.core.orchestration_policy import (
    LaboratoryExecutionIntent,
    build_execution_intent,
    build_orchestration_request,
)

from test_operation_ownership import (
    database,
    _ownership_inventory,
    _assert_database_integrity,
)

from test_quarantine_integration import integration_case
from test_orchestration_engine import engine_case

from test_orchestration_journal import (
    journal_case,
    execute,
    reopen,
)

from test_orchestration_coordinator import (
    handoff_case,
    prepare,
)


def reopen_coordinator(case):

    store = EventStore(case["store"].database_path)

    journal = LaboratoryOrchestrationJournal(
        store,
        laboratory_root=Path(store.database_path).parent,
    )

    return LaboratoryOrchestrationCoordinator(journal)


def test_atomic_handoff_rolls_back_after_preparation(
    handoff_case,
    monkeypatch,
):

    case = handoff_case

    before = _ownership_inventory(case["connection"])

    original = (
        EventStore._create_remediation_record_in_transaction
    )

    def fail_after_preparation(self, *args, **kwargs):

        result = original(self, *args, **kwargs)

        assert result is True

        raise RuntimeError("Injected preparation interruption")

    monkeypatch.setattr(
        EventStore,
        "_create_remediation_record_in_transaction",
        fail_after_preparation,
    )

    with pytest.raises(
        RuntimeError,
        match="Injected preparation interruption",
    ):

        prepare(case)

    assert _ownership_inventory(
        case["connection"]
    ) == before

    assert case["journal"].inventory() == ()

    _assert_database_integrity(case["connection"])


def test_concurrent_handoff_single_creation(handoff_case):

    case = handoff_case

    coordinators = [
        reopen_coordinator(case)
        for _ in range(2)
    ]

    barrier = Barrier(2)

    def worker(coordinator):

        barrier.wait(timeout=10)

        return prepare({
            **case,
            "coordinator": coordinator,
        })

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = [
            executor.submit(worker, coordinator)
            for coordinator in coordinators
        ]

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    assert sorted(
        result.created for result in results
    ) == [False, True]

    assert results[0].record == results[1].record

    history = case["store"].get_remediation_history(
        results[0].record.remediation_id
    )

    assert len(history) == 1

    rows = case["connection"].execute(
        "SELECT COUNT(*) FROM remediation_journal"
    ).fetchone()

    assert rows[0] == 1

    _assert_database_integrity(case["connection"])


@pytest.mark.parametrize(
    "competing_request",
    ["identical", "different-nonce"],
)
def test_concurrent_durable_reservation(
    journal_case,
    competing_request,
):

    case = journal_case

    journals = [reopen(case), reopen(case)]

    second_changes = {}

    if competing_request == "different-nonce":

        request = build_orchestration_request(
            **case["arguments"],
            actor_id="laboratory-orchestrator",
            request_nonce="competing-request",
        )

        intent = build_execution_intent(
            request,
            **case["arguments"],
        )

        second_changes = {
            "request": request,
            "intent": intent,
        }

    barrier = Barrier(2)

    def worker(journal, changes):

        barrier.wait(timeout=10)

        try:

            return execute(
                case,
                journal,
                **changes,
            )

        except PermissionError:

            return None

    with ThreadPoolExecutor(max_workers=2) as executor:

        first = executor.submit(
            worker,
            journals[0],
            {},
        )

        second = executor.submit(
            worker,
            journals[1],
            second_changes,
        )

        results = [
            first.result(timeout=30),
            second.result(timeout=30),
        ]

    accepted = [
        result for result in results
        if result is not None
    ]

    assert len(accepted) == 1

    assert accepted[0].outcome is (
        OrchestrationOutcome.VALIDATED
    )

    entries = reopen(case).inventory()

    assert len(entries) == 1

    assert entries[0].state is JournalState.VALIDATED

    assert entries[0].request_id == accepted[0].request_id

    _assert_database_integrity(case["connection"])


def test_nonce_uniqueness_independent_of_interval(journal_case):
    """Exercise the SQLite nonce constraint independently.

    The second intent is a storage-level test value, not
    an authenticated or eligible remediation request.
    """

    case = journal_case

    execute(case)

    journal = reopen(case)

    original = journal.inventory()

    request = replace(
        case["request"],
        remediation_id="separate-remediation-identity",
        recovery_id="separate-recovery-identity",
    )

    intent = LaboratoryExecutionIntent(request)

    assert request.request_id != case["request"].request_id

    assert request.request_nonce == case["request"].request_nonce

    with pytest.raises(
        PermissionError,
        match="reservation conflict",
    ):

        with journal._transaction() as connection:

            journal._reserve(
                connection,
                intent,
                case["arguments"]["assessment_time"],
            )

    assert reopen(case).inventory() == original


def test_foreign_database_preparation_denied(
    handoff_case,
    tmp_path,
):

    case = handoff_case

    result = prepare(case)

    foreign = EventStore(
        tmp_path / "foreign-ownership.sqlite3"
    )

    with closing(foreign._connect()) as connection:

        connection.execute("BEGIN IMMEDIATE")

        try:

            with pytest.raises(
                PermissionError,
                match="database binding mismatch",
            ):

                case["store"]._create_remediation_record_in_transaction(
                    connection,
                    result.record,
                    case["context"],
                    actor_id="laboratory-orchestrator",
                )

        finally:

            connection.rollback()

    assert foreign.get_remediation_record(
        result.record.remediation_id
    ) is None


def test_preparation_helper_requires_transaction(handoff_case):

    case = handoff_case

    result = prepare(case)

    with closing(case["store"]._connect()) as connection:

        assert not connection.in_transaction

        with pytest.raises(
            RuntimeError,
            match="Active remediation preparation transaction",
        ):

            case["store"]._create_remediation_record_in_transaction(
                connection,
                result.record,
                case["context"],
                actor_id="laboratory-orchestrator",
            )


def test_database_file_identity_substitution(journal_case):

    case = journal_case

    journal = case["journal"]

    path = Path(case["store"].database_path)

    moved = path.with_name(
        "preserved-original-identity.sqlite3"
    )

    before = journal.inventory()

    assert not moved.exists()

    path.rename(moved)

    try:

        shutil.copy2(moved, path)

        with pytest.raises(
            PermissionError,
            match="Database identity changed",
        ):

            journal.inventory()

    finally:

        if path.exists():
            path.unlink()

        moved.rename(path)

    assert journal.inventory() == before

    _assert_database_integrity(case["connection"])


def test_journal_trigger_substitution_denied(journal_case):

    case = journal_case

    with closing(case["store"]._connect()) as connection:

        connection.execute(
            """
            CREATE TRIGGER unexpected_journal_trigger
            AFTER INSERT ON laboratory_orchestration_journal
            BEGIN
                SELECT 1;
            END
            """
        )

    with pytest.raises(
        RuntimeError,
        match="Unexpected journal trigger",
    ):

        case["journal"].inventory()


@pytest.mark.parametrize(
    "interruption",
    ["prepared", "dispatching"],
)
def test_restart_preserves_ownership_and_blocks_replay(
    journal_case,
    interruption,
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

        if interruption == "dispatching":

            journal._transition(
                connection,
                case["request"].request_id,
                JournalState.PREPARED,
                JournalState.DISPATCHING,
                now,
            )

    before = _ownership_inventory(case["connection"])

    coordinator = LaboratoryOrchestrationCoordinator(
        reopen(case)
    )

    report = coordinator.recover_startup(
        assessment_time=now + timedelta(seconds=1),
    )

    assert report.uncertain_request_ids == (
        case["request"].request_id,
    )

    assert report.recovered_request_ids == (
        case["request"].request_id,
    )

    with pytest.raises(PermissionError):

        execute(case, reopen(case))

    assert _ownership_inventory(
        case["connection"]
    ) == before

    _assert_database_integrity(case["connection"])


@pytest.mark.parametrize(
    "generation",
    [
        "component_generation",
        "active_component_generation",
        "strategy_generation",
    ],
)
def test_generation_drift_denies_dispatch(
    journal_case,
    generation,
):

    case = journal_case

    context = case["arguments"]["context"]

    stale = replace(
        context,
        **{
            generation: getattr(context, generation) + 1,
        },
    )

    before = _ownership_inventory(case["connection"])

    with pytest.raises(
        (PermissionError, RuntimeError, ValueError)
    ):

        execute(case, context=stale)

    assert reopen(case).inventory() == ()

    assert _ownership_inventory(
        case["connection"]
    ) == before


def test_recovery_does_not_mutate_validated_history(journal_case):

    case = journal_case

    result = execute(case)

    journal = reopen(case)

    before = journal.inventory()

    coordinator = LaboratoryOrchestrationCoordinator(
        journal
    )

    report = coordinator.recover_startup(
        assessment_time=(
            case["arguments"]["assessment_time"]
            + timedelta(seconds=5)
        ),
    )

    assert report.validated_request_ids == (
        result.request_id,
    )

    assert report.recovered_request_ids == ()

    assert journal.inventory() == before
