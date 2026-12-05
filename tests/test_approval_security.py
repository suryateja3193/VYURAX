"""Integrated security regression for transactional ACRR approvals."""

import sqlite3

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest

import backend.app.core.approval_transactions as transactions

from backend.app.core.event_store import EventStore

from backend.app.models.acrr_models import (
    ApprovalDecision,
    RemediationState,
)

from test_operation_ownership import (
    database,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)

from test_verification_binding import binding_case

from test_approval_transactions import (
    prepared_approval_case,
    transaction_case,
    sign,
    persist,
    consume,
    revoke,
    read,
    commit_approval,
)


def concurrent_operation(
    case,
    barrier,
    operation,
    approval,
):

    with closing(
        case["store"]._connect()
    ) as connection:

        worker = dict(
            case,
            connection=connection,
        )

        barrier.wait(timeout=10)

        connection.execute("BEGIN IMMEDIATE")

        try:

            result = operation(worker, approval)

            connection.commit()

            return "accepted", result

        except PermissionError as exc:

            connection.rollback()

            return "denied", str(exc)

        except BaseException:

            connection.rollback()

            raise


@pytest.mark.parametrize("mode", [
    "identical",
    "different-id",
    "opposite-decision",
])
def test_concurrent_competing_approval_submissions(
    transaction_case, mode,
):

    case = transaction_case

    first = case["approval"]

    second = first

    if mode == "different-id":

        second = sign(
            case,
            replace(
                first,
                approval_id="competing-approval",
            ),
        )

    elif mode == "opposite-decision":

        second = sign(
            case,
            replace(
                first,
                approval_id="competing-rejection",
                decision=ApprovalDecision.REJECTED,
            ),
        )

    barrier = Barrier(2)

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        futures = [
            executor.submit(
                concurrent_operation,
                case,
                barrier,
                persist,
                approval,
            )
            for approval in (first, second)
        ]

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    assert sorted(
        status for status, _ in results
    ) == ["accepted", "denied"]

    accepted = next(
        result
        for status, result in results
        if status == "accepted"
    )

    connection = case["connection"]

    rows = connection.execute(
        """
        SELECT approval_id, decision,
               consumed_at, revoked_at
        FROM remediation_approvals
        """
    ).fetchall()

    assert len(rows) == 1

    assert tuple(rows[0]) == (
        accepted.approval_id,
        accepted.decision.value,
        None,
        None,
    )

    assert case["store"].get_remediation_record(
        first.remediation_id
    ) == case["approval_record"]

    _assert_database_integrity(connection)


def test_concurrent_approval_consumption(
    transaction_case,
):

    case = transaction_case

    approval = commit_approval(case)

    barrier = Barrier(2)

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        futures = [
            executor.submit(
                concurrent_operation,
                case,
                barrier,
                consume,
                approval,
            )
            for _ in range(2)
        ]

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    assert sorted(
        status for status, _ in results
    ) == ["accepted", "denied"]

    consumed, record = next(
        result
        for status, result in results
        if status == "accepted"
    )

    assert consumed.consumed_at is not None

    assert consumed.revoked_at is None

    assert record.state is RemediationState.REINTEGRATING

    history = case["store"].get_remediation_history(
        approval.remediation_id
    )

    transitions = [
        entry for entry in history
        if entry["new_state"] == "REINTEGRATING"
    ]

    assert len(transitions) == 1

    assert transitions[0]["reason"] == (
        "Consumed approval: " + approval.approval_id
    )

    _assert_database_integrity(
        case["connection"]
    )


def test_concurrent_consumption_and_revocation(
    transaction_case,
):

    case = transaction_case

    approval = commit_approval(case)

    barrier = Barrier(2)

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        futures = [
            executor.submit(
                concurrent_operation,
                case,
                barrier,
                operation,
                approval,
            )
            for operation in (consume, revoke)
        ]

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    assert sorted(
        status for status, _ in results
    ) == ["accepted", "denied"]

    connection = case["connection"]

    row = connection.execute(
        """
        SELECT consumed_at, revoked_at
        FROM remediation_approvals
        WHERE approval_id = ?
        """,
        (approval.approval_id,),
    ).fetchone()

    consumed_at, revoked_at = tuple(row)

    assert (
        (consumed_at is not None)
        != (revoked_at is not None)
    )

    record = case["store"].get_remediation_record(
        approval.remediation_id
    )

    if consumed_at is not None:

        assert record.state is RemediationState.REINTEGRATING

    else:

        assert record.state is RemediationState.AWAITING_APPROVAL

    _assert_database_integrity(connection)


def test_uncommitted_approval_reader_isolation(
    transaction_case,
):

    case = transaction_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        persist(case)

        assert read(case) == case["approval"]

        with closing(
            case["store"]._connect()
        ) as reader:

            reader.execute("BEGIN")

            assert transactions.read_approval(
                case["store"],
                reader,
                case["approval"].approval_id,
            ) is None

            reader.commit()

    finally:

        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert commit_approval(case) == case["approval"]


@pytest.mark.parametrize("mode", [
    "persistence-final-authentication",
    "consumption-history-failure",
    "revocation-readback-failure",
])
def test_injected_transaction_failure_is_atomic(
    transaction_case,
    monkeypatch,
    mode,
):

    case = transaction_case

    connection = case["connection"]

    if mode != "persistence-final-authentication":

        commit_approval(case)

    if mode == "consumption-history-failure":

        # Controlled failure trigger on the isolated test database.
        # It must never be installed in the runtime database.

        connection.execute("""
            CREATE TEMP TRIGGER test_approval_history_failure
            BEFORE INSERT ON remediation_state_history
            WHEN NEW.new_state = 'REINTEGRATING'
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Controlled lifecycle failure'
                );
            END
        """)

    before = _evidence_persistence_inventory(
        connection
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        with monkeypatch.context() as patch:

            if mode == "persistence-final-authentication":

                original = transactions._approval_context

                calls = []

                def fail_final(*args, **kwargs):

                    calls.append(True)

                    if len(calls) == 2:

                        count = connection.execute(
                            """
                            SELECT COUNT(*)
                            FROM remediation_approvals
                            """
                        ).fetchone()[0]

                        assert count == 1

                        raise PermissionError(
                            "Controlled final authentication failure"
                        )

                    return original(*args, **kwargs)

                patch.setattr(
                    transactions,
                    "_approval_context",
                    fail_final,
                )

                with pytest.raises(
                    PermissionError,
                    match="Controlled final",
                ):

                    persist(case)

                assert len(calls) == 2

            elif mode == "consumption-history-failure":

                with pytest.raises(
                    sqlite3.IntegrityError,
                    match="Controlled lifecycle failure",
                ):

                    consume(case)

            else:

                original = transactions.read_approval

                calls = []

                def fail_readback(*args, **kwargs):

                    calls.append(True)

                    result = original(*args, **kwargs)

                    if len(calls) == 2:

                        assert result.revoked_at is not None

                        raise RuntimeError(
                            "Controlled revocation readback failure"
                        )

                    return result

                patch.setattr(
                    transactions,
                    "read_approval",
                    fail_readback,
                )

                with pytest.raises(
                    RuntimeError,
                    match="Controlled revocation readback",
                ):

                    revoke(case)

                assert len(calls) == 2

        assert connection.in_transaction

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    if mode == "consumption-history-failure":

        connection.execute(
            "DROP TRIGGER test_approval_history_failure"
        )

    connection.execute("BEGIN IMMEDIATE")

    try:

        if mode == "persistence-final-authentication":

            assert persist(case) == case["approval"]

        elif mode == "consumption-history-failure":

            consumed, updated = consume(case)

            assert consumed.consumed_at is not None

            assert updated.state is RemediationState.REINTEGRATING

        else:

            assert revoke(case).revoked_at is not None

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "exact-expiration",
    "expiration-during-consumption",
])
def test_approval_expiration_is_fail_closed(
    transaction_case,
    monkeypatch,
    mode,
):

    case = transaction_case

    approval = commit_approval(case)

    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    class ControlledClock(datetime):

        calls = 0

        @classmethod
        def fromisoformat(cls, value):

            # Preserve exact datetime instances during durable
            # timestamp parsing. Only the current clock is mocked.
            return datetime.fromisoformat(value)

        @classmethod
        def now(cls, tz=None):

            assert tz is timezone.utc

            cls.calls += 1

            if mode == "exact-expiration":

                return approval.expires_at

            if cls.calls >= 3:

                return approval.expires_at

            return (
                approval.expires_at
                - timedelta(microseconds=1)
            )

    connection.execute("BEGIN IMMEDIATE")

    try:

        with monkeypatch.context() as patch:

            patch.setattr(
                transactions,
                "datetime",
                ControlledClock,
            )

            with pytest.raises(PermissionError):

                consume(case)

        assert connection.in_transaction

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        assert read(case) == approval

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert case["store"].get_remediation_record(
        approval.remediation_id
    ) == case["approval_record"]


def test_conflicting_durable_decisions_prevent_consumption(
    transaction_case,
):

    case = transaction_case

    commit_approval(case)

    connection = case["connection"]

    competing = sign(
        case,
        replace(
            case["approval"],
            approval_id="competing-durable-decision",
            decision=ApprovalDecision.REJECTED,
        ),
    )

    # Simulate a conflicting historical row introduced outside
    # the controlled application persistence interface.

    values = asdict(competing)

    values["decision"] = competing.decision.value

    for name in ("approved_at", "expires_at"):

        values[name] = values[name].isoformat()

    columns = ", ".join(values)

    placeholders = ", ".join("?" for _ in values)

    connection.execute("BEGIN IMMEDIATE")

    try:

        connection.execute(
            f"INSERT INTO remediation_approvals "
            f"({columns}) VALUES ({placeholders})",
            tuple(values.values()),
        )

        before = _evidence_persistence_inventory(
            connection
        )

        with pytest.raises(
            PermissionError,
            match="Conflicting approval",
        ):

            consume(case)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()

    assert case["store"].get_remediation_record(
        competing.remediation_id
    ) == case["approval_record"]

    _assert_database_integrity(connection)


def test_reopened_event_store_preserves_approval_security(
    transaction_case,
):

    case = transaction_case

    approval = commit_approval(case)

    connection = case["connection"]

    database_path = next(
        row[2]
        for row in connection.execute(
            "PRAGMA database_list"
        )
        if row[1] == "main"
    )

    reopened = EventStore(database_path)

    with closing(
        reopened._connect()
    ) as reopened_connection:

        worker = dict(
            case,
            store=reopened,
            connection=reopened_connection,
        )

        reopened_connection.execute(
            "BEGIN IMMEDIATE"
        )

        try:

            assert read(worker) == approval

            consumed, updated = consume(worker)

            assert consumed.consumed_at is not None

            assert updated.state is RemediationState.REINTEGRATING

            reopened_connection.commit()

        except BaseException:

            reopened_connection.rollback()

            raise

        reopened_connection.execute(
            "BEGIN IMMEDIATE"
        )

        try:

            assert read(worker) == consumed

            with pytest.raises(PermissionError):

                consume(worker, consumed)

            reopened_connection.commit()

        except BaseException:

            reopened_connection.rollback()

            raise

        _assert_database_integrity(
            reopened_connection
        )
