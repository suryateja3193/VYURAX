"""Integrated security regression for simulated ACRR quarantine.

All database mutations occur in isolated pytest fixture databases.
No test performs host-level isolation or changes runtime resources.
"""

import sqlite3

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

import pytest

from backend.app.core.event_store import EventStore

from backend.app.core.quarantine_execution import (
    SimulatedIsolationAdapter,
)

from backend.app.core.quarantine_integration import (
    authorize_operational_quarantine,
)

from backend.app.models.acrr_models import (
    RemediationState,
)

from test_operation_ownership import (
    database,
    _ownership_inventory,
    _assert_database_integrity,
)

from test_quarantine_integration import (
    integration_case,
    validate_context,
    execute_simulation,
    observe,
    reconcile,
)


def test_missing_operation_ownership_denies_quarantine(
    integration_case,
):

    case = integration_case

    connection = case["connection"]

    original = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        # Controlled missing-ownership fixture.
        # Never applied to the runtime database.

        cursor = connection.execute(
            "DELETE FROM component_operation_claims"
        )

        assert cursor.rowcount > 0

        before = _ownership_inventory(connection)

        with pytest.raises(PermissionError):

            validate_context(case)

        with pytest.raises(PermissionError):

            reconcile(case)

        assert (
            _ownership_inventory(connection)
            == before
        )

        assert (
            case["adapter"].snapshot()
            == case["before"]
        )

    finally:

        connection.rollback()

    assert (
        _ownership_inventory(connection)
        == original
    )

    _assert_database_integrity(connection)


def test_concurrent_quarantine_reconciliation(
    integration_case,
):

    case = integration_case

    before = _ownership_inventory(
        case["connection"]
    )

    barrier = Barrier(2)

    store = case["store"]

    record = case["record"]

    def worker():

        with closing(store._connect()) as connection:

            worker_case = {
                "store": store,
                "connection": connection,
                "record": record,
            }

            barrier.wait(timeout=10)

            connection.execute("BEGIN IMMEDIATE")

            try:

                result = reconcile(worker_case)

                connection.commit()

                return "accepted", result

            except PermissionError as exc:

                connection.rollback()

                return "denied", str(exc)

            except BaseException:

                connection.rollback()

                raise

    with ThreadPoolExecutor(
        max_workers=2,
    ) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(2)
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

    assert (
        accepted.state
        is RemediationState.REQUIRES_RECONCILIATION
    )

    assert store.get_remediation_record(
        record.remediation_id
    ) == accepted

    history = store.get_remediation_history(
        record.remediation_id
    )

    assert len(history) == 2

    assert sum(
        entry["new_state"]
        == "REQUIRES_RECONCILIATION"
        for entry in history
    ) == 1

    after = _ownership_inventory(
        case["connection"]
    )

    for table in (
        "security_components",
        "recovery_journal",
        "component_operation_claims",
        "defensive_strategy_revisions",
    ):

        assert after[table] == before[table]

    _assert_database_integrity(
        case["connection"]
    )


def test_injected_quarantine_reconciliation_failure(
    integration_case,
):

    case = integration_case

    connection = case["connection"]

    connection.execute("""
        CREATE TEMP TRIGGER test_quarantine_history_failure
        BEFORE INSERT ON remediation_state_history
        WHEN NEW.new_state = 'REQUIRES_RECONCILIATION'
        BEGIN
            SELECT RAISE(
                ABORT,
                'Controlled quarantine history failure'
            );
        END
    """)

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            sqlite3.IntegrityError,
            match="Controlled quarantine history failure",
        ):

            reconcile(case)

        assert connection.in_transaction

        assert (
            _ownership_inventory(connection)
            == before
        )

        # Commit after the rejected operation to prove
        # that the internal rollback preserved durable state.

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    connection.execute(
        "DROP TRIGGER test_quarantine_history_failure"
    )

    assert case["store"].get_remediation_record(
        case["record"].remediation_id
    ) == case["record"]

    assert (
        _ownership_inventory(connection)
        == before
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = reconcile(case)

        assert (
            result.state
            is RemediationState.REQUIRES_RECONCILIATION
        )

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    _assert_database_integrity(connection)


def test_simulation_state_change_during_observation(
    integration_case,
    monkeypatch,
):

    case = integration_case

    connection = case["connection"]

    receipt = execute_simulation(case)

    adapter = case["adapter"]

    original_snapshot = SimulatedIsolationAdapter.snapshot

    expected_snapshot = original_snapshot(adapter)

    calls = []

    def changing_snapshot(self):

        snapshot = original_snapshot(self)

        calls.append(True)

        if len(calls) == 2:

            # Simulate an inconsistent second observation
            # without modifying actual adapter state.

            return tuple(
                state
                for state in snapshot
                if state.resource_id
                != case["plan"].target.resource_id
            )

        return snapshot

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with monkeypatch.context() as patch:

            patch.setattr(
                SimulatedIsolationAdapter,
                "snapshot",
                changing_snapshot,
            )

            with pytest.raises(
                PermissionError,
                match="Simulation state changed",
            ):

                observe(case, receipt)

        assert len(calls) == 2

        assert (
            _ownership_inventory(connection)
            == before
        )

        assert adapter.snapshot() == expected_snapshot

        # Verify the unchanged adapter remains observable.

        observation = observe(case, receipt)

        with pytest.raises(
            PermissionError,
            match="Simulation cannot authorize",
        ):

            authorize_operational_quarantine(
                observation
            )

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert (
        _ownership_inventory(connection)
        == before
    )

    _assert_database_integrity(connection)


def test_restart_uncertainty_is_durably_reconciled(
    integration_case,
):

    case = integration_case

    connection = case["connection"]

    receipt = execute_simulation(case)

    policy = case["policy"]

    before = _ownership_inventory(connection)

    restarted = SimulatedIsolationAdapter(
        deployment_id=policy.deployment_id,
        bindings=policy.bindings,
        protected_resource_ids=(
            policy.protected_resource_ids
        ),
    )

    assert restarted.get_receipt(
        receipt.plan_id
    ) is None

    database_path = next(
        row[2]
        for row in connection.execute(
            "PRAGMA database_list"
        )
        if row[1] == "main"
    )

    reopened_store = EventStore(database_path)

    with closing(
        reopened_store._connect()
    ) as reopened_connection:

        worker = dict(
            case,
            store=reopened_store,
            connection=reopened_connection,
        )

        reopened_connection.execute(
            "BEGIN IMMEDIATE"
        )

        try:

            with pytest.raises(
                PermissionError,
                match="receipt unavailable",
            ):

                observe(
                    worker,
                    receipt,
                    adapter=restarted,
                )

            assert (
                _ownership_inventory(
                    reopened_connection
                )
                == before
            )

            result = reconcile(
                worker,
                reason="Simulation state lost after restart",
            )

            assert (
                result.state
                is RemediationState.REQUIRES_RECONCILIATION
            )

            reopened_connection.commit()

        except BaseException:

            reopened_connection.rollback()

            raise

    assert case["store"].get_remediation_record(
        result.remediation_id
    ) == result

    assert result.failure_reason == (
        "Quarantine uncertainty: "
        "Simulation state lost after restart"
    )

    after = _ownership_inventory(connection)

    for table in (
        "security_components",
        "recovery_journal",
        "component_operation_claims",
        "defensive_strategy_revisions",
    ):

        assert after[table] == before[table]

    assert not restarted.observe(
        case["plan"].target.resource_id
    ).restrictions

    _assert_database_integrity(connection)


def test_quarantine_requires_foreign_key_enforcement(
    integration_case,
):

    case = integration_case

    connection = case["connection"]

    assert not connection.in_transaction

    before = _ownership_inventory(connection)

    connection.execute("PRAGMA foreign_keys = OFF")

    assert connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] == 0

    try:

        connection.execute("BEGIN IMMEDIATE")

        with pytest.raises(
            RuntimeError,
            match="Foreign-key enforcement",
        ):

            validate_context(case)

        with pytest.raises(
            RuntimeError,
            match="Foreign-key enforcement",
        ):

            reconcile(case)

        assert (
            _ownership_inventory(connection)
            == before
        )

    finally:

        connection.rollback()

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

    assert connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] == 1

    assert (
        _ownership_inventory(connection)
        == before
    )

    _assert_database_integrity(connection)


def test_stale_execution_cannot_authorize_after_reconciliation(
    integration_case,
):

    case = integration_case

    connection = case["connection"]

    receipt = execute_simulation(case)

    connection.execute("BEGIN IMMEDIATE")

    try:

        observation = observe(
            case,
            receipt,
        )

        with pytest.raises(PermissionError):

            authorize_operational_quarantine(
                observation
            )

        updated = reconcile(case)

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert (
        updated.state
        is RemediationState.REQUIRES_RECONCILIATION
    )

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            PermissionError,
            match="Stale durable remediation",
        ):

            validate_context(case)

        with pytest.raises(
            PermissionError,
            match="Stale durable remediation",
        ):

            observe(case, receipt)

        with pytest.raises(
            PermissionError,
            match="Simulation cannot authorize",
        ):

            authorize_operational_quarantine(
                observation
            )

        with pytest.raises(
            PermissionError,
            match="Stale reconciliation",
        ):

            reconcile(case)

        assert (
            _ownership_inventory(connection)
            == before
        )

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert case["store"].get_remediation_record(
        updated.remediation_id
    ) == updated

    _assert_database_integrity(connection)
