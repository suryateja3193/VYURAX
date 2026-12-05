"""Integrated laboratory reintegration security regression.

All resources, credentials, evidence and durable lifecycle records
are controlled synthetic fixtures.

No test accesses the original runtime database, restores actual
component trust, releases operational ownership, consumes actual
approvals or changes host isolation restrictions.
"""

import sqlite3

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from threading import Barrier

import pytest

from backend.app.core import reintegration_integration

from backend.app.core.approval_authority import (
    ApprovalAuthorityRegistry,
)

from backend.app.core.component_manager import (
    ComponentStatus,
    ComponentRole,
)

from backend.app.core.event_store import EventStore

from backend.app.core.forensic_evidence import CustodyAction

from backend.app.core.remediation_execution import (
    SimulatedRemediationAdapter,
)

from backend.app.core.reintegration_execution import (
    authorize_operational_reintegration_execution,
)

from backend.app.models.acrr_models import RemediationState

from test_quarantine_policy import quarantine_case
from test_forensic_evidence import evidence_case
from test_remediation_execution import remediation_case
from test_remediation_integration import durable_remediation_case
from test_assessment_policy import assessment_case

from test_assessment_integration import (
    authenticated_case,
    durable_authenticated_case,
)

from test_reintegration_policy import reintegration_case

from test_reintegration_execution import (
    execution_case,
    execute,
)

from test_reintegration_integration import (
    durable_reintegration_case,
    validate_context,
    validate_result,
    reconcile,
)

from test_operation_ownership import (
    database,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)


def assert_protected_state(before, after):

    assert before.keys() == after.keys()

    for table in before:

        if table not in (
            "remediation_journal",
            "remediation_state_history",
        ):

            assert before[table] == after[table], table


def forensic_snapshot(case):

    return tuple(
        case["repository"].read(
            checkpoint.artifact_id,
            expected_head=checkpoint.custody_head,
        )
        for checkpoint in (
            case["remediation_plan"].evidence_checkpoints
        )
    )


def test_concurrent_simulated_reintegration(
    durable_reintegration_case,
):

    case = durable_reintegration_case

    adapter = case["reintegration_adapter"]

    before = _evidence_persistence_inventory(
        case["connection"]
    )

    forensic_before = forensic_snapshot(case)

    remediation_before = case["adapter"].snapshot()

    resources_before = {
        item.resource_id: item
        for item in adapter.snapshot()
    }

    barrier = Barrier(2)

    def worker():

        barrier.wait(timeout=10)

        return execute(
            case,
            case["authorization"],
        )

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(2)
        ]

        receipts = [
            future.result(timeout=30)
            for future in futures
        ]

    assert receipts[0] == receipts[1]

    assert adapter.get_receipt(
        case["plan"].plan_id
    ) == receipts[0]

    resources_after = {
        item.resource_id: item
        for item in adapter.snapshot()
    }

    assert resources_before.keys() == resources_after.keys()

    target_id = case["plan"].target_resource_id

    restored = resources_after[target_id].component

    assert restored.status is ComponentStatus.HEALTHY
    assert restored.role is ComponentRole.STANDBY
    assert restored.config_verified is True

    assert restored.component_generation == (
        resources_before[target_id]
        .component.component_generation + 1
    )

    for identity in resources_before:

        if identity != target_id:

            assert (
                resources_before[identity]
                == resources_after[identity]
            )

    assert (
        _evidence_persistence_inventory(case["connection"])
        == before
    )

    assert forensic_snapshot(case) == forensic_before

    assert case["adapter"].snapshot() == remediation_before

    with pytest.raises(PermissionError):

        authorize_operational_reintegration_execution(
            receipts[0]
        )


def test_concurrent_reintegration_reconciliation(
    durable_reintegration_case,
):

    case = durable_reintegration_case

    store = case["store"]

    receipt = execute(case, case["authorization"])

    before = _evidence_persistence_inventory(
        case["connection"]
    )

    forensic_before = forensic_snapshot(case)

    simulated_before = (
        case["reintegration_adapter"].snapshot()
    )

    barrier = Barrier(2)

    def worker():

        with closing(store._connect()) as connection:

            worker_case = dict(
                case,
                connection=connection,
            )

            barrier.wait(timeout=10)

            connection.execute("BEGIN IMMEDIATE")

            try:

                result = reconcile(worker_case)

                connection.commit()

                return "accepted", result

            except PermissionError as exc:

                connection.rollback()

                assert (
                    "Stale durable remediation snapshot"
                    in str(exc)
                )

                return "denied", None

            except BaseException:

                connection.rollback()
                raise

    with ThreadPoolExecutor(max_workers=2) as executor:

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

    assert accepted.state is (
        RemediationState.REQUIRES_RECONCILIATION
    )

    assert store.get_remediation_record(
        accepted.remediation_id
    ) == accepted

    history = store.get_remediation_history(
        accepted.remediation_id
    )

    assert len(history) == 6

    assert history[-1]["previous_state"] == "VERIFYING"

    assert history[-1]["new_state"] == (
        "REQUIRES_RECONCILIATION"
    )

    assert sum(
        item["new_state"] == "REQUIRES_RECONCILIATION"
        for item in history
    ) == 1

    assert_protected_state(
        before,
        _evidence_persistence_inventory(
            case["connection"]
        ),
    )

    assert forensic_snapshot(case) == forensic_before

    assert case["reintegration_adapter"].snapshot() == (
        simulated_before
    )

    with pytest.raises(PermissionError):

        authorize_operational_reintegration_execution(
            receipt
        )

    _assert_database_integrity(case["connection"])


def test_injected_reintegration_reconciliation_failure(
    durable_reintegration_case,
):

    case = durable_reintegration_case

    connection = case["connection"]

    receipt = execute(case, case["authorization"])

    before = _evidence_persistence_inventory(connection)

    forensic_before = forensic_snapshot(case)

    simulated_before = (
        case["reintegration_adapter"].snapshot()
    )

    connection.execute("""
        CREATE TEMP TRIGGER test_reintegration_history_failure
        BEFORE INSERT ON remediation_state_history
        WHEN NEW.new_state = 'REQUIRES_RECONCILIATION'
        BEGIN
            SELECT RAISE(
                ABORT,
                'Controlled reintegration history failure'
            );
        END
    """)

    connection.execute("BEGIN IMMEDIATE")

    try:

        assert validate_result(case, receipt) == receipt

        with pytest.raises(
            sqlite3.IntegrityError,
            match="Controlled reintegration history failure",
        ):

            reconcile(case)

        assert connection.in_transaction

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        # A caller commit after an injected failure must not
        # persist a partial reconciliation transition.

        connection.commit()

    except BaseException:

        connection.rollback()
        raise

    finally:

        connection.execute(
            "DROP TRIGGER test_reintegration_history_failure"
        )

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert case["store"].get_remediation_record(
        case["record"].remediation_id
    ) == case["record"]

    assert forensic_snapshot(case) == forensic_before

    assert case["reintegration_adapter"].snapshot() == (
        simulated_before
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = reconcile(case)

        connection.commit()

    except BaseException:

        connection.rollback()
        raise

    assert result.state is (
        RemediationState.REQUIRES_RECONCILIATION
    )

    assert_protected_state(
        before,
        _evidence_persistence_inventory(connection),
    )

    assert forensic_snapshot(case) == forensic_before

    assert case["reintegration_adapter"].snapshot() == (
        simulated_before
    )

    _assert_database_integrity(connection)


def test_restart_preserves_reintegration_uncertainty(
    durable_reintegration_case,
):

    case = durable_reintegration_case

    connection = case["connection"]

    receipt = execute(case, case["authorization"])

    before = _evidence_persistence_inventory(connection)

    forensic_before = forensic_snapshot(case)

    connection.execute("BEGIN IMMEDIATE")

    try:

        assert validate_result(case, receipt) == receipt

        result = reconcile(case)

        connection.commit()

    except BaseException:

        connection.rollback()
        raise

    assert result.state is (
        RemediationState.REQUIRES_RECONCILIATION
    )

    database_path = next(
        row[2]
        for row in connection.execute("PRAGMA database_list")
        if row[1] == "main"
    )

    reopened = EventStore(database_path)

    with closing(reopened._connect()) as reopened_connection:

        assert reopened.get_remediation_record(
            result.remediation_id
        ) == result

        history = reopened.get_remediation_history(
            result.remediation_id
        )

        assert len(history) == 6

        assert history[-1]["new_state"] == (
            "REQUIRES_RECONCILIATION"
        )

        worker = dict(
            case,
            store=reopened,
            connection=reopened_connection,
        )

        reopened_connection.execute("BEGIN IMMEDIATE")

        try:

            with pytest.raises(
                PermissionError,
                match="Stale durable remediation snapshot",
            ):

                validate_result(worker, receipt)

        finally:

            reopened_connection.rollback()

        assert_protected_state(
            before,
            _evidence_persistence_inventory(
                reopened_connection
            ),
        )

        _assert_database_integrity(reopened_connection)

    assert forensic_snapshot(case) == forensic_before

    with pytest.raises(PermissionError):

        authorize_operational_reintegration_execution(
            receipt
        )


def test_approval_revocation_after_reintegration(
    durable_reintegration_case,
):

    case = durable_reintegration_case

    connection = case["connection"]

    receipt = execute(case, case["authorization"])

    before = _evidence_persistence_inventory(connection)

    simulated_before = (
        case["reintegration_adapter"].snapshot()
    )

    forensic_before = forensic_snapshot(case)

    now = (
        case["assessment_time"]
        + timedelta(microseconds=1)
    )

    assert now < case["authorization"].expires_at

    credential = replace(
        case["approval_credential"],
        revoked_at=now,
    )

    registry = ApprovalAuthorityRegistry(
        operators=(case["approval_operator"],),
        credentials=(credential,),
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        assert validate_result(case, receipt) == receipt

        with pytest.raises(PermissionError):

            validate_result(
                case,
                receipt,
                approval_registry=registry,
                assessment_time=now,
            )

        with pytest.raises(PermissionError):

            execute(
                case,
                case["authorization"],
                approval_registry=registry,
                assessment_time=now,
            )

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        connection.commit()

    except BaseException:

        connection.rollback()
        raise

    assert forensic_snapshot(case) == forensic_before

    assert case["reintegration_adapter"].snapshot() == (
        simulated_before
    )

    assert case["reintegration_adapter"].get_receipt(
        case["plan"].plan_id
    ) == receipt

    with pytest.raises(PermissionError):

        authorize_operational_reintegration_execution(
            receipt
        )


def test_missing_remediation_receipt_denies_reintegration(
    durable_reintegration_case,
    monkeypatch,
):

    case = durable_reintegration_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    forensic_before = forensic_snapshot(case)

    simulated_before = (
        case["reintegration_adapter"].snapshot()
    )

    original = SimulatedRemediationAdapter.get_receipt

    def unavailable(self, plan_id):

        if self is case["adapter"]:

            return None

        return original(self, plan_id)

    monkeypatch.setattr(
        SimulatedRemediationAdapter,
        "get_receipt",
        unavailable,
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            PermissionError,
            match="Current remediation receipt is unavailable",
        ):

            validate_context(case)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()

    assert forensic_snapshot(case) == forensic_before

    assert case["reintegration_adapter"].snapshot() == (
        simulated_before
    )

    assert case["reintegration_adapter"].get_receipt(
        case["plan"].plan_id
    ) is None


def test_missing_operation_ownership_denies_reintegration(
    durable_reintegration_case,
):

    case = durable_reintegration_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    simulated_before = (
        case["reintegration_adapter"].snapshot()
    )

    forensic_before = forensic_snapshot(case)

    assert before["component_operation_claims"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        # Deliberately damage only the disposable test fixture.
        # Roll back this injected ownership loss unconditionally.

        connection.execute(
            "DELETE FROM component_operation_claims"
        )

        damaged = _evidence_persistence_inventory(connection)

        assert not damaged["component_operation_claims"]

        with pytest.raises(
            (PermissionError, RuntimeError)
        ):

            validate_context(case)

        with pytest.raises(
            (PermissionError, RuntimeError)
        ):

            reconcile(case)

        assert (
            _evidence_persistence_inventory(connection)
            == damaged
        )

    finally:

        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert forensic_snapshot(case) == forensic_before

    assert case["reintegration_adapter"].snapshot() == (
        simulated_before
    )

    assert case["reintegration_adapter"].get_receipt(
        case["plan"].plan_id
    ) is None

    _assert_database_integrity(connection)


def test_custody_change_during_reintegration_validation(
    durable_reintegration_case,
    monkeypatch,
):

    case = durable_reintegration_case

    connection = case["connection"]

    repository = case["repository"]

    checkpoint = (
        case["remediation_plan"].evidence_checkpoints[0]
    )

    preserved = repository.read(
        checkpoint.artifact_id,
        expected_head=checkpoint.custody_head,
    )

    custodian = preserved.custody[-1].custodian_id

    before = _evidence_persistence_inventory(connection)

    simulated_before = (
        case["reintegration_adapter"].snapshot()
    )

    original = (
        reintegration_integration
        .authenticate_reintegration_authorization
    )

    injected = []

    def authenticate_and_change_custody(*args, **kwargs):

        validated = original(*args, **kwargs)

        if not injected:

            repository.append_custody(
                checkpoint.artifact_id,
                expected_head=checkpoint.custody_head,
                action=CustodyAction.VERIFIED,
                actor_id=custodian,
                custodian_id=custodian,
            )

            injected.append(True)

        return validated

    monkeypatch.setattr(
        reintegration_integration,
        "authenticate_reintegration_authorization",
        authenticate_and_change_custody,
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            (PermissionError, RuntimeError)
        ):

            validate_context(case)

        assert injected == [True]

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()

    # The custody append belongs to a different repository.
    # The EventStore rollback must not be misrepresented as
    # rollback of the independently committed custody event.

    current = repository.read(checkpoint.artifact_id)

    assert current.artifact == preserved.artifact

    assert current.content == preserved.content

    assert current.custody[:-1] == preserved.custody

    assert len(current.custody) == len(preserved.custody) + 1

    assert current.custody_head != checkpoint.custody_head

    assert case["reintegration_adapter"].snapshot() == (
        simulated_before
    )

    assert case["reintegration_adapter"].get_receipt(
        case["plan"].plan_id
    ) is None

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    _assert_database_integrity(connection)
