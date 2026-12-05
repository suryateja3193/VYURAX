"""Integrated security regression for laboratory ACRR remediation.

All artifacts are synthetic. Database corruption experiments are
restricted to disposable pytest databases.

No test accesses the original runtime database, performs actual
remediation, changes host security controls, or restores trust.
"""

import sqlite3

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from threading import Barrier

import pytest

import backend.app.core.remediation_execution as execution

from backend.app.core.event_store import EventStore

from backend.app.core.forensic_evidence import (
    CustodyAction,
    EvidenceCategory,
    ForensicEvidencePolicy,
    LaboratoryEvidenceRepository,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
    QuarantineResourceBinding,
)

from backend.app.core.remediation_execution import (
    EvidenceCheckpoint,
    RemediationPolicy,
    SimulatedRemediationAdapter,
    authorize_operational_remediation,
)

from backend.app.core.remediation_integration import (
    authorize_operational_remediation_result,
)

from backend.app.models.acrr_models import (
    RemediationState,
)

from test_operation_ownership import (
    database,
    _prepare_retrieval_fixture,
    _advance_reconciliation_fixture,
    _lifecycle_context,
    _persist_lifecycle,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)

from test_remediation_execution import (
    APPROVED_DIGEST,
    build,
    apply,
)

from test_remediation_integration import (
    durable_remediation_case,
    validate_context,
    observe,
    reconcile,
)


def evidence_snapshot(case):

    return tuple(
        case["repository"].read(
            checkpoint.artifact_id,
            expected_head=checkpoint.custody_head,
        )
        for checkpoint in case["checkpoints"]
    )


def assert_protected_state(before, after):

    for table in before:

        if table not in (
            "remediation_journal",
            "remediation_state_history",
        ):

            assert before[table] == after[table], table


def transfer_checkpoint(case, checkpoint):

    return case["repository"].append_custody(
        checkpoint.artifact_id,
        expected_head=checkpoint.custody_head,
        action=CustodyAction.TRANSFERRED,
        actor_id="custodian-one",
        custodian_id="custodian-two",
    )


def test_historical_evidence_interval_substitution(
    database,
    tmp_path,
):

    connection, store = (
        _prepare_retrieval_fixture(database)
    )

    prepared = store.get_remediation_record(
        "retrieval-test"
    )

    context = _lifecycle_context(prepared)

    # Construct an explicitly synthetic snapshot before the
    # real fixture's durable QUARANTINED transition.

    synthetic_quarantine = replace(
        prepared,
        state=RemediationState.QUARANTINED,
    )

    evidence_policy = ForensicEvidencePolicy(
        deployment_id="controlled-laboratory",
        policy_version=prepared.policy_version,
        source_ids=frozenset({"synthetic-source"}),
        collector_ids=frozenset({"collector"}),
        custodian_ids=frozenset({"custodian-one"}),
        allowed_categories=frozenset({
            EvidenceCategory.CONFIGURATION_SNAPSHOT,
            EvidenceCategory.SECURITY_EVENT_SAMPLE,
        }),
    )

    directory = tmp_path / "historical-evidence"
    directory.mkdir(mode=0o700)

    repository = LaboratoryEvidenceRepository(
        directory / "laboratory-forensic-evidence.sqlite3",
        evidence_policy,
        create=True,
    )

    preserved = []

    for category, content in (
        (
            EvidenceCategory.CONFIGURATION_SNAPSHOT,
            b"synthetic historical configuration",
        ),
        (
            EvidenceCategory.SECURITY_EVENT_SAMPLE,
            b"synthetic historical security event",
        ),
    ):

        item = repository.preserve(
            synthetic_quarantine,
            context,
            source_id="synthetic-source",
            collector_id="collector",
            custodian_id="custodian-one",
            category=category,
            content=content,
            collected_at=prepared.updated_at,
        )

        preserved.append(item)

    quarantined = _advance_reconciliation_fixture(
        connection,
        store,
        prepared,
        1,
    )

    assert all(
        item.artifact.collected_at < quarantined.updated_at
        for item in preserved
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        record = _persist_lifecycle(
            store,
            connection,
            quarantined,
            sequence=2,
            target=RemediationState.EVIDENCE_PRESERVED,
        )

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    target = QuarantineResourceBinding(
        deployment_id=evidence_policy.deployment_id,
        component_id=record.component_id,
        resource_id="synthetic-target",
        formation=record.formation,
        layer_id=record.layer_id,
        function=record.function,
        component_generation=record.component_generation,
        mode=IsolationMode.SIMULATION,
    )

    partner = replace(
        target,
        component_id=record.active_component_id,
        resource_id="synthetic-partner",
        component_generation=(
            record.active_component_generation
        ),
    )

    policy = RemediationPolicy(
        deployment_id=evidence_policy.deployment_id,
        policy_version=record.policy_version,
        target=target,
        active_partner=partner,
        protected_resource_ids=frozenset({
            partner.resource_id,
        }),
        executor_ids=frozenset({
            "remediation-executor",
        }),
        evidence_policy_digest=evidence_policy.policy_digest,
        approved_configuration_digest=APPROVED_DIGEST,
    )

    case = {
        "connection": connection,
        "store": store,
        "record": record,
        "context": _lifecycle_context(record),
        "policy": policy,
        "evidence_policy": evidence_policy,
        "repository": repository,
        "checkpoints": tuple(
            EvidenceCheckpoint(
                artifact_id=item.artifact.artifact_id,
                custody_head=item.custody_head,
            )
            for item in preserved
        ),
    }

    # The structural laboratory planner accepts these
    # internally consistent but historically invalid artifacts.

    case["plan"] = build(case)

    before = _evidence_persistence_inventory(
        connection
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            PermissionError,
            match="outside durable preservation interval",
        ):

            validate_context(case)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()

    assert evidence_snapshot(case) == tuple(preserved)

    _assert_database_integrity(connection)


def test_stored_artifact_corruption_rejected(
    durable_remediation_case,
):

    case = durable_remediation_case

    evidence = evidence_snapshot(case)[0]

    repository = case["repository"]

    adapter_before = case["adapter"].snapshot()

    durable_before = _evidence_persistence_inventory(
        case["connection"]
    )

    # Deliberate corruption of a disposable evidence fixture.
    # Restore the original trigger definition before validation
    # so content hashing, not merely schema validation, is tested.

    with closing(
        sqlite3.connect(repository._path)
    ) as connection:

        trigger = connection.execute(
            """
            SELECT sql
            FROM sqlite_master
            WHERE name = 'forensic_artifacts_no_update'
            """
        ).fetchone()[0]

        connection.execute(
            "DROP TRIGGER forensic_artifacts_no_update"
        )

        changed = bytes([
            evidence.content[0] ^ 1
        ]) + evidence.content[1:]

        cursor = connection.execute(
            """
            UPDATE forensic_artifacts
            SET content = ?
            WHERE artifact_id = ?
            """,
            (
                changed,
                evidence.artifact.artifact_id,
            ),
        )

        assert cursor.rowcount == 1

        connection.execute(trigger)

        connection.commit()

    with pytest.raises(
        RuntimeError,
        match="Invalid preserved evidence record",
    ):

        repository.read(
            evidence.artifact.artifact_id,
            expected_head=evidence.custody_head,
        )

    with pytest.raises(RuntimeError):

        apply(case, case["plan"])

    assert case["adapter"].snapshot() == adapter_before

    assert case["adapter"].get_receipt(
        case["plan"].plan_id
    ) is None

    assert (
        _evidence_persistence_inventory(
            case["connection"]
        )
        == durable_before
    )

    _assert_database_integrity(
        case["connection"]
    )


def test_custody_truncation_detected_by_checkpoint(
    durable_remediation_case,
):

    case = durable_remediation_case

    checkpoint = case["checkpoints"][0]

    repository = case["repository"]

    transferred = transfer_checkpoint(
        case,
        checkpoint,
    )

    assert len(transferred.custody) == 2

    # Deliberately simulate storage-level history truncation
    # within a disposable forensic evidence repository.

    with closing(
        sqlite3.connect(repository._path)
    ) as connection:

        trigger = connection.execute(
            """
            SELECT sql
            FROM sqlite_master
            WHERE name = 'forensic_custody_no_delete'
            """
        ).fetchone()[0]

        connection.execute(
            "DROP TRIGGER forensic_custody_no_delete"
        )

        cursor = connection.execute(
            """
            DELETE FROM forensic_custody
            WHERE artifact_id = ?
              AND sequence = 2
            """,
            (checkpoint.artifact_id,),
        )

        assert cursor.rowcount == 1

        connection.execute(trigger)

        connection.commit()

    # A structurally valid truncated chain can still be read
    # without an independently supplied current checkpoint.

    truncated = repository.read(
        checkpoint.artifact_id
    )

    assert len(truncated.custody) == 1

    assert truncated.custody_head == (
        checkpoint.custody_head
    )

    # The externally retained later checkpoint exposes truncation.

    with pytest.raises(
        RuntimeError,
        match="Trusted custody checkpoint mismatch",
    ):

        repository.read(
            checkpoint.artifact_id,
            expected_head=transferred.custody_head,
        )

    fresh_checkpoint = EvidenceCheckpoint(
        artifact_id=checkpoint.artifact_id,
        custody_head=transferred.custody_head,
    )

    before = case["adapter"].snapshot()

    with pytest.raises(RuntimeError):

        build(
            case,
            checkpoints=(
                fresh_checkpoint,
                case["checkpoints"][1],
            ),
        )

    assert case["adapter"].snapshot() == before


def test_custody_change_during_execution(
    durable_remediation_case,
    monkeypatch,
):

    case = durable_remediation_case

    plan = case["plan"]

    before = case["adapter"].snapshot()

    durable_before = _evidence_persistence_inventory(
        case["connection"]
    )

    original = execution.validate_remediation_plan

    calls = []

    def change_custody(*args, **kwargs):

        calls.append(True)

        result = original(*args, **kwargs)

        if len(calls) == 1:

            transfer_checkpoint(
                case,
                case["checkpoints"][0],
            )

        return result

    with monkeypatch.context() as patch:

        patch.setattr(
            execution,
            "validate_remediation_plan",
            change_custody,
        )

        with pytest.raises(
            RuntimeError,
            match="checkpoint mismatch",
        ):

            apply(case, plan)

    assert len(calls) == 2

    assert case["adapter"].snapshot() == before

    assert case["adapter"].get_receipt(
        plan.plan_id
    ) is None

    assert (
        _evidence_persistence_inventory(
            case["connection"]
        )
        == durable_before
    )

    checkpoint = case["checkpoints"][0]

    current = case["repository"].read(
        checkpoint.artifact_id
    )

    assert len(current.custody) == 2

    assert current.custody_head != (
        checkpoint.custody_head
    )


def test_concurrent_remediation_reconciliation(
    durable_remediation_case,
):

    case = durable_remediation_case

    store = case["store"]

    before = _evidence_persistence_inventory(
        case["connection"]
    )

    forensic_before = evidence_snapshot(case)

    adapter_before = case["adapter"].snapshot()

    barrier = Barrier(2)

    def worker():

        with closing(
            store._connect()
        ) as connection:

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
                    "Stale durable remediation"
                    in str(exc)
                )

                return "denied", None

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

    assert accepted.state is (
        RemediationState.REQUIRES_RECONCILIATION
    )

    assert store.get_remediation_record(
        accepted.remediation_id
    ) == accepted

    history = store.get_remediation_history(
        accepted.remediation_id
    )

    assert len(history) == 4

    assert history[-1]["new_state"] == (
        "REQUIRES_RECONCILIATION"
    )

    assert_protected_state(
        before,
        _evidence_persistence_inventory(
            case["connection"]
        ),
    )

    assert evidence_snapshot(case) == forensic_before

    assert case["adapter"].snapshot() == adapter_before

    _assert_database_integrity(
        case["connection"]
    )


def test_injected_remediation_reconciliation_failure(
    durable_remediation_case,
):

    case = durable_remediation_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    forensic_before = evidence_snapshot(case)

    connection.execute("""
        CREATE TEMP TRIGGER test_remediation_history_failure
        BEFORE INSERT ON remediation_state_history
        WHEN NEW.new_state = 'REQUIRES_RECONCILIATION'
        BEGIN
            SELECT RAISE(
                ABORT,
                'Controlled remediation history failure'
            );
        END
    """)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            sqlite3.IntegrityError,
            match="Controlled remediation history failure",
        ):

            reconcile(case)

        assert connection.in_transaction

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        # Commit the caller transaction after internal failure.
        # No partial reconciliation mutation may survive.

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    finally:

        connection.execute(
            "DROP TRIGGER test_remediation_history_failure"
        )

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert evidence_snapshot(case) == forensic_before

    assert case["store"].get_remediation_record(
        case["record"].remediation_id
    ) == case["record"]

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
        _evidence_persistence_inventory(
            connection
        ),
    )

    assert evidence_snapshot(case) == forensic_before

    _assert_database_integrity(connection)


def test_restart_uncertainty_retains_forensic_evidence(
    durable_remediation_case,
):

    case = durable_remediation_case

    receipt = apply(
        case,
        case["plan"],
    )

    forensic_before = evidence_snapshot(case)

    durable_before = _evidence_persistence_inventory(
        case["connection"]
    )

    restarted_adapter = SimulatedRemediationAdapter(
        case["policy"],
        case["states"],
    )

    assert restarted_adapter.get_receipt(
        receipt.plan_id
    ) is None

    restarted_repository = LaboratoryEvidenceRepository(
        case["repository"]._path,
        case["evidence_policy"],
    )

    database_path = next(
        row[2]
        for row in case["connection"].execute(
            "PRAGMA database_list"
        )
        if row[1] == "main"
    )

    restarted_store = EventStore(database_path)

    with closing(
        restarted_store._connect()
    ) as connection:

        worker = dict(
            case,
            store=restarted_store,
            connection=connection,
            repository=restarted_repository,
            adapter=restarted_adapter,
        )

        assert evidence_snapshot(worker) == forensic_before

        connection.execute("BEGIN IMMEDIATE")

        try:

            with pytest.raises(
                PermissionError,
                match="receipt unavailable or mismatched",
            ):

                observe(worker, receipt)

            assert (
                _evidence_persistence_inventory(connection)
                == durable_before
            )

            result = reconcile(
                worker,
                reason="Simulation state unavailable after restart",
            )

            connection.commit()

        except BaseException:

            connection.rollback()

            raise

    assert result.state is (
        RemediationState.REQUIRES_RECONCILIATION
    )

    assert result.failure_reason == (
        "Remediation uncertainty: "
        "Simulation state unavailable after restart"
    )

    assert case["store"].get_remediation_record(
        result.remediation_id
    ) == result

    assert evidence_snapshot(case) == forensic_before

    assert_protected_state(
        durable_before,
        _evidence_persistence_inventory(
            case["connection"]
        ),
    )

    with pytest.raises(PermissionError):

        authorize_operational_remediation(
            receipt
        )

    _assert_database_integrity(
        case["connection"]
    )


def test_stale_evidence_denies_result_observation(
    durable_remediation_case,
):

    case = durable_remediation_case

    connection = case["connection"]

    receipt = apply(
        case,
        case["plan"],
    )

    before = _evidence_persistence_inventory(
        connection
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        observation = observe(
            case,
            receipt,
        )

        with pytest.raises(PermissionError):

            authorize_operational_remediation_result(
                observation
            )

        changed = transfer_checkpoint(
            case,
            case["checkpoints"][0],
        )

        assert len(changed.custody) == 2

        with pytest.raises(
            RuntimeError,
            match="checkpoint mismatch",
        ):

            observe(case, receipt)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        result = reconcile(
            case,
            reason="Evidence checkpoint changed after execution",
        )

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert result.state is (
        RemediationState.REQUIRES_RECONCILIATION
    )

    with pytest.raises(PermissionError):

        authorize_operational_remediation_result(
            observation
        )

    assert_protected_state(
        before,
        _evidence_persistence_inventory(
            connection
        ),
    )

    assert case["repository"].read(
        changed.artifact.artifact_id,
        expected_head=changed.custody_head,
    ) == changed

    _assert_database_integrity(connection)
