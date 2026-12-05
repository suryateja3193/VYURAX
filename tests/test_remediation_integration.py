"""Permanent laboratory remediation integration regression.

The durable lifecycle prerequisites in these tests are constructed
only in isolated test databases. They are not operational quarantine
or remediation authorization.
"""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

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
    SimulatedConfigurationState,
    SimulatedRemediationAdapter,
)

from backend.app.core.remediation_integration import (
    validate_durable_remediation_context,
    validate_simulated_remediation_result,
    observe_current_simulated_remediation,
    authorize_operational_remediation_result,
    reconcile_uncertain_remediation,
)

from backend.app.models.acrr_models import (
    RemediationState,
)

from test_operation_ownership import (
    database,
    _prepare_retrieval_fixture,
    _lifecycle_context,
    _advance_reconciliation_fixture,
    _persist_lifecycle,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)

from test_remediation_execution import (
    APPROVED_DIGEST,
    build,
    binding,
    apply,
)


@pytest.fixture
def durable_remediation_case(database, tmp_path):

    connection, store = (
        _prepare_retrieval_fixture(database)
    )

    initial = store.get_remediation_record(
        "retrieval-test"
    )

    quarantined = _advance_reconciliation_fixture(
        connection,
        store,
        initial,
        1,
    )

    context = _lifecycle_context(quarantined)

    evidence_policy = ForensicEvidencePolicy(
        deployment_id="controlled-laboratory",
        policy_version=quarantined.policy_version,
        source_ids=frozenset({"synthetic-source"}),
        collector_ids=frozenset({"collector"}),
        custodian_ids=frozenset({
            "custodian-one",
            "custodian-two",
        }),
        allowed_categories=frozenset({
            EvidenceCategory.CONFIGURATION_SNAPSHOT,
            EvidenceCategory.SECURITY_EVENT_SAMPLE,
        }),
    )

    directory = tmp_path / "integration-evidence"

    directory.mkdir(mode=0o700)

    repository = LaboratoryEvidenceRepository(
        directory
        / "laboratory-forensic-evidence.sqlite3",
        evidence_policy,
        create=True,
    )

    evidence = []

    for category, content in (
        (
            EvidenceCategory.CONFIGURATION_SNAPSHOT,
            b"original synthetic configuration",
        ),
        (
            EvidenceCategory.SECURITY_EVENT_SAMPLE,
            b"synthetic security event",
        ),
    ):

        result = repository.preserve(
            quarantined,
            context,
            source_id="synthetic-source",
            collector_id="collector",
            custodian_id="custodian-one",
            category=category,
            content=content,
            collected_at=quarantined.updated_at,
        )

        evidence.append(result)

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
        resource_id="simulated-target",
        formation=record.formation,
        layer_id=record.layer_id,
        function=record.function,
        component_generation=record.component_generation,
        mode=IsolationMode.SIMULATION,
    )

    partner = replace(
        target,
        component_id=record.active_component_id,
        resource_id="simulated-active",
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
            "management",
        }),
        executor_ids=frozenset({
            "remediation-executor",
        }),
        evidence_policy_digest=(
            evidence_policy.policy_digest
        ),
        approved_configuration_digest=APPROVED_DIGEST,
    )

    checkpoints = tuple(
        EvidenceCheckpoint(
            artifact_id=item.artifact.artifact_id,
            custody_head=item.custody_head,
        )
        for item in evidence
    )

    states = (
        SimulatedConfigurationState(
            target.resource_id,
            evidence[0].artifact.content_digest,
        ),
        SimulatedConfigurationState(
            partner.resource_id,
            "b" * 64,
        ),
        SimulatedConfigurationState(
            "management",
            "c" * 64,
        ),
        SimulatedConfigurationState(
            "unrelated",
            "d" * 64,
        ),
    )

    adapter = SimulatedRemediationAdapter(
        policy,
        states,
    )

    case = {
        "connection": connection,
        "store": store,
        "record": record,
        "context": _lifecycle_context(record),
        "policy": policy,
        "evidence_policy": evidence_policy,
        "repository": repository,
        "checkpoints": checkpoints,
        "states": states,
        "adapter": adapter,
        "before": adapter.snapshot(),
    }

    case["plan"] = build(case)

    return case


def validate_context(case, **changes):

    arguments = {
        **binding(case),
        "plan": case["plan"],
    }

    arguments.update(changes)

    return validate_durable_remediation_context(
        case["store"],
        case["connection"],
        **arguments,
    )


def observe(case, receipt, **changes):

    arguments = {
        **binding(case),
        "plan": case["plan"],
        "adapter": case["adapter"],
        "receipt": receipt,
        "expected_before": case["before"],
        "observer_id": "independent-observer",
    }

    arguments.update(changes)

    return observe_current_simulated_remediation(
        case["store"],
        case["connection"],
        **arguments,
    )


def reconcile(case, **changes):

    arguments = {
        "record": case["record"],
        "lifecycle_sequence": 3,
        "actor_id": "reconciliation-operator",
        "reason": "Remediation outcome uncertain",
    }

    arguments.update(changes)

    return reconcile_uncertain_remediation(
        case["store"],
        case["connection"],
        **arguments,
    )


def test_durable_context_and_remediation_observation(
    durable_remediation_case,
):

    case = durable_remediation_case
    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        assert validate_context(case) == case["plan"]

        receipt = apply(case, case["plan"])

        observation = observe(case, receipt)

        assert observation.plan_id == (
            case["plan"].plan_id
        )

        assert observation.receipt_id == (
            receipt.receipt_id
        )

        assert observation.after_digest == APPROVED_DIGEST

        assert observation.mode is IsolationMode.SIMULATION

        assert len(observation.observation_id) == 64

        with pytest.raises(FrozenInstanceError):

            observation.observer_id = "other"

        with pytest.raises(
            PermissionError,
            match="Simulation cannot authorize",
        ):

            authorize_operational_remediation_result(
                observation
            )

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert case["store"].get_remediation_record(
        case["record"].remediation_id
    ) == case["record"]

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "stale-record",
    "wrong-sequence",
    "disabled-policy",
    "modified-plan",
    "generation-drift",
    "missing-ownership",
    "stale-evidence",
])
def test_durable_remediation_context_rejection(
    durable_remediation_case,
    mode,
):

    case = durable_remediation_case
    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    changes = {}
    expected = PermissionError

    try:

        if mode == "stale-record":

            changes["record"] = replace(
                case["record"],
                reason="Substituted remediation record",
            )

        elif mode == "wrong-sequence":

            changes["lifecycle_sequence"] = 4

        elif mode == "disabled-policy":

            changes["policy"] = replace(
                case["policy"],
                enabled=False,
            )

        elif mode == "modified-plan":

            changes["plan"] = replace(
                case["plan"],
                policy_digest="f" * 64,
            )

        elif mode == "generation-drift":

            connection.execute(
                """
                UPDATE security_components
                SET component_generation =
                    component_generation + 1
                WHERE component_id = ?
                """,
                (case["record"].component_id,),
            )

        elif mode == "missing-ownership":

            cursor = connection.execute(
                """
                DELETE FROM component_operation_claims
                """
            )

            assert cursor.rowcount > 0

        else:

            checkpoint = case["checkpoints"][0]

            case["repository"].append_custody(
                checkpoint.artifact_id,
                expected_head=checkpoint.custody_head,
                action=CustodyAction.TRANSFERRED,
                actor_id="custodian-one",
                custodian_id="custodian-two",
            )

            expected = RuntimeError

        before = _evidence_persistence_inventory(
            connection
        )

        with pytest.raises(expected):

            validate_context(case, **changes)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        assert (
            case["adapter"].snapshot()
            == case["before"]
        )

    finally:

        connection.rollback()


@pytest.mark.parametrize("mode", [
    "same-actor",
    "missing-target",
    "missing-protected",
    "changed-inventory",
    "wrong-before",
    "wrong-after",
    "wrong-plan",
    "changed-partner",
    "changed-unrelated",
    "duplicate-resource",
    "mutable-inventory",
    "future-receipt",
])
def test_invalid_remediation_observation_rejected(
    durable_remediation_case,
    mode,
):

    case = durable_remediation_case

    plan = case["plan"]

    receipt = apply(case, plan)

    before = list(case["before"])

    after = list(case["adapter"].snapshot())

    target = plan.target.resource_id

    partner = plan.active_partner.resource_id

    observer = "independent-observer"

    assessment_time = datetime.now(timezone.utc)

    expected = PermissionError

    if mode == "same-actor":

        observer = receipt.executor_id

    elif mode == "missing-target":

        before = [
            item for item in before
            if item.resource_id != target
        ]

        after = [
            item for item in after
            if item.resource_id != target
        ]

    elif mode == "missing-protected":

        before = [
            item for item in before
            if item.resource_id != partner
        ]

        after = [
            item for item in after
            if item.resource_id != partner
        ]

    elif mode == "changed-inventory":

        after.append(
            SimulatedConfigurationState(
                "unexpected-resource",
                "e" * 64,
            )
        )

    elif mode == "wrong-before":

        before = [
            replace(item, configuration_digest="f" * 64)
            if item.resource_id == target
            else item
            for item in before
        ]

    elif mode == "wrong-after":

        after = [
            replace(item, configuration_digest="f" * 64)
            if item.resource_id == target
            else item
            for item in after
        ]

    elif mode == "wrong-plan":

        after = [
            replace(item, applied_plan_id="f" * 64)
            if item.resource_id == target
            else item
            for item in after
        ]

    elif mode == "changed-partner":

        after = [
            replace(item, configuration_digest="f" * 64)
            if item.resource_id == partner
            else item
            for item in after
        ]

    elif mode == "changed-unrelated":

        after = [
            replace(item, configuration_digest="f" * 64)
            if item.resource_id == "unrelated"
            else item
            for item in after
        ]

    elif mode == "duplicate-resource":

        after.append(after[0])
        expected = ValueError

    elif mode == "mutable-inventory":

        expected = ValueError

    else:

        assessment_time = (
            receipt.executed_at
            - timedelta(microseconds=1)
        )

    with pytest.raises(expected):

        validate_simulated_remediation_result(
            plan,
            receipt,
            expected_before=tuple(before),
            observed_after=(
                after
                if mode == "mutable-inventory"
                else tuple(after)
            ),
            observer_id=observer,
            assessment_time=assessment_time,
        )


@pytest.mark.parametrize("mode", [
    "restart",
    "modified-receipt",
])
def test_current_remediation_receipt_required(
    durable_remediation_case,
    mode,
):

    case = durable_remediation_case
    connection = case["connection"]

    receipt = apply(case, case["plan"])

    changes = {}

    if mode == "restart":

        changes["adapter"] = SimulatedRemediationAdapter(
            case["policy"],
            case["states"],
        )

    else:

        receipt = replace(
            receipt,
            executed_at=(
                receipt.executed_at
                + timedelta(microseconds=1)
            ),
        )

    before = _evidence_persistence_inventory(
        connection
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            PermissionError,
            match="receipt unavailable or mismatched",
        ):

            observe(case, receipt, **changes)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()


def test_remediation_observation_consistency(
    durable_remediation_case,
    monkeypatch,
):

    case = durable_remediation_case

    connection = case["connection"]

    receipt = apply(case, case["plan"])

    original = SimulatedRemediationAdapter.snapshot

    calls = []

    def changing_snapshot(self):

        result = original(self)

        calls.append(True)

        if len(calls) == 2:

            return tuple(
                item
                for item in result
                if item.resource_id != "unrelated"
            )

        return result

    before = _evidence_persistence_inventory(
        connection
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        with monkeypatch.context() as patch:

            patch.setattr(
                SimulatedRemediationAdapter,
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
            _evidence_persistence_inventory(connection)
            == before
        )

        assert observe(
            case,
            receipt,
        ).receipt_id == receipt.receipt_id

    finally:

        connection.rollback()


@pytest.mark.parametrize("mode", [
    "commit",
    "rollback",
])
def test_remediation_reconciliation_preserves_trust(
    durable_remediation_case,
    mode,
):

    case = durable_remediation_case
    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    evidence_before = tuple(
        case["repository"].read(
            item.artifact_id,
            expected_head=item.custody_head,
        )
        for item in case["checkpoints"]
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = reconcile(case)

        assert result.state is (
            RemediationState.REQUIRES_RECONCILIATION
        )

        assert result.failure_reason.startswith(
            "Remediation uncertainty:"
        )

        after = _evidence_persistence_inventory(
            connection
        )

        for table in before:

            if table not in (
                "remediation_journal",
                "remediation_state_history",
            ):

                assert after[table] == before[table]

        if mode == "commit":

            connection.commit()

        else:

            connection.rollback()

    except BaseException:

        connection.rollback()

        raise

    expected = (
        result
        if mode == "commit"
        else case["record"]
    )

    assert case["store"].get_remediation_record(
        expected.remediation_id
    ) == expected

    if mode == "rollback":

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    assert evidence_before == tuple(
        case["repository"].read(
            item.artifact_id,
            expected_head=item.custody_head,
        )
        for item in case["checkpoints"]
    )

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "stale-sequence",
    "invalid-actor",
    "invalid-reason",
    "missing-ownership",
])
def test_invalid_remediation_reconciliation(
    durable_remediation_case,
    mode,
):

    case = durable_remediation_case
    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    changes = {}

    expected = PermissionError

    try:

        if mode == "stale-sequence":

            changes["lifecycle_sequence"] = 4

        elif mode == "invalid-actor":

            changes["actor_id"] = ""
            expected = ValueError

        elif mode == "invalid-reason":

            changes["reason"] = ""
            expected = ValueError

        else:

            connection.execute(
                "DELETE FROM component_operation_claims"
            )

        before = _evidence_persistence_inventory(
            connection
        )

        with pytest.raises(expected):

            reconcile(case, **changes)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()


@pytest.mark.parametrize("mode", [
    "no-transaction",
    "foreign-keys-disabled",
])
def test_remediation_transaction_boundary(
    durable_remediation_case,
    mode,
):

    case = durable_remediation_case
    connection = case["connection"]

    assert not connection.in_transaction

    if mode == "foreign-keys-disabled":

        connection.execute(
            "PRAGMA foreign_keys = OFF"
        )

        connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(RuntimeError):

            validate_context(case)

        with pytest.raises(RuntimeError):

            reconcile(case)

    finally:

        if connection.in_transaction:

            connection.rollback()

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )


def test_reconciliation_invalidates_stale_remediation(
    durable_remediation_case,
):

    case = durable_remediation_case
    connection = case["connection"]

    receipt = apply(case, case["plan"])

    connection.execute("BEGIN IMMEDIATE")

    try:

        observation = observe(case, receipt)

        result = reconcile(case)

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert result.state is (
        RemediationState.REQUIRES_RECONCILIATION
    )

    before = _evidence_persistence_inventory(
        connection
    )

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

        with pytest.raises(PermissionError):

            authorize_operational_remediation_result(
                observation
            )

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()
