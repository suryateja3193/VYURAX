"""Permanent quarantine containment and integration regression."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.quarantine_policy import (
    IsolationMode,
    QuarantinePolicy,
    QuarantineResourceBinding,
    REQUIRED_RESTRICTIONS,
    build_quarantine_plan,
)

from backend.app.core.quarantine_execution import (
    SimulatedIsolationAdapter,
    SimulatedResourceState,
)

from backend.app.core.quarantine_integration import (
    validate_simulated_containment,
    validate_durable_quarantine_context,
    observe_current_simulated_quarantine,
    authorize_operational_quarantine,
    reconcile_uncertain_quarantine,
)

from backend.app.models.acrr_models import (
    RemediationState,
)

from test_operation_ownership import (
    database,
    _prepare_retrieval_fixture,
    _lifecycle_context,
    _ownership_inventory,
    _assert_database_integrity,
)


@pytest.fixture
def integration_case(database):

    connection, store = (
        _prepare_retrieval_fixture(database)
    )

    record = store.get_remediation_record(
        "retrieval-test"
    )

    context = _lifecycle_context(record)

    target = QuarantineResourceBinding(
        deployment_id="controlled-laboratory",
        component_id=record.component_id,
        resource_id="simulated-target",
        formation=record.formation,
        layer_id=record.layer_id,
        function=record.function,
        component_generation=(
            record.component_generation
        ),
        mode=IsolationMode.SIMULATION,
    )

    partner = replace(
        target,
        component_id=record.active_component_id,
        resource_id="simulated-partner",
        component_generation=(
            record.active_component_generation
        ),
    )

    policy = QuarantinePolicy(
        deployment_id=target.deployment_id,
        policy_version=record.policy_version,
        bindings=(target, partner),
        permitted_target_ids=frozenset({
            target.component_id,
        }),
        protected_resource_ids=frozenset({
            partner.resource_id,
            "management",
            "host",
        }),
        restrictions=REQUIRED_RESTRICTIONS,
    )

    plan = build_quarantine_plan(
        policy,
        record,
        context,
        lifecycle_sequence=1,
        requested_resource_id=target.resource_id,
        requested_mode=IsolationMode.SIMULATION,
    )

    adapter = SimulatedIsolationAdapter(
        deployment_id=policy.deployment_id,
        bindings=policy.bindings,
        protected_resource_ids=(
            policy.protected_resource_ids
        ),
    )

    return {
        "connection": connection,
        "store": store,
        "record": record,
        "context": context,
        "policy": policy,
        "plan": plan,
        "adapter": adapter,
        "before": adapter.snapshot(),
    }


def binding(case):

    return {
        "record": case["record"],
        "context": case["context"],
        "policy": case["policy"],
        "plan": case["plan"],
        "lifecycle_sequence": 1,
    }


def validate_context(case, **changes):

    arguments = binding(case)

    arguments.update(changes)

    return validate_durable_quarantine_context(
        case["store"],
        case["connection"],
        **arguments,
    )


def execute_simulation(case):

    arguments = binding(case)

    arguments.pop("plan")

    return case["adapter"].execute(
        case["plan"],
        **arguments,
    )


def observe(case, receipt, **changes):

    arguments = binding(case)

    arguments.update({
        "adapter": case["adapter"],
        "receipt": receipt,
        "expected_before": case["before"],
        "execution_actor_id": "executor",
        "observer_id": "observer",
    })

    arguments.update(changes)

    return observe_current_simulated_quarantine(
        case["store"],
        case["connection"],
        **arguments,
    )


def reconcile(case, **changes):

    arguments = {
        "record": case["record"],
        "lifecycle_sequence": 1,
        "actor_id": "reconciliation-operator",
        "reason": "Containment cannot be established",
    }

    arguments.update(changes)

    return reconcile_uncertain_quarantine(
        case["store"],
        case["connection"],
        **arguments,
    )


def test_durable_context_and_simulated_observation(
    integration_case,
):

    case = integration_case

    connection = case["connection"]

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        assert validate_context(case) == case["plan"]

        receipt = execute_simulation(case)

        observation = observe(
            case,
            receipt,
        )

        assert observation.plan_id == (
            case["plan"].plan_id
        )

        assert observation.receipt_id == (
            receipt.receipt_id
        )

        assert observation.mode is (
            IsolationMode.SIMULATION
        )

        assert observation.restrictions == (
            REQUIRED_RESTRICTIONS
        )

        assert len(observation.observation_id) == 64

        with pytest.raises(
            PermissionError,
            match="Simulation cannot authorize",
        ):

            authorize_operational_quarantine(
                observation
            )

        assert (
            _ownership_inventory(connection)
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
])
def test_durable_context_rejects_stale_authority(
    integration_case,
    mode,
):

    case = integration_case

    connection = case["connection"]

    changes = {}

    connection.execute("BEGIN IMMEDIATE")

    try:

        expected = PermissionError

        if mode == "stale-record":

            changes["record"] = replace(
                case["record"],
                reason="Different operation snapshot",
            )

        elif mode == "wrong-sequence":

            changes["lifecycle_sequence"] = 2

            expected = ValueError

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

        else:

            connection.execute(
                """
                UPDATE security_components
                SET component_generation =
                    component_generation + 1
                WHERE component_id = ?
                """,
                (case["record"].component_id,),
            )

        before = _ownership_inventory(connection)

        with pytest.raises(expected):

            validate_context(
                case,
                **changes,
            )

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


@pytest.mark.parametrize("mode", [
    "same-actor",
    "missing-target",
    "missing-protected",
    "unrestricted-target",
    "wrong-target-plan",
    "protected-restricted",
    "changed-nontarget",
    "duplicate-resource",
    "future-receipt",
    "mutable-inventory",
])
def test_containment_observation_rejects_invalid_evidence(
    integration_case,
    mode,
):

    case = integration_case

    receipt = execute_simulation(case)

    plan = case["plan"]

    before = list(case["before"])

    after = list(
        case["adapter"].snapshot()
    )

    target = plan.target.resource_id

    partner = plan.active_partner.resource_id

    arguments = {
        "execution_actor_id": "executor",
        "observer_id": "observer",
        "assessment_time": datetime.now(timezone.utc),
    }

    expected = PermissionError

    if mode == "same-actor":

        arguments["observer_id"] = "executor"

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

    elif mode == "unrestricted-target":

        after = [
            SimulatedResourceState(target)
            if item.resource_id == target
            else item
            for item in after
        ]

    elif mode == "wrong-target-plan":

        after = [
            replace(
                item,
                quarantine_plan_id="f" * 64,
            )
            if item.resource_id == target
            else item
            for item in after
        ]

    elif mode == "protected-restricted":

        restricted = SimulatedResourceState(
            partner,
            REQUIRED_RESTRICTIONS,
            "e" * 64,
        )

        before = [
            restricted
            if item.resource_id == partner
            else item
            for item in before
        ]

        after = [
            restricted
            if item.resource_id == partner
            else item
            for item in after
        ]

    elif mode == "changed-nontarget":

        after = [
            SimulatedResourceState(
                partner,
                REQUIRED_RESTRICTIONS,
                "e" * 64,
            )
            if item.resource_id == partner
            else item
            for item in after
        ]

    elif mode == "duplicate-resource":

        after.append(after[0])

        expected = ValueError

    elif mode == "future-receipt":

        arguments["assessment_time"] = (
            receipt.executed_at
            - timedelta(microseconds=1)
        )

    else:

        expected = ValueError

    arguments["expected_before"] = tuple(before)

    arguments["observed_after"] = (
        after
        if mode == "mutable-inventory"
        else tuple(after)
    )

    with pytest.raises(expected):

        validate_simulated_containment(
            plan,
            receipt,
            **arguments,
        )


def test_restarted_adapter_cannot_confirm_containment(
    integration_case,
):

    case = integration_case

    connection = case["connection"]

    receipt = execute_simulation(case)

    policy = case["policy"]

    restarted = SimulatedIsolationAdapter(
        deployment_id=policy.deployment_id,
        bindings=policy.bindings,
        protected_resource_ids=(
            policy.protected_resource_ids
        ),
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            PermissionError,
            match="receipt unavailable",
        ):

            observe(
                case,
                receipt,
                adapter=restarted,
            )

    finally:

        connection.rollback()


def test_uncertain_quarantine_preserves_ownership(
    integration_case,
):

    case = integration_case

    connection = case["connection"]

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = reconcile(case)

        assert result.state is (
            RemediationState.REQUIRES_RECONCILIATION
        )

        after = _ownership_inventory(connection)

        for table in (
            "security_components",
            "recovery_journal",
            "component_operation_claims",
            "defensive_strategy_revisions",
        ):

            assert after[table] == before[table]

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert case["store"].get_remediation_record(
        result.remediation_id
    ) == result

    assert result.failure_reason.startswith(
        "Quarantine uncertainty:"
    )

    _assert_database_integrity(connection)


def test_quarantine_reconciliation_caller_rollback(
    integration_case,
):

    case = integration_case

    connection = case["connection"]

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = reconcile(case)

        assert result.state is (
            RemediationState.REQUIRES_RECONCILIATION
        )

    finally:

        connection.rollback()

    assert (
        _ownership_inventory(connection)
        == before
    )


def test_quarantine_requires_active_transaction(
    integration_case,
):

    case = integration_case

    assert not case["connection"].in_transaction

    with pytest.raises(RuntimeError):

        validate_context(case)

    with pytest.raises(RuntimeError):

        reconcile(case)


def test_stale_reconciliation_snapshot_is_rejected(
    integration_case,
):

    case = integration_case

    connection = case["connection"]

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            PermissionError,
            match="Stale reconciliation",
        ):

            reconcile(
                case,
                lifecycle_sequence=2,
            )

        assert (
            _ownership_inventory(connection)
            == before
        )

    finally:

        connection.rollback()
