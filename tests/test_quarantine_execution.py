"""Permanent controlled quarantine execution regression."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest

import backend.app.core.quarantine_execution as execution

from backend.app.core.quarantine_execution import (
    QuarantineExecutionReceipt,
    SimulatedIsolationAdapter,
    SimulatedResourceState,
    validate_execution_receipt,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
    IsolationRestriction,
    REQUIRED_RESTRICTIONS,
)

from backend.app.models.acrr_models import (
    RemediationState,
)

from test_quarantine_policy import (
    quarantine_case,
    build,
)


def adapter_for(case, **changes):

    policy = case["policy"]

    arguments = {
        "deployment_id": policy.deployment_id,
        "bindings": policy.bindings,
        "protected_resource_ids": (
            policy.protected_resource_ids
        ),
    }

    arguments.update(changes)

    return SimulatedIsolationAdapter(
        **arguments
    )


def apply(case, adapter, plan=None, **changes):

    if plan is None:

        plan = build(case)

    arguments = {
        "policy": case["policy"],
        "record": case["record"],
        "context": case["context"],
        "lifecycle_sequence": 1,
    }

    arguments.update(changes)

    return adapter.execute(
        plan,
        **arguments,
    )


def test_simulated_quarantine_execution(
    quarantine_case,
):

    case = quarantine_case

    adapter = adapter_for(case)

    plan = build(case)

    before = {
        state.resource_id: state
        for state in adapter.snapshot()
    }

    receipt = apply(
        case,
        adapter,
        plan,
    )

    after = {
        state.resource_id: state
        for state in adapter.snapshot()
    }

    assert type(receipt) is QuarantineExecutionReceipt

    assert receipt.mode is IsolationMode.SIMULATION

    assert adapter.mode is IsolationMode.SIMULATION

    assert receipt.plan_id == plan.plan_id

    assert receipt.target == plan.target

    assert receipt.active_partner == plan.active_partner

    assert receipt.executed_at >= plan.prepared_at

    assert receipt.restrictions == REQUIRED_RESTRICTIONS

    assert validate_execution_receipt(
        receipt,
        plan,
    ) == receipt

    assert adapter.get_receipt(
        plan.plan_id
    ) == receipt

    assert len(receipt.receipt_id) == 64

    target = plan.target.resource_id

    assert after[target].restrictions == (
        REQUIRED_RESTRICTIONS
    )

    assert after[target].quarantine_plan_id == (
        plan.plan_id
    )

    assert adapter.observe(target) == after[target]

    assert before.keys() == after.keys()

    for identity in before:

        if identity != target:

            assert after[identity] == before[identity]

    assert (
        case["record"].state
        is RemediationState.PREPARED
    )


def test_duplicate_execution_is_idempotent(
    quarantine_case,
):

    case = quarantine_case

    adapter = adapter_for(case)

    plan = build(case)

    first = apply(
        case,
        adapter,
        plan,
    )

    before = adapter.snapshot()

    second = apply(
        case,
        adapter,
        plan,
    )

    assert second == first

    assert second.receipt_id == first.receipt_id

    assert second.executed_at == first.executed_at

    assert adapter.snapshot() == before


def test_conflicting_plan_cannot_replace_quarantine(
    quarantine_case,
):

    case = quarantine_case

    adapter = adapter_for(case)

    original = build(case)

    first = apply(
        case,
        adapter,
        original,
    )

    before = adapter.snapshot()

    record = replace(
        case["record"],
        remediation_id="different-remediation",
    )

    competing = build(
        case,
        record=record,
    )

    assert competing.plan_id != original.plan_id

    with pytest.raises(
        PermissionError,
        match="already has",
    ):

        apply(
            case,
            adapter,
            competing,
            record=record,
        )

    assert adapter.snapshot() == before

    assert adapter.get_receipt(
        competing.plan_id
    ) is None

    assert adapter.get_receipt(
        original.plan_id
    ) == first


@pytest.mark.parametrize("mode", [
    "empty-bindings",
    "mutable-bindings",
    "duplicate-component",
    "duplicate-resource",
    "wrong-deployment",
    "enforcement-binding",
    "empty-protected",
    "mutable-protected",
    "invalid-protected-identity",
])
def test_adapter_rejects_invalid_provisioning(
    quarantine_case,
    mode,
):

    case = quarantine_case

    target = case["target"]
    active = case["active"]

    changes = {}

    expected = ValueError

    if mode == "empty-bindings":

        changes["bindings"] = ()

    elif mode == "mutable-bindings":

        changes["bindings"] = [
            target,
            active,
        ]

    elif mode == "duplicate-component":

        changes["bindings"] = (
            target,
            active,
            replace(
                target,
                resource_id="other-resource",
            ),
        )

    elif mode == "duplicate-resource":

        changes["bindings"] = (
            target,
            replace(
                active,
                resource_id=target.resource_id,
            ),
        )

    elif mode == "wrong-deployment":

        changes["deployment_id"] = (
            "different-deployment"
        )

    elif mode == "enforcement-binding":

        changes["bindings"] = (
            replace(
                target,
                mode=IsolationMode.ENFORCEMENT,
            ),
            active,
        )

        expected = PermissionError

    elif mode == "empty-protected":

        changes["protected_resource_ids"] = (
            frozenset()
        )

    elif mode == "mutable-protected":

        changes["protected_resource_ids"] = {
            active.resource_id,
        }

    else:

        changes["protected_resource_ids"] = (
            frozenset({
                "invalid\x00resource",
            })
        )

    with pytest.raises(expected):

        adapter_for(
            case,
            **changes,
        )


@pytest.mark.parametrize("mode", [
    "unknown-observation",
    "missing-target",
    "missing-active",
    "changed-resource-binding",
    "changed-generation-binding",
    "different-protected-inventory",
    "different-adapter-deployment",
])
def test_adapter_rejects_unprovisioned_resources(
    quarantine_case,
    mode,
):

    case = quarantine_case

    target = case["target"]
    active = case["active"]

    policy = case["policy"]

    changes = {}

    if mode == "missing-target":

        changes["bindings"] = (
            active,
        )

    elif mode == "missing-active":

        changes["bindings"] = (
            target,
        )

    elif mode == "changed-resource-binding":

        changes["bindings"] = (
            replace(
                target,
                resource_id="different-resource",
            ),
            active,
        )

    elif mode == "changed-generation-binding":

        changes["bindings"] = (
            replace(
                target,
                component_generation=(
                    target.component_generation + 1
                ),
            ),
            active,
        )

    elif mode == "different-protected-inventory":

        changes["protected_resource_ids"] = (
            policy.protected_resource_ids
            | {"additional-protected"}
        )

    elif mode == "different-adapter-deployment":

        changes["deployment_id"] = (
            "different-deployment"
        )

        changes["bindings"] = tuple(
            replace(
                item,
                deployment_id="different-deployment",
            )
            for item in policy.bindings
        )

    adapter = adapter_for(
        case,
        **changes,
    )

    before = adapter.snapshot()

    plan = build(case)

    with pytest.raises(PermissionError):

        if mode == "unknown-observation":

            adapter.observe(
                "unknown-resource"
            )

        else:

            apply(
                case,
                adapter,
                plan,
            )

    assert adapter.snapshot() == before

    assert adapter.get_receipt(
        plan.plan_id
    ) is None


@pytest.mark.parametrize("mode", [
    "modified-plan",
    "disabled-policy",
    "stale-context",
    "wrong-lifecycle",
    "wrong-sequence",
    "changed-strategy",
    "changed-policy-content",
])
def test_execution_requires_current_supplied_plan_binding(
    quarantine_case,
    mode,
):

    case = quarantine_case

    adapter = adapter_for(case)

    plan = build(case)

    before = adapter.snapshot()

    changes = {}

    expected = PermissionError

    if mode == "modified-plan":

        plan = replace(
            plan,
            policy_digest="f" * 64,
        )

    elif mode == "disabled-policy":

        changes["policy"] = replace(
            case["policy"],
            enabled=False,
        )

    elif mode == "stale-context":

        changes["context"] = replace(
            case["context"],
            component_generation=4,
        )

        expected = ValueError

    elif mode == "wrong-lifecycle":

        changes["record"] = replace(
            case["record"],
            state=RemediationState.QUARANTINED,
        )

    elif mode == "wrong-sequence":

        changes["lifecycle_sequence"] = 2

    elif mode == "changed-strategy":

        changes["context"] = replace(
            case["context"],
            active_strategy_id="other-strategy",
        )

    else:

        changes["policy"] = replace(
            case["policy"],
            protected_resource_ids=(
                case["policy"].protected_resource_ids
                | {"additional-protected"}
            ),
        )

    with pytest.raises(expected):

        apply(
            case,
            adapter,
            plan,
            **changes,
        )

    assert adapter.snapshot() == before

    assert adapter.get_receipt(
        plan.plan_id
    ) is None


@pytest.mark.parametrize("field,value", [
    ("plan_id", "f" * 64),
    ("remediation_id", "other-remediation"),
    ("policy_digest", "e" * 64),
    ("target", "changed-target"),
    ("active_partner", "changed-partner"),
    ("executed_at", "before-preparation"),
])
def test_receipt_rejects_invalid_plan_binding(
    quarantine_case,
    field,
    value,
):

    case = quarantine_case

    adapter = adapter_for(case)

    plan = build(case)

    receipt = apply(
        case,
        adapter,
        plan,
    )

    if field == "target":

        value = replace(
            receipt.target,
            resource_id="substituted-target",
        )

    elif field == "active_partner":

        value = replace(
            receipt.active_partner,
            resource_id="substituted-partner",
        )

    elif field == "executed_at":

        value = (
            plan.prepared_at
            - timedelta(microseconds=1)
        )

    changed = replace(
        receipt,
        **{field: value},
    )

    assert changed.receipt_id != receipt.receipt_id

    with pytest.raises(PermissionError):

        validate_execution_receipt(
            changed,
            plan,
        )


def test_resource_observation_and_receipt_immutability(
    quarantine_case,
):

    case = quarantine_case

    adapter = adapter_for(case)

    plan = build(case)

    receipt = apply(
        case,
        adapter,
        plan,
    )

    observation = adapter.observe(
        plan.target.resource_id
    )

    before = adapter.snapshot()

    with pytest.raises(FrozenInstanceError):

        observation.restrictions = frozenset()

    with pytest.raises(FrozenInstanceError):

        receipt.plan_id = "f" * 64

    with pytest.raises(FrozenInstanceError):

        receipt.target.resource_id = (
            "different-resource"
        )

    modified_observation = replace(
        observation,
        restrictions=frozenset(),
        quarantine_plan_id=None,
    )

    assert not modified_observation.restrictions

    assert adapter.snapshot() == before

    assert adapter.observe(
        plan.target.resource_id
    ) == observation


@pytest.mark.parametrize("mode", [
    "partial-restrictions",
    "unbound-restrictions",
    "mutable-restrictions",
    "invalid-plan-digest",
])
def test_invalid_simulated_resource_state(
    quarantine_case,
    mode,
):

    plan = build(quarantine_case)

    values = {
        "resource_id": plan.target.resource_id,
        "restrictions": REQUIRED_RESTRICTIONS,
        "quarantine_plan_id": plan.plan_id,
    }

    if mode == "partial-restrictions":

        values["restrictions"] = (
            REQUIRED_RESTRICTIONS
            - {IsolationRestriction.DENY_PEER_ACCESS}
        )

    elif mode == "unbound-restrictions":

        values["quarantine_plan_id"] = None

    elif mode == "mutable-restrictions":

        values["restrictions"] = set(
            REQUIRED_RESTRICTIONS
        )

    else:

        values["quarantine_plan_id"] = (
            "invalid-digest"
        )

    with pytest.raises(ValueError):

        SimulatedResourceState(
            **values
        )


@pytest.mark.parametrize("mode", [
    "incomplete-receipt",
    "enforcement-receipt",
    "same-resource",
    "naive-timestamp",
])
def test_receipt_structural_safety(
    quarantine_case,
    mode,
):

    case = quarantine_case

    adapter = adapter_for(case)

    receipt = apply(
        case,
        adapter,
    )

    expected = ValueError

    if mode == "incomplete-receipt":

        changes = {
            "restrictions": frozenset(),
        }

    elif mode == "enforcement-receipt":

        changes = {
            "mode": IsolationMode.ENFORCEMENT,
        }

        expected = PermissionError

    elif mode == "same-resource":

        changes = {
            "target": replace(
                receipt.target,
                resource_id=(
                    receipt.active_partner.resource_id
                ),
            ),
        }

        expected = PermissionError

    else:

        changes = {
            "executed_at": (
                receipt.executed_at.replace(
                    tzinfo=None
                )
            ),
        }

    with pytest.raises(expected):

        replace(
            receipt,
            **changes,
        )


def test_receipt_validation_failure_preserves_state(
    quarantine_case,
    monkeypatch,
):

    case = quarantine_case

    adapter = adapter_for(case)

    plan = build(case)

    before = adapter.snapshot()

    original = execution.validate_execution_receipt

    def fail_validation(receipt, supplied_plan):

        assert original(
            receipt,
            supplied_plan,
        ) == receipt

        raise RuntimeError(
            "Controlled receipt validation failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            execution,
            "validate_execution_receipt",
            fail_validation,
        )

        with pytest.raises(
            RuntimeError,
            match="Controlled receipt",
        ):

            apply(
                case,
                adapter,
                plan,
            )

    assert adapter.snapshot() == before

    assert adapter.get_receipt(
        plan.plan_id
    ) is None

    assert apply(
        case,
        adapter,
        plan,
    ).plan_id == plan.plan_id


@pytest.mark.parametrize("mode", [
    "identical-plan",
    "competing-plan",
])
def test_concurrent_simulated_quarantine_execution(
    quarantine_case,
    mode,
):

    case = quarantine_case

    adapter = adapter_for(case)

    first = build(case)

    second = first

    first_record = case["record"]

    second_record = first_record

    if mode == "competing-plan":

        second_record = replace(
            first_record,
            remediation_id="concurrent-remediation",
        )

        second = build(
            case,
            record=second_record,
        )

    barrier = Barrier(2)

    def worker(plan, record):

        barrier.wait(timeout=10)

        try:

            result = apply(
                case,
                adapter,
                plan,
                record=record,
            )

            return "accepted", result

        except PermissionError as exc:

            return "denied", str(exc)

    with ThreadPoolExecutor(
        max_workers=2,
    ) as executor:

        futures = [
            executor.submit(
                worker,
                plan,
                record,
            )
            for plan, record in (
                (first, first_record),
                (second, second_record),
            )
        ]

        results = [
            future.result(timeout=15)
            for future in futures
        ]

    statuses = sorted(
        status
        for status, _ in results
    )

    if mode == "identical-plan":

        assert statuses == [
            "accepted",
            "accepted",
        ]

        assert results[0][1] == results[1][1]

    else:

        assert statuses == [
            "accepted",
            "denied",
        ]

    accepted = [
        result
        for status, result in results
        if status == "accepted"
    ]

    target = adapter.observe(
        first.target.resource_id
    )

    assert target.restrictions == (
        REQUIRED_RESTRICTIONS
    )

    assert target.quarantine_plan_id == (
        accepted[0].plan_id
    )

    for identity in first.protected_resource_ids:

        protected = adapter.observe(identity)

        assert not protected.restrictions

        assert protected.quarantine_plan_id is None


def test_execution_rejects_future_preparation(
    quarantine_case,
):

    case = quarantine_case

    adapter = adapter_for(case)

    future = (
        datetime.now(timezone.utc)
        + timedelta(days=1)
    )

    record = replace(
        case["record"],
        created_at=future,
        updated_at=future,
    )

    plan = build(
        case,
        record=record,
    )

    before = adapter.snapshot()

    with pytest.raises(
        PermissionError,
        match="predates preparation",
    ):

        apply(
            case,
            adapter,
            plan,
            record=record,
        )

    assert adapter.snapshot() == before

    assert adapter.get_receipt(
        plan.plan_id
    ) is None


def test_adapter_restart_does_not_claim_durable_isolation(
    quarantine_case,
):

    case = quarantine_case

    adapter = adapter_for(case)

    plan = build(case)

    receipt = apply(
        case,
        adapter,
        plan,
    )

    restarted = adapter_for(case)

    assert restarted.get_receipt(
        receipt.plan_id
    ) is None

    assert not restarted.observe(
        plan.target.resource_id
    ).restrictions

    assert adapter.observe(
        plan.target.resource_id
    ).restrictions == REQUIRED_RESTRICTIONS

    # Process-local state must never be represented as
    # a durable or independently verified isolation result.
