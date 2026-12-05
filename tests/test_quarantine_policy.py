"""Permanent quarantine policy security regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.quarantine_policy import (
    IsolationMode,
    IsolationRestriction,
    QuarantineResourceBinding,
    QuarantinePolicy,
    QuarantinePlan,
    REQUIRED_RESTRICTIONS,
    build_quarantine_plan,
    validate_quarantine_plan,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)


NOW = datetime(
    2026, 1, 1, 12, 0,
    tzinfo=timezone.utc,
)

MAX_GENERATION = (1 << 63) - 1


@pytest.fixture(params=["primary", "secondary"])
def quarantine_case(request):

    record = RemediationRecord(
        remediation_id="remediation-1",
        recovery_id="recovery-1",
        component_id="target-component",
        active_component_id="active-component",
        formation=request.param,
        layer_id=1,
        function="perimeter",
        state=RemediationState.PREPARED,
        component_generation=3,
        active_component_generation=2,
        strategy_generation=1,
        policy_version="quarantine-policy-1",
        reason="Controlled quarantine fixture",
        created_at=NOW,
        updated_at=NOW,
    )

    context = TrustGenerationContext(
        component_id=record.component_id,
        active_component_id=record.active_component_id,
        formation=record.formation,
        layer_id=record.layer_id,
        function=record.function,
        component_generation=record.component_generation,
        active_component_generation=(
            record.active_component_generation
        ),
        strategy_generation=record.strategy_generation,
        active_strategy_id="strategy-1",
        strategy_configuration_digest="a" * 64,
        policy_version=record.policy_version,
    )

    target = QuarantineResourceBinding(
        deployment_id="controlled-laboratory",
        component_id=record.component_id,
        resource_id="simulated-target-resource",
        formation=record.formation,
        layer_id=record.layer_id,
        function=record.function,
        component_generation=record.component_generation,
        mode=IsolationMode.SIMULATION,
    )

    active = replace(
        target,
        component_id=record.active_component_id,
        resource_id="simulated-active-resource",
        component_generation=(
            record.active_component_generation
        ),
    )

    policy = QuarantinePolicy(
        deployment_id=target.deployment_id,
        policy_version=record.policy_version,
        bindings=(target, active),
        permitted_target_ids=frozenset({
            target.component_id,
        }),
        protected_resource_ids=frozenset({
            active.resource_id,
            "management-resource",
            "host-resource",
        }),
        restrictions=REQUIRED_RESTRICTIONS,
    )

    return {
        "record": record,
        "context": context,
        "target": target,
        "active": active,
        "policy": policy,
    }


def build(case, **changes):

    arguments = {
        "policy": case["policy"],
        "record": case["record"],
        "context": case["context"],
        "lifecycle_sequence": 1,
        "requested_resource_id": (
            case["target"].resource_id
        ),
        "requested_mode": IsolationMode.SIMULATION,
    }

    arguments.update(changes)

    return build_quarantine_plan(
        **arguments
    )


def validate(case, plan, **changes):

    arguments = {
        "plan": plan,
        "policy": case["policy"],
        "record": case["record"],
        "context": case["context"],
        "lifecycle_sequence": 1,
    }

    arguments.update(changes)

    return validate_quarantine_plan(
        **arguments
    )


def test_authorized_quarantine_plan(
    quarantine_case,
):

    case = quarantine_case

    plan = build(case)

    assert type(plan) is QuarantinePlan

    assert plan.target == case["target"]

    assert plan.active_partner == case["active"]

    assert plan.mode is IsolationMode.SIMULATION

    assert plan.restrictions == frozenset(
        IsolationRestriction
    )

    assert (
        plan.active_partner.resource_id
        in plan.protected_resource_ids
    )

    assert (
        plan.target.resource_id
        not in plan.protected_resource_ids
    )

    assert len(plan.plan_id) == 64

    assert all(
        character in "0123456789abcdef"
        for character in plan.plan_id
    )

    assert validate(case, plan) == plan

    assert (
        case["record"].state
        is RemediationState.PREPARED
    )


@pytest.mark.parametrize("mode", [
    "duplicate-component",
    "duplicate-resource",
    "cross-deployment",
    "unbound-target",
    "protected-target",
    "mutable-bindings",
    "mutable-targets",
    "mutable-protected-resources",
    "empty-protected-resources",
    "missing-restriction",
    "string-restrictions",
    "invalid-enabled",
])
def test_quarantine_policy_rejects_invalid_provisioning(
    quarantine_case,
    mode,
):

    case = quarantine_case

    policy = case["policy"]
    target = case["target"]
    active = case["active"]

    if mode == "duplicate-component":

        changes = {
            "bindings": (
                target,
                active,
                replace(
                    target,
                    resource_id="duplicate-component-resource",
                ),
            ),
        }

    elif mode == "duplicate-resource":

        changes = {
            "bindings": (
                target,
                replace(
                    active,
                    resource_id=target.resource_id,
                ),
            ),
        }

    elif mode == "cross-deployment":

        changes = {
            "bindings": (
                target,
                replace(
                    active,
                    deployment_id="other-deployment",
                ),
            ),
        }

    elif mode == "unbound-target":

        changes = {
            "permitted_target_ids": frozenset({
                "unbound-component",
            }),
        }

    elif mode == "protected-target":

        changes = {
            "protected_resource_ids": (
                policy.protected_resource_ids
                | {target.resource_id}
            ),
        }

    elif mode == "mutable-bindings":

        changes = {
            "bindings": list(policy.bindings),
        }

    elif mode == "mutable-targets":

        changes = {
            "permitted_target_ids": set(
                policy.permitted_target_ids
            ),
        }

    elif mode == "mutable-protected-resources":

        changes = {
            "protected_resource_ids": set(
                policy.protected_resource_ids
            ),
        }

    elif mode == "empty-protected-resources":

        changes = {
            "protected_resource_ids": frozenset(),
        }

    elif mode == "missing-restriction":

        changes = {
            "restrictions": (
                REQUIRED_RESTRICTIONS
                - {
                    IsolationRestriction.DENY_PEER_ACCESS,
                }
            ),
        }

    elif mode == "string-restrictions":

        changes = {
            "restrictions": frozenset(
                value.value
                for value in REQUIRED_RESTRICTIONS
            ),
        }

    else:

        changes = {
            "enabled": 1,
        }

    with pytest.raises(ValueError):

        replace(
            policy,
            **changes,
        )


@pytest.mark.parametrize("field,value", [
    ("resource_id", ""),
    ("resource_id", " leading"),
    ("resource_id", "invalid\x00resource"),
    ("resource_id", "\ud800"),
    ("component_id", 1),
    ("deployment_id", ""),
    ("formation", "unknown"),
    ("layer_id", True),
    ("layer_id", 9),
    ("component_generation", -1),
    ("component_generation", True),
    ("component_generation", MAX_GENERATION + 1),
    ("function", ""),
    ("mode", "SIMULATION"),
])
def test_quarantine_resource_validation(
    quarantine_case,
    field,
    value,
):

    with pytest.raises(ValueError):

        replace(
            quarantine_case["target"],
            **{field: value},
        )


@pytest.mark.parametrize("mode", [
    "disabled-policy",
    "no-permitted-targets",
    "missing-active-binding",
    "unprotected-active",
    "active-target-permitted",
    "wrong-resource",
    "active-resource",
    "host-resource",
    "unknown-resource",
    "wrong-policy-version",
    "wrong-lifecycle",
    "wrong-sequence",
    "enforcement-request",
    "enforcement-binding",
    "target-generation-mismatch",
    "active-generation-mismatch",
    "formation-mismatch",
    "layer-mismatch",
    "function-mismatch",
    "exhausted-generation",
    "changed-prepared-interval",
])
def test_quarantine_plan_rejects_unauthorized_requests(
    quarantine_case,
    mode,
):

    case = quarantine_case

    policy = case["policy"]
    record = case["record"]
    context = case["context"]
    target = case["target"]
    active = case["active"]

    changes = {}

    if mode == "disabled-policy":

        policy = replace(
            policy,
            enabled=False,
        )

    elif mode == "no-permitted-targets":

        policy = replace(
            policy,
            permitted_target_ids=frozenset(),
        )

    elif mode == "missing-active-binding":

        policy = replace(
            policy,
            bindings=(target,),
        )

    elif mode == "unprotected-active":

        policy = replace(
            policy,
            protected_resource_ids=frozenset({
                "host-resource",
            }),
        )

    elif mode == "active-target-permitted":

        policy = replace(
            policy,
            permitted_target_ids=frozenset({
                target.component_id,
                active.component_id,
            }),
            protected_resource_ids=frozenset({
                "host-resource",
            }),
        )

    elif mode == "wrong-resource":

        changes["requested_resource_id"] = (
            "other-component-resource"
        )

    elif mode == "active-resource":

        changes["requested_resource_id"] = (
            active.resource_id
        )

    elif mode == "host-resource":

        changes["requested_resource_id"] = (
            "host-resource"
        )

    elif mode == "unknown-resource":

        changes["requested_resource_id"] = (
            "unknown-resource"
        )

    elif mode == "wrong-policy-version":

        policy = replace(
            policy,
            policy_version="other-policy",
        )

    elif mode == "wrong-lifecycle":

        record = replace(
            record,
            state=RemediationState.QUARANTINED,
        )

    elif mode == "wrong-sequence":

        changes["lifecycle_sequence"] = 2

    elif mode == "enforcement-request":

        changes["requested_mode"] = (
            IsolationMode.ENFORCEMENT
        )

    elif mode == "enforcement-binding":

        target = replace(
            target,
            mode=IsolationMode.ENFORCEMENT,
        )

    elif mode == "target-generation-mismatch":

        target = replace(
            target,
            component_generation=4,
        )

    elif mode == "active-generation-mismatch":

        active = replace(
            active,
            component_generation=3,
        )

    elif mode == "formation-mismatch":

        target = replace(
            target,
            formation=(
                "secondary"
                if record.formation == "primary"
                else "primary"
            ),
        )

    elif mode == "layer-mismatch":

        target = replace(
            target,
            layer_id=2,
        )

    elif mode == "function-mismatch":

        target = replace(
            target,
            function="different-function",
        )

    elif mode == "exhausted-generation":

        record = replace(
            record,
            component_generation=MAX_GENERATION,
        )

        context = replace(
            context,
            component_generation=MAX_GENERATION,
        )

        target = replace(
            target,
            component_generation=MAX_GENERATION,
        )

    else:

        record = replace(
            record,
            updated_at=NOW + timedelta(seconds=1),
        )

    if mode in {
        "enforcement-binding",
        "target-generation-mismatch",
        "active-generation-mismatch",
        "formation-mismatch",
        "layer-mismatch",
        "function-mismatch",
        "exhausted-generation",
    }:

        policy = replace(
            policy,
            bindings=(target, active),
        )

    with pytest.raises(PermissionError):

        build(
            case,
            policy=policy,
            record=record,
            context=context,
            **changes,
        )


@pytest.mark.parametrize("field,value", [
    ("component_generation", 4),
    ("active_component_generation", 3),
    ("strategy_generation", 2),
    ("policy_version", "different-policy"),
    ("component_id", "different-target"),
    ("active_component_id", "different-active"),
    ("layer_id", 2),
    ("function", "different-function"),
])
def test_quarantine_rejects_stale_generation_context(
    quarantine_case,
    field,
    value,
):

    context = replace(
        quarantine_case["context"],
        **{field: value},
    )

    with pytest.raises(ValueError):

        build(
            quarantine_case,
            context=context,
        )


def test_quarantine_plan_order_independence(
    quarantine_case,
):

    case = quarantine_case

    original = build(case)

    policy = replace(
        case["policy"],
        bindings=tuple(
            reversed(case["policy"].bindings)
        ),
    )

    rebuilt = build(
        case,
        policy=policy,
    )

    assert original == rebuilt

    assert original.plan_id == rebuilt.plan_id


@pytest.mark.parametrize("mode", [
    "remediation",
    "recovery",
    "strategy-identity",
    "strategy-digest",
    "policy-content",
    "prepared-timestamp",
])
def test_quarantine_plan_digest_binding(
    quarantine_case,
    mode,
):

    case = quarantine_case

    original = build(case)

    record = case["record"]
    context = case["context"]
    policy = case["policy"]

    if mode == "remediation":

        record = replace(
            record,
            remediation_id="other-remediation",
        )

    elif mode == "recovery":

        record = replace(
            record,
            recovery_id="other-recovery",
        )

    elif mode == "strategy-identity":

        context = replace(
            context,
            active_strategy_id="other-strategy",
        )

    elif mode == "strategy-digest":

        context = replace(
            context,
            strategy_configuration_digest="b" * 64,
        )

    elif mode == "policy-content":

        policy = replace(
            policy,
            protected_resource_ids=(
                policy.protected_resource_ids
                | {"new-protected-resource"}
            ),
        )

    else:

        timestamp = NOW + timedelta(seconds=1)

        record = replace(
            record,
            created_at=timestamp,
            updated_at=timestamp,
        )

    changed = build(
        case,
        record=record,
        context=context,
        policy=policy,
    )

    assert changed.plan_id != original.plan_id

    with pytest.raises(PermissionError):

        validate(
            case,
            original,
            record=record,
            context=context,
            policy=policy,
        )


@pytest.mark.parametrize("field,value", [
    ("remediation_id", "substituted-remediation"),
    ("recovery_id", "substituted-recovery"),
    ("policy_digest", "f" * 64),
    ("strategy_generation", 2),
    ("active_strategy_id", "substituted-strategy"),
    ("strategy_configuration_digest", "e" * 64),
    ("lifecycle_sequence", 2),
])
def test_quarantine_rejects_modified_plan(
    quarantine_case,
    field,
    value,
):

    case = quarantine_case

    original = build(case)

    modified = replace(
        original,
        **{field: value},
    )

    assert modified.plan_id != original.plan_id

    with pytest.raises(PermissionError):

        validate(
            case,
            modified,
        )


def test_quarantine_contract_immutability(
    quarantine_case,
):

    case = quarantine_case

    plan = build(case)

    with pytest.raises(FrozenInstanceError):

        plan.remediation_id = "other"

    with pytest.raises(FrozenInstanceError):

        plan.target.resource_id = "other"

    with pytest.raises(FrozenInstanceError):

        case["policy"].enabled = False

    with pytest.raises(FrozenInstanceError):

        case["target"].component_generation = 4


@pytest.mark.parametrize("mode", [
    "same-component",
    "same-resource",
    "unprotected-active",
    "protected-target",
    "enforcement-plan",
])
def test_quarantine_plan_structural_safety(
    quarantine_case,
    mode,
):

    plan = build(quarantine_case)

    if mode == "same-component":

        changes = {
            "target": replace(
                plan.target,
                component_id=(
                    plan.active_partner.component_id
                ),
            ),
        }

    elif mode == "same-resource":

        changes = {
            "target": replace(
                plan.target,
                resource_id=(
                    plan.active_partner.resource_id
                ),
            ),
        }

    elif mode == "unprotected-active":

        changes = {
            "protected_resource_ids": frozenset({
                "host-resource",
            }),
        }

    elif mode == "protected-target":

        changes = {
            "protected_resource_ids": (
                plan.protected_resource_ids
                | {plan.target.resource_id}
            ),
        }

    else:

        changes = {
            "mode": IsolationMode.ENFORCEMENT,
        }

    with pytest.raises(PermissionError):

        replace(
            plan,
            **changes,
        )


def test_empty_policy_denies_quarantine(
    quarantine_case,
):

    case = quarantine_case

    policy = replace(
        case["policy"],
        bindings=(),
        permitted_target_ids=frozenset(),
    )

    with pytest.raises(PermissionError):

        build(
            case,
            policy=policy,
        )
