"""Major Step 7 final offline access-control acceptance."""

from dataclasses import replace
from datetime import timedelta
from itertools import product
from pathlib import Path

import ast
import pytest

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
    DEFAULT_DENY_MATRIX,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_access_policy import (
    AccessAction,
    assess_access_policy,
)

from backend.app.core.layer2_access_rules import (
    RuleEvaluationState,
    evaluate_access_rules,
)

from backend.app.core.layer2_access_binding import (
    AccessBindingState,
    assess_access_binding,
)

from backend.app.core.layer2_access_inventory import (
    AccessInventoryState,
    assess_access_inventory,
)

from backend.app.core.layer2_access_enforcement import (
    EnforcementPlanningState as State,
    PlannedDenyKind,
    MAX_PLAN_VALIDITY,
    build_enforcement_plan,
    revalidate_enforcement_plan,
)

from test_layer2_access_policy import NOW, AGE, endpoint

from test_layer2_access_inventory import pair

from test_layer2_access_enforcement import setup, build, revalidate


def denied(record):
    assert record.reference_decision is ReferenceDecision.DENY

    for field in (
        "execution_authorized",
        "communication_authorized",
        "access_authorized",
        "principal_authenticated",
        "policy_authenticated",
        "live_policy_verified",
        "live_topology_verified",
        "live_inventory_verified",
        "live_resource_ownership_verified",
        "firewall_modification_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "operationally_executable",
        "enforcement_performed",
    ):
        if hasattr(record, field):
            assert getattr(record, field) is False


def full_pipeline(value):
    snapshot, plan_reference = value

    inventory_reference = plan_reference.inventory_reference

    assert len(snapshot.observations) == len(inventory_reference.entries)

    for item, required in zip(
        snapshot.observations,
        inventory_reference.entries,
        strict=True,
    ):
        policy_reference = required.binding.policy_reference

        policy = assess_access_policy(
            item.request,
            observation=item.observation,
            reference=policy_reference,
            evaluated_at=NOW,
            maximum_age=AGE,
        )

        rules = evaluate_access_rules(
            item.request,
            observation=item.observation,
            policy_reference=policy_reference,
            rules=item.rules,
            references=required.rule_references,
            evaluated_at=NOW,
            maximum_age=AGE,
        )

        binding = assess_access_binding(
            item.request,
            observation=item.observation,
            rules=item.rules,
            rule_references=required.rule_references,
            source_evidence=item.source_evidence,
            destination_evidence=item.destination_evidence,
            reference=required.binding,
            evaluated_at=NOW,
            maximum_age=AGE,
        )

        assert policy.state.value == "CURRENT_REFERENCE"
        assert rules.policy_assessment == policy
        assert binding.rules == rules
        assert binding.state is AccessBindingState.CURRENT_REFERENCE
        assert binding.source.state is AccessBindingState.CURRENT_REFERENCE
        assert binding.destination.state is AccessBindingState.CURRENT_REFERENCE

        denied(policy)
        denied(rules)
        denied(binding)

    inventory = assess_access_inventory(
        snapshot,
        reference=inventory_reference,
        evaluated_at=NOW,
        maximum_age=AGE,
    )

    assert inventory.state is AccessInventoryState.CURRENT_REFERENCE

    planned = build_enforcement_plan(
        snapshot,
        reference=plan_reference,
        evaluated_at=NOW,
        maximum_age=AGE,
        requested_validity=timedelta(seconds=30),
    )

    assert planned.state is State.CURRENT_REFERENCE
    assert planned.inventory == inventory
    assert planned.plan is not None

    assert (
        len(planned.plan.entries)
        == inventory.consistent_records
        == inventory.expected_records
        == inventory.observed_records
    )

    verified = revalidate_enforcement_plan(
        planned.plan,
        snapshot,
        reference=plan_reference,
        evaluated_at=NOW,
        maximum_age=AGE,
    )

    assert verified.state is State.CURRENT_REFERENCE
    assert verified.plan == planned.plan

    for record in (
        inventory, planned, planned.plan, verified,
        *planned.plan.entries,
    ):
        denied(record)

    return planned


ZONE_BINDINGS = tuple(product(Formation, range(1, 7)))


@pytest.mark.parametrize("source", ZONE_BINDINGS)
@pytest.mark.parametrize("destination", ZONE_BINDINGS)
@pytest.mark.parametrize("action", tuple(AccessAction))
def test_full_access_control_pipeline(
    source, destination, action,
):
    item, required = pair(
        source=endpoint(source[0], "ACTIVE", source[1]),
        destination=endpoint(
            destination[0], "STANDBY", destination[1],
        ),
        action=action,
    )

    result = full_pipeline(setup(((item, required),)))

    entry = result.plan.entries[0]

    assert entry.kind is PlannedDenyKind.EXPLICIT_DENY
    assert entry.source == item.request.source
    assert entry.destination == item.request.destination
    assert entry.action is action
    assert entry.request_id == item.request.request_id
    assert entry.selected_rule_id == item.rules[0].rule_id


@pytest.mark.parametrize("source", ZONE_BINDINGS)
@pytest.mark.parametrize("destination", ZONE_BINDINGS)
def test_complete_default_deny_pipeline(source, destination):
    item, required = pair(
        source=endpoint(source[0], "ACTIVE", source[1]),
        destination=endpoint(
            destination[0], "STANDBY", destination[1],
        ),
    )

    item = replace(item, rules=())
    required = replace(required, rule_references=())

    result = full_pipeline(setup(((item, required),)))

    assert result.plan.entries[0].kind is PlannedDenyKind.DEFAULT_DENY
    assert result.plan.entries[0].selected_rule_id is None


def test_original_default_deny_matrix_preserved():
    assert len(DEFAULT_DENY_MATRIX) == 144

    for decision in DEFAULT_DENY_MATRIX.values():
        assert getattr(decision, "decision", decision) is ReferenceDecision.DENY


def expected_state(*declared):
    values = {item.value for item in declared}

    if "REJECTED" in values:
        return State.REJECTED

    if "CONFLICTING" in values:
        return State.CONFLICTING

    if "STALE" in values:
        return State.STALE

    if values != {"VERIFIED"}:
        return State.INSUFFICIENT_EVIDENCE

    return State.CURRENT_REFERENCE


@pytest.mark.parametrize("policy_state", tuple(Verification))
@pytest.mark.parametrize("rule_state", tuple(Verification))
@pytest.mark.parametrize("resource_state", tuple(Verification))
def test_full_pipeline_evidence_precedence(
    policy_state, rule_state, resource_state,
):
    item, required = pair()

    item = replace(
        item,
        observation=replace(
            item.observation,
            verification_state=policy_state,
        ),
        rules=(
            replace(
                item.rules[0],
                verification_state=rule_state,
            ),
        ),
        source_evidence=replace(
            item.source_evidence,
            membership=replace(
                item.source_evidence.membership,
                verification_state=resource_state,
            ),
        ),
    )

    result = build(setup(((item, required),)))

    expected = expected_state(
        policy_state, rule_state, resource_state,
    )

    assert result.state is expected

    assert (result.plan is not None) == (
        expected is State.CURRENT_REFERENCE
    )

    denied(result)


@pytest.mark.parametrize("source_state", tuple(Verification))
@pytest.mark.parametrize("destination_state", tuple(Verification))
def test_cross_endpoint_precedence_through_plan(
    source_state, destination_state,
):
    item, required = pair()

    item = replace(
        item,
        source_evidence=replace(
            item.source_evidence,
            topology=replace(
                item.source_evidence.topology,
                verification_state=source_state,
            ),
        ),
        destination_evidence=replace(
            item.destination_evidence,
            membership=replace(
                item.destination_evidence.membership,
                verification_state=destination_state,
            ),
        ),
    )

    result = build(setup(((item, required),)))

    expected = expected_state(
        source_state, destination_state,
    )

    assert result.state is expected

    assert (result.plan is not None) == (
        expected is State.CURRENT_REFERENCE
    )

    denied(result)


@pytest.mark.parametrize("first", tuple(Verification))
@pytest.mark.parametrize("second", tuple(Verification))
def test_cross_record_precedence_through_plan(first, second):
    pairs = []

    for index, declared in ((1, first), (2, second)):
        item, required = pair(index)

        item = replace(
            item,
            observation=replace(
                item.observation,
                verification_state=declared,
            ),
        )

        pairs.append((item, required))

    result = build(setup(tuple(pairs)))

    expected = expected_state(first, second)

    assert result.state is expected

    assert (result.plan is not None) == (
        expected is State.CURRENT_REFERENCE
    )

    denied(result)


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("channel", (
    "membership", "topology",
))
def test_missing_endpoint_evidence_blocks_plan(side, channel):
    item, required = pair()

    evidence = getattr(item, side)

    item = replace(
        item,
        **{
            side: replace(
                evidence,
                **{channel: None},
            ),
        },
    )

    result = build(setup(((item, required),)))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.plan is None

    denied(result)


def test_global_resource_conflict_blocks_plan():
    first = pair(1)

    source = first[0].request.source

    other = replace(
        endpoint(Formation.SECONDARY, "ACTIVE", 3),
        resource_id=source.resource_id,
    )

    second = pair(2, source=other)

    result = build(setup((first, second)))

    assert result.state is State.CONFLICTING
    assert result.plan is None

    assert any(
        "RESOURCE_BINDING_CONFLICT" in reason
        for reason in result.reason_codes
    )

    denied(result)


def test_duplicate_request_blocks_plan():
    first = pair(1)
    second, required = pair(2)

    second = replace(
        second,
        request=replace(
            second.request,
            request_id=first[0].request.request_id,
        ),
    )

    result = build(setup((
        first,
        (second, required),
    )))

    assert result.state is State.CONFLICTING
    assert result.plan is None

    denied(result)


@pytest.mark.parametrize("change", (
    "missing",
    "duplicate",
    "unexpected",
    "future",
    "stale_revision",
    "conflicting_revision",
))
def test_invalid_inventory_cannot_revalidate_plan(change):
    value = setup((pair(1), pair(2)))

    plan = build(value).plan
    snapshot, reference = value

    assert plan is not None

    if change == "missing":
        snapshot = replace(
            snapshot,
            observations=snapshot.observations[:1],
        )

    elif change == "duplicate":
        snapshot = replace(
            snapshot,
            observations=snapshot.observations*2,
        )

    elif change == "unexpected":
        reference = replace(
            reference,
            inventory_reference=replace(
                reference.inventory_reference,
                entries=reference.inventory_reference.entries[:1],
            ),
        )

    elif change == "future":
        snapshot = replace(
            snapshot,
            collected_at=NOW+timedelta(seconds=1),
        )

    elif change == "stale_revision":
        snapshot = replace(snapshot, inventory_revision=1)

    else:
        snapshot = replace(snapshot, inventory_revision=3)

    result = revalidate(plan, (snapshot, reference))

    assert result.state is not State.CURRENT_REFERENCE
    assert result.plan is None

    denied(result)


@pytest.mark.parametrize("index", (1, 2, 3))
@pytest.mark.parametrize("field,value", (
    ("priority", 99),
    ("principal_id", "different-principal"),
    ("evidence_reference", "different-rule-evidence"),
))
def test_rule_content_change_invalidates_plan(
    index, field, value,
):
    from test_layer2_access_rules import rule_reference

    original = setup(tuple(
        pair(number) for number in (1, 2, 3)
    ))

    plan = build(original).plan

    snapshot, reference = original

    observations = list(snapshot.observations)
    references = list(reference.inventory_reference.entries)

    item = observations[index-1]
    required = references[index-1]

    changed_rule = replace(
        item.rules[0],
        **{field: value},
    )

    observations[index-1] = replace(
        item,
        rules=(changed_rule,),
    )

    references[index-1] = replace(
        required,
        rule_references=(rule_reference(changed_rule),),
    )

    changed = (
        replace(
            snapshot,
            observations=tuple(observations),
        ),
        replace(
            reference,
            inventory_reference=replace(
                reference.inventory_reference,
                entries=tuple(references),
            ),
        ),
    )

    result = revalidate(plan, changed)

    assert result.state is State.CONFLICTING
    assert result.plan is None

    assert (
        "PLAN_EVIDENCE_FINGERPRINT_MISMATCH"
        in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("seconds", (
    1, 5, 10, 29, 30, 59, 60, 300,
))
def test_evidence_bounded_plan_lifetime(seconds):
    result = build(
        requested_validity=timedelta(seconds=seconds),
    )

    assert result.state is State.CURRENT_REFERENCE

    plan = result.plan

    assert plan.created_at == NOW
    assert plan.valid_until > NOW
    assert plan.valid_until <= NOW+timedelta(seconds=seconds)
    assert plan.valid_until <= NOW+AGE
    assert plan.valid_until-plan.created_at <= MAX_PLAN_VALIDITY

    expired = revalidate(
        plan,
        evaluated_at=plan.valid_until,
    )

    assert expired.state is State.STALE
    assert expired.plan is None

    denied(result)
    denied(expired)


@pytest.mark.parametrize("count", (1, 2, 8, 24))
def test_mixed_explicit_and_default_deny_inventory(count):
    pairs = []

    for index in range(1, count+1):
        item, required = pair(index)

        if index % 2 == 0:
            item = replace(item, rules=())
            required = replace(
                required,
                rule_references=(),
            )

        pairs.append((item, required))

    result = full_pipeline(setup(tuple(pairs)))

    assert sum(
        entry.kind is PlannedDenyKind.EXPLICIT_DENY
        for entry in result.plan.entries
    ) == (count+1)//2

    assert sum(
        entry.kind is PlannedDenyKind.DEFAULT_DENY
        for entry in result.plan.entries
    ) == count//2


def test_deterministic_inventory_and_plan_reordering():
    value = setup(tuple(
        pair(index) for index in (1, 2, 3, 4)
    ))

    original = build(value).plan

    snapshot, reference = value

    changed = (
        replace(
            snapshot,
            observations=tuple(
                reversed(snapshot.observations)
            ),
        ),
        replace(
            reference,
            inventory_reference=replace(
                reference.inventory_reference,
                entries=tuple(reversed(
                    reference.inventory_reference.entries
                )),
            ),
        ),
    )

    assert build(changed).plan == original

    result = revalidate(original, changed)

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("value", (True, 1, 0, None, "False"))
def test_authority_injection_across_contracts(value):
    snapshot, reference = setup()

    item = snapshot.observations[0]
    required = reference.inventory_reference.entries[0]
    plan = build((snapshot, reference)).plan

    contracts = (
        item.request,
        item.observation,
        item.rules[0],
        required.rule_references[0],
        item.source_evidence,
        item.destination_evidence,
        required.binding,
        required.binding.source,
        required.binding.destination,
        snapshot,
        reference.inventory_reference,
        item,
        required,
        reference,
        plan,
        plan.entries[0],
    )

    for contract in contracts:
        with pytest.raises(ValueError):
            replace(
                contract,
                execution_authorized=value,
            )


@pytest.mark.parametrize("suffix", (
    "policy", "rules", "binding",
    "inventory", "enforcement",
))
def test_no_direct_operational_imports(suffix):
    root = Path(__file__).resolve().parents[1]

    path = root / (
        "backend/app/core/"
        f"layer2_access_{suffix}.py"
    )

    tree = ast.parse(path.read_text())

    prohibited = {
        "subprocess", "socket", "ctypes",
        "requests", "httpx", "sqlite3",
        "paramiko", "scapy", "nftables",
        "pyroute2", "os", "shutil",
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(
                item.name.split(".")[0] not in prohibited
                for item in node.names
            )

        elif isinstance(node, ast.ImportFrom):
            assert (
                (node.module or "").split(".")[0]
                not in prohibited
            )


def test_acceptance_is_not_operational_authorization():
    result = full_pipeline(setup())

    assert result.reference_consistent

    assert result.execution_authorized is False
    assert result.access_authorized is False
    assert result.communication_authorized is False
    assert result.enforcement_performed is False
    assert result.operationally_executable is False

    assert result.plan.operationally_executable is False

    denied(result)
