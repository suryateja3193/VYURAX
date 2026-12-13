"""Permanent synthetic remediation execution regression."""

import hashlib

from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest

import backend.app.core.remediation_execution as execution

from backend.app.core.forensic_evidence import (
    CustodyAction,
    EvidenceCategory,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
    QuarantineResourceBinding,
)

from backend.app.core.remediation_execution import (
    EvidenceCheckpoint,
    RemediationAction,
    RemediationPolicy,
    SimulatedConfigurationState,
    SimulatedRemediationAdapter,
    authorize_operational_remediation,
    build_remediation_plan,
    validate_remediation_plan,
    validate_remediation_receipt,
)

from backend.app.models.acrr_models import (
    RemediationState,
)

from test_quarantine_policy import quarantine_case

from test_forensic_evidence import (
    evidence_case,
    preserve,
)


APPROVED_DIGEST = hashlib.sha256(
    b"approved synthetic configuration"
).hexdigest()


def _fixture_utc_after_custody(custody_time, *, now=None, monotonic=None, pause=None):
    """Wait for actual UTC to advance beyond synthetic custody; never fabricate time."""
    from time import monotonic as monotonic_clock, sleep

    if now is None:
        now = lambda: datetime.now(timezone.utc)
    if monotonic is None:
        monotonic = monotonic_clock
    if pause is None:
        pause = sleep
    # A small real-time separation avoids relying on adjacent clock readings.
    floor = custody_time + timedelta(milliseconds=5)
    deadline = monotonic() + 2.0
    while True:
        observed = now()
        if observed >= floor:
            return observed
        if monotonic() >= deadline:
            raise RuntimeError("Synthetic fixture UTC did not advance beyond custody.")
        pause(0.001)


@pytest.fixture
def remediation_case(evidence_case):

    case = dict(evidence_case)

    configuration = preserve(case)

    security = preserve(
        case,
        category=EvidenceCategory.SECURITY_EVENT_SAMPLE,
        content=b"synthetic security event sample",
    )

    custody_time = max(
        evidence.custody[-1].occurred_at
        for evidence in (configuration, security)
    )
    record = replace(
        case["record"],
        state=RemediationState.EVIDENCE_PRESERVED,
        updated_at=_fixture_utc_after_custody(custody_time),
    )

    target = QuarantineResourceBinding(
        deployment_id=case["policy"].deployment_id,
        component_id=record.component_id,
        resource_id="simulated-remediation-target",
        formation=record.formation,
        layer_id=record.layer_id,
        function=record.function,
        component_generation=record.component_generation,
        mode=IsolationMode.SIMULATION,
    )

    partner = replace(
        target,
        component_id=record.active_component_id,
        resource_id="simulated-active-partner",
        component_generation=(
            record.active_component_generation
        ),
    )

    policy = RemediationPolicy(
        deployment_id=case["policy"].deployment_id,
        policy_version=record.policy_version,
        target=target,
        active_partner=partner,
        protected_resource_ids=frozenset({
            partner.resource_id,
            "management-resource",
        }),
        executor_ids=frozenset({
            "remediation-executor",
            "alternate-executor",
        }),
        evidence_policy_digest=case["policy"].policy_digest,
        approved_configuration_digest=APPROVED_DIGEST,
    )

    checkpoints = tuple(
        EvidenceCheckpoint(
            artifact_id=evidence.artifact.artifact_id,
            custody_head=evidence.custody_head,
        )
        for evidence in (configuration, security)
    )

    states = (
        SimulatedConfigurationState(
            target.resource_id,
            configuration.artifact.content_digest,
        ),
        SimulatedConfigurationState(
            partner.resource_id,
            "b" * 64,
        ),
        SimulatedConfigurationState(
            "management-resource",
            "c" * 64,
        ),
        SimulatedConfigurationState(
            "unrelated-resource",
            "d" * 64,
        ),
    )

    case.update({
        "evidence_policy": case["policy"],
        "policy": policy,
        "record": record,
        "configuration": configuration,
        "security": security,
        "checkpoints": checkpoints,
        "states": states,
        "adapter": SimulatedRemediationAdapter(
            policy,
            states,
        ),
    })

    return case


def binding(case):

    return {
        "policy": case["policy"],
        "evidence_policy": case["evidence_policy"],
        "repository": case["repository"],
        "record": case["record"],
        "context": case["context"],
        "lifecycle_sequence": 3,
    }


def build(case, **changes):

    arguments = {
        **binding(case),
        "checkpoints": case["checkpoints"],
        "executor_id": "remediation-executor",
        "requested_resource_id": (
            case["policy"].target.resource_id
        ),
        "requested_action": (
            RemediationAction
            .RESTORE_APPROVED_CONFIGURATION
        ),
        "requested_mode": IsolationMode.SIMULATION,
    }

    arguments.update(changes)

    return build_remediation_plan(**arguments)


def apply(case, plan=None, **changes):

    if plan is None:
        plan = build(case)

    arguments = binding(case)
    arguments.update(changes)

    return case["adapter"].execute(
        plan,
        **arguments,
    )


def test_authorized_simulated_remediation(
    remediation_case,
):

    case = remediation_case

    adapter = case["adapter"]

    before = {
        item.resource_id: item
        for item in adapter.snapshot()
    }

    plan = build(case)

    assert validate_remediation_plan(
        plan,
        **binding(case),
    ) == plan

    receipt = apply(case, plan)

    after = {
        item.resource_id: item
        for item in adapter.snapshot()
    }

    assert validate_remediation_receipt(
        receipt,
        plan,
    ) == receipt

    assert adapter.get_receipt(
        plan.plan_id
    ) == receipt

    assert receipt.mode is IsolationMode.SIMULATION

    assert receipt.before_digest == (
        case["configuration"].artifact.content_digest
    )

    assert receipt.after_digest == APPROVED_DIGEST

    assert after[plan.target.resource_id].configuration_digest == (
        APPROVED_DIGEST
    )

    assert after[plan.target.resource_id].applied_plan_id == (
        plan.plan_id
    )

    assert before.keys() == after.keys()

    for identity in before:

        if identity != plan.target.resource_id:

            assert before[identity] == after[identity]

    assert case["record"].state is (
        RemediationState.EVIDENCE_PRESERVED
    )

    for checkpoint in case["checkpoints"]:

        evidence = case["repository"].read(
            checkpoint.artifact_id,
            expected_head=checkpoint.custody_head,
        )

        assert evidence is not None

    with pytest.raises(PermissionError):

        authorize_operational_remediation(receipt)


@pytest.mark.parametrize("mode", [
    "disabled",
    "wrong-version",
    "unknown-executor",
    "active-resource",
    "unknown-resource",
    "unsupported-action",
    "actual-enforcement",
    "wrong-state",
    "wrong-sequence",
    "stale-generation",
    "wrong-resource-generation",
    "wrong-evidence-policy",
    "wrong-strategy",
    "different-remediation",
    "unnecessary-restoration",
])
def test_invalid_remediation_authorization(
    remediation_case,
    mode,
):

    case = remediation_case

    policy = case["policy"]

    changes = {}

    expected = PermissionError

    if mode == "disabled":

        changes["policy"] = replace(
            policy,
            enabled=False,
        )

    elif mode == "wrong-version":

        changes["policy"] = replace(
            policy,
            policy_version="different-policy",
        )

    elif mode == "unknown-executor":

        changes["executor_id"] = "unknown"

    elif mode == "active-resource":

        changes["requested_resource_id"] = (
            policy.active_partner.resource_id
        )

    elif mode == "unknown-resource":

        changes["requested_resource_id"] = "unknown"

    elif mode == "unsupported-action":

        changes["requested_action"] = "ARBITRARY_COMMAND"

    elif mode == "actual-enforcement":

        changes["requested_mode"] = IsolationMode.ENFORCEMENT

    elif mode == "wrong-state":

        changes["record"] = replace(
            case["record"],
            state=RemediationState.QUARANTINED,
        )

    elif mode == "wrong-sequence":

        changes["lifecycle_sequence"] = 4
        expected = ValueError

    elif mode == "stale-generation":

        changes["context"] = replace(
            case["context"],
            component_generation=(
                case["context"].component_generation + 1
            ),
        )

        expected = ValueError

    elif mode == "wrong-resource-generation":

        changes["policy"] = replace(
            policy,
            target=replace(
                policy.target,
                component_generation=(
                    policy.target.component_generation + 1
                ),
            ),
        )

    elif mode == "wrong-evidence-policy":

        changes["policy"] = replace(
            policy,
            evidence_policy_digest="f" * 64,
        )

    elif mode == "wrong-strategy":

        changes["context"] = replace(
            case["context"],
            active_strategy_id="different-strategy",
        )

    elif mode == "different-remediation":

        changes["record"] = replace(
            case["record"],
            remediation_id="different-remediation",
        )

    else:

        changes["policy"] = replace(
            policy,
            approved_configuration_digest=(
                case["configuration"].artifact.content_digest
            ),
        )

    before = case["adapter"].snapshot()

    with pytest.raises(expected):

        build(case, **changes)

    assert case["adapter"].snapshot() == before


@pytest.mark.parametrize("mode", [
    "missing",
    "duplicate",
    "mutable",
    "unknown",
    "wrong-head",
    "stale-head",
    "late-preservation",
])
def test_required_evidence_binding(
    remediation_case,
    mode,
):

    case = remediation_case

    first, second = case["checkpoints"]

    changes = {}

    expected = ValueError

    if mode == "missing":

        changes["checkpoints"] = (first,)

    elif mode == "duplicate":

        changes["checkpoints"] = (first, first)

    elif mode == "mutable":

        changes["checkpoints"] = [first, second]

    elif mode == "unknown":

        changes["checkpoints"] = (
            replace(first, artifact_id="f" * 64),
            second,
        )

        expected = RuntimeError

    elif mode == "wrong-head":

        changes["checkpoints"] = (
            replace(first, custody_head="e" * 64),
            second,
        )

        expected = RuntimeError

    elif mode == "stale-head":

        case["repository"].append_custody(
            first.artifact_id,
            expected_head=first.custody_head,
            action=CustodyAction.TRANSFERRED,
            actor_id="custodian-one",
            custodian_id="custodian-two",
        )

        expected = RuntimeError

    else:

        changes["record"] = replace(
            case["record"],
            updated_at=case["record"].created_at,
        )

        expected = PermissionError

    before = case["adapter"].snapshot()

    with pytest.raises(expected):

        build(case, **changes)

    assert case["adapter"].snapshot() == before


@pytest.mark.parametrize("mode", [
    "protected-target",
    "unprotected-partner",
    "same-resource",
    "same-component",
    "mutable-executors",
    "empty-executors",
    "bad-digest",
    "enforcement-binding",
])
def test_invalid_remediation_policy(
    remediation_case,
    mode,
):

    policy = remediation_case["policy"]

    expected = PermissionError

    if mode == "protected-target":

        changes = {
            "protected_resource_ids": (
                policy.protected_resource_ids
                | {policy.target.resource_id}
            ),
        }

    elif mode == "unprotected-partner":

        changes = {
            "protected_resource_ids": frozenset({
                "management-resource",
            }),
        }

    elif mode == "same-resource":

        changes = {
            "target": replace(
                policy.target,
                resource_id=(
                    policy.active_partner.resource_id
                ),
            ),
        }

    elif mode == "same-component":

        changes = {
            "target": replace(
                policy.target,
                component_id=(
                    policy.active_partner.component_id
                ),
            ),
        }

    elif mode == "mutable-executors":

        changes = {
            "executor_ids": {"executor"},
        }

        expected = ValueError

    elif mode == "empty-executors":

        changes = {
            "executor_ids": frozenset(),
        }

        expected = ValueError

    elif mode == "bad-digest":

        changes = {
            "approved_configuration_digest": "invalid",
        }

        expected = ValueError

    else:

        changes = {
            "target": replace(
                policy.target,
                mode=IsolationMode.ENFORCEMENT,
            ),
        }

    with pytest.raises(expected):

        replace(policy, **changes)


def test_plan_determinism_and_immutability(
    remediation_case,
):

    case = remediation_case

    original = build(case)

    reordered = build(
        case,
        checkpoints=tuple(
            reversed(case["checkpoints"])
        ),
    )

    assert original == reordered

    assert original.plan_id == reordered.plan_id

    with pytest.raises(FrozenInstanceError):

        original.executor_id = "other"

    with pytest.raises(FrozenInstanceError):

        case["policy"].enabled = False


@pytest.mark.parametrize("field,value", [
    ("remediation_id", "different-remediation"),
    ("policy_digest", "f" * 64),
    ("active_strategy_id", "different-strategy"),
    ("strategy_configuration_digest", "e" * 64),
    ("approved_configuration_digest", "d" * 64),
    ("original_configuration_digest", "c" * 64),
])
def test_modified_remediation_plan_rejected(
    remediation_case,
    field,
    value,
):

    case = remediation_case

    original = build(case)

    modified = replace(
        original,
        **{field: value},
    )

    assert modified.plan_id != original.plan_id

    before = case["adapter"].snapshot()

    with pytest.raises(PermissionError):

        apply(case, modified)

    assert case["adapter"].snapshot() == before


@pytest.mark.parametrize("mode", [
    "missing-protected",
    "duplicate-resource",
    "mutable-inventory",
    "preapplied-state",
])
def test_invalid_adapter_provisioning(
    remediation_case,
    mode,
):

    case = remediation_case

    states = case["states"]

    expected = ValueError

    if mode == "missing-protected":

        states = tuple(
            item
            for item in states
            if item.resource_id
            != case["policy"].active_partner.resource_id
        )

        expected = PermissionError

    elif mode == "duplicate-resource":

        states = states + (states[0],)

    elif mode == "mutable-inventory":

        states = list(states)

    else:

        states = (
            replace(
                states[0],
                applied_plan_id="e" * 64,
            ),
        ) + states[1:]

    with pytest.raises(expected):

        SimulatedRemediationAdapter(
            case["policy"],
            states,
        )


def test_current_configuration_must_match_evidence(
    remediation_case,
):

    case = dict(remediation_case)

    states = case["states"]

    changed = (
        replace(
            states[0],
            configuration_digest="f" * 64,
        ),
    ) + states[1:]

    case["adapter"] = SimulatedRemediationAdapter(
        case["policy"],
        changed,
    )

    before = case["adapter"].snapshot()

    with pytest.raises(
        PermissionError,
        match="differs from preserved evidence",
    ):

        apply(case)

    assert case["adapter"].snapshot() == before


def test_adapter_policy_substitution_rejected(
    remediation_case,
):

    case = remediation_case

    plan = build(case)

    policy = replace(
        case["policy"],
        approved_configuration_digest="f" * 64,
    )

    before = case["adapter"].snapshot()

    with pytest.raises(
        PermissionError,
        match="provisioning mismatch",
    ):

        apply(case, plan, policy=policy)

    assert case["adapter"].snapshot() == before


def test_duplicate_and_conflicting_execution(
    remediation_case,
):

    case = remediation_case

    plan = build(case)

    first = apply(case, plan)

    before = case["adapter"].snapshot()

    second = apply(case, plan)

    assert first == second

    assert first.receipt_id == second.receipt_id

    competing = build(
        case,
        executor_id="alternate-executor",
    )

    assert competing.plan_id != plan.plan_id

    with pytest.raises(
        PermissionError,
        match="Conflicting remediation",
    ):

        apply(case, competing)

    assert case["adapter"].snapshot() == before

    assert case["adapter"].get_receipt(
        competing.plan_id
    ) is None


@pytest.mark.parametrize("field,value", [
    ("plan_id", "f" * 64),
    ("remediation_id", "other-remediation"),
    ("resource_id", "other-resource"),
    ("executor_id", "other-executor"),
    ("before_digest", "e" * 64),
    ("after_digest", "d" * 64),
])
def test_modified_receipt_rejected(
    remediation_case,
    field,
    value,
):

    case = remediation_case

    plan = build(case)

    receipt = apply(case, plan)

    modified = replace(
        receipt,
        **{field: value},
    )

    assert modified.receipt_id != receipt.receipt_id

    with pytest.raises(PermissionError):

        validate_remediation_receipt(
            modified,
            plan,
        )


def test_execution_failure_preserves_state(
    remediation_case,
    monkeypatch,
):

    case = remediation_case

    plan = build(case)

    before = case["adapter"].snapshot()

    original = execution.validate_remediation_plan

    calls = []

    def fail_final_validation(*args, **kwargs):

        result = original(*args, **kwargs)

        calls.append(True)

        if len(calls) == 2:

            raise RuntimeError(
                "Controlled final validation failure"
            )

        return result

    with monkeypatch.context() as patch:

        patch.setattr(
            execution,
            "validate_remediation_plan",
            fail_final_validation,
        )

        with pytest.raises(
            RuntimeError,
            match="Controlled final",
        ):

            apply(case, plan)

    assert len(calls) == 2

    assert case["adapter"].snapshot() == before

    assert case["adapter"].get_receipt(
        plan.plan_id
    ) is None

    assert apply(case, plan).plan_id == plan.plan_id


@pytest.mark.parametrize("mode", [
    "identical",
    "competing",
])
def test_concurrent_remediation_execution(
    remediation_case,
    mode,
):

    case = remediation_case

    first = build(case)

    second = first

    if mode == "competing":

        second = build(
            case,
            executor_id="alternate-executor",
        )

    barrier = Barrier(2)

    def worker(plan):

        barrier.wait(timeout=10)

        try:

            return "accepted", apply(case, plan)

        except PermissionError as exc:

            return "denied", str(exc)

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = [
            executor.submit(worker, plan)
            for plan in (first, second)
        ]

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    actual = sorted(
        status
        for status, _ in results
    )

    if mode == "identical":

        assert actual == ["accepted", "accepted"]

        assert results[0][1] == results[1][1]

    else:

        assert actual == ["accepted", "denied"]

    states = {
        state.resource_id: state
        for state in case["adapter"].snapshot()
    }

    assert states[
        first.target.resource_id
    ].configuration_digest == APPROVED_DIGEST

    for state in case["states"]:

        if state.resource_id != first.target.resource_id:

            assert states[state.resource_id] == state


def test_stale_evidence_denies_execution(
    remediation_case,
):

    case = remediation_case

    plan = build(case)

    checkpoint = case["checkpoints"][0]

    case["repository"].append_custody(
        checkpoint.artifact_id,
        expected_head=checkpoint.custody_head,
        action=CustodyAction.TRANSFERRED,
        actor_id="custodian-one",
        custodian_id="custodian-two",
    )

    before = case["adapter"].snapshot()

    with pytest.raises(RuntimeError):

        apply(case, plan)

    assert case["adapter"].snapshot() == before

    assert case["adapter"].get_receipt(
        plan.plan_id
    ) is None


def test_restart_does_not_establish_durable_remediation(
    remediation_case,
):

    case = remediation_case

    plan = build(case)

    receipt = apply(case, plan)

    restarted = SimulatedRemediationAdapter(
        case["policy"],
        case["states"],
    )

    assert restarted.get_receipt(
        plan.plan_id
    ) is None

    assert restarted.snapshot() == tuple(
        sorted(
            case["states"],
            key=lambda state: state.resource_id,
        )
    )

    with pytest.raises(PermissionError):

        authorize_operational_remediation(
            receipt
        )


def test_fixture_custody_clock_returns_observed_utc():
    custody = datetime(2026, 1, 1, tzinfo=timezone.utc)
    observed = custody + timedelta(milliseconds=8)
    assert _fixture_utc_after_custody(
        custody, now=lambda: observed, monotonic=lambda: 0.0,
        pause=lambda _: pytest.fail("Unexpected wait"),
    ) == observed


def test_fixture_custody_clock_waits_for_backward_reading():
    custody = datetime(2026, 1, 1, tzinfo=timezone.utc)
    readings = iter((custody - timedelta(milliseconds=1),
                     custody + timedelta(milliseconds=6)))
    pauses = []
    observed = _fixture_utc_after_custody(
        custody, now=lambda: next(readings), monotonic=lambda: 0.0,
        pause=pauses.append,
    )
    assert observed == custody + timedelta(milliseconds=6)
    assert pauses == [0.001]


def test_fixture_custody_clock_fails_if_utc_does_not_advance():
    custody = datetime(2026, 1, 1, tzinfo=timezone.utc)
    ticks = iter((0.0, 2.0))
    with pytest.raises(RuntimeError, match="Synthetic fixture UTC"):
        _fixture_utc_after_custody(
            custody, now=lambda: custody, monotonic=lambda: next(ticks),
            pause=lambda _: pytest.fail("Unexpected wait after timeout"),
        )
