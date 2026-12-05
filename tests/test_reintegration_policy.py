"""Permanent laboratory reintegration policy regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import timedelta

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core.approval_authority import (
    ApprovalAuthorityRegistry,
    ApprovalCredential,
    TrustedApprovalOperator,
)

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
    validate_ordinary_status_transition,
)

from backend.app.core.quarantine_policy import IsolationMode

from backend.app.core.reintegration_policy import (
    LaboratoryComponentSnapshot,
    LaboratoryReintegrationPolicy,
    authorize_operational_reintegration,
    build_laboratory_reintegration_plan,
    validate_laboratory_reintegration_plan,
    validate_reintegration_pair,
)

from backend.app.models.acrr_models import (
    ApprovalDecision,
    RemediationState,
)

from test_quarantine_policy import quarantine_case
from test_forensic_evidence import evidence_case
from test_remediation_execution import remediation_case
from test_assessment_policy import assessment_case

from test_assessment_integration import (
    authenticated_case,
    complete,
)


@pytest.fixture
def reintegration_case(authenticated_case):

    case = dict(authenticated_case)

    record = case["record"]

    remediation = case["remediation_plan"]

    assessment, submissions = complete(case)

    operator = TrustedApprovalOperator(
        operator_id="laboratory-approval-operator",
        principal_id="laboratory-approval-principal",
        controlled_component_ids=frozenset(),
        allowed_deployments=frozenset({
            remediation.deployment_id,
        }),
        allowed_formations=frozenset({
            record.formation,
        }),
        allowed_layers=frozenset({
            record.layer_id,
        }),
        allowed_policy_versions=frozenset({
            record.policy_version,
        }),
        allowed_decisions=frozenset({
            ApprovalDecision.APPROVED,
        }),
    )

    approval_key = Ed25519PrivateKey.generate()

    credential = ApprovalCredential(
        key_id="laboratory-approval-key",
        operator_id=operator.operator_id,
        public_key=(
            approval_key.public_key().public_bytes_raw()
        ),
        valid_from=(
            case["assessment_time"]
            - timedelta(seconds=30)
        ),
        expires_at=(
            case["assessment_time"]
            + timedelta(minutes=10)
        ),
    )

    registry = ApprovalAuthorityRegistry(
        operators=(operator,),
        credentials=(credential,),
    )

    policy = LaboratoryReintegrationPolicy(
        assessment_policy=case["assessment_policy"],
        target=remediation.target,
        active_partner=remediation.active_partner,
        protected_resource_ids=(
            remediation.protected_resource_ids
        ),
        permitted_operator_ids=frozenset({
            operator.operator_id,
        }),
        conflicting_principal_ids=(
            case["assessment_policy"]
            .binding.conflicting_principal_ids
        ),
    )

    target = SecurityComponent(
        component_id=record.component_id,
        formation=Formation(record.formation),
        layer_id=record.layer_id,
        function=record.function,
        role=ComponentRole.STANDBY,
        status=ComponentStatus.FENCED,
        standby_for=record.active_component_id,
        config_verified=False,
        component_generation=(
            record.component_generation
        ),
    )

    active = SecurityComponent(
        component_id=record.active_component_id,
        formation=Formation(record.formation),
        layer_id=record.layer_id,
        function=record.function,
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
        standby_for=None,
        config_verified=True,
        component_generation=(
            record.active_component_generation
        ),
    )

    case.update({
        "reintegration_policy": policy,
        "assessment": assessment,
        "submissions": submissions,
        "approval_operator": operator,
        "approval_credential": credential,
        "approval_registry": registry,
        "target_component": target,
        "active_component": active,
        "target": LaboratoryComponentSnapshot.from_component(
            target
        ),
        "active_partner": LaboratoryComponentSnapshot.from_component(
            active
        ),
    })

    return case


def plan_arguments(case):

    return {
        "policy": case["reintegration_policy"],
        "record": case["record"],
        "context": case["context"],
        "target": case["target"],
        "active_partner": case["active_partner"],
        "assessment": case["assessment"],
        "submissions": case["submissions"],
        "remediation_plan": case["remediation_plan"],
        "remediation_observation": case["observation"],
        "verification_registry": case["registry"],
        "approval_registry": case["approval_registry"],
        "operator_id": case["approval_operator"].operator_id,
        "lifecycle_sequence": 5,
        "assessment_time": case["assessment_time"],
    }


def build(case, **changes):

    arguments = plan_arguments(case)

    arguments.update(changes)

    return build_laboratory_reintegration_plan(
        **arguments
    )


def test_valid_reintegration_plan(reintegration_case):

    case = reintegration_case

    plan = build(case)

    assert plan.mode is IsolationMode.SIMULATION

    assert plan.target == case["target"]

    assert plan.active_partner == case["active_partner"]

    assert plan.proposed_target_generation == (
        plan.target.component_generation + 1
    )

    assert plan.active_partner.component_generation == (
        case["record"].active_component_generation
    )

    assert len(plan.assessment_result_ids) == 6

    assert plan == build(case)

    assert validate_laboratory_reintegration_plan(
        plan,
        **plan_arguments(case),
    ) == plan

    with pytest.raises(FrozenInstanceError):

        plan.proposed_target_generation = 0

    with pytest.raises(PermissionError):

        authorize_operational_reintegration(plan)


def test_detached_component_snapshots(reintegration_case):

    case = reintegration_case

    target = case["target_component"]

    detached = case["target"]

    target.status = ComponentStatus.DEGRADED

    assert detached.status is ComponentStatus.FENCED

    with pytest.raises(FrozenInstanceError):

        detached.status = ComponentStatus.HEALTHY


@pytest.mark.parametrize("mode", [
    "target-not-fenced",
    "target-verified",
    "wrong-standby-owner",
    "target-generation-drift",
    "active-not-healthy",
    "active-unverified",
    "active-generation-drift",
    "wrong-target-formation",
    "wrong-target-layer",
    "wrong-target-function",
    "wrong-target-id",
    "wrong-active-id",
    "active-role-changed",
    "target-role-changed",
])
def test_reintegration_pair_rejection(
    reintegration_case,
    mode,
):

    case = reintegration_case

    target = case["target"]
    active = case["active_partner"]

    if mode == "target-not-fenced":

        target = replace(
            target,
            status=ComponentStatus.HEALTHY,
        )

    elif mode == "target-verified":

        target = replace(target, config_verified=True)

    elif mode == "wrong-standby-owner":

        target = replace(target, standby_for="other")

    elif mode == "target-generation-drift":

        target = replace(
            target,
            component_generation=(
                target.component_generation + 1
            ),
        )

    elif mode == "active-not-healthy":

        active = replace(
            active,
            status=ComponentStatus.DEGRADED,
        )

    elif mode == "active-unverified":

        active = replace(active, config_verified=False)

    elif mode == "active-generation-drift":

        active = replace(
            active,
            component_generation=(
                active.component_generation + 1
            ),
        )

    elif mode == "wrong-target-formation":

        target = replace(
            target,
            formation=(
                Formation.SECONDARY
                if target.formation is Formation.PRIMARY
                else Formation.PRIMARY
            ),
        )

    elif mode == "wrong-target-layer":

        target = replace(
            target,
            layer_id=1 if target.layer_id != 1 else 2,
        )

    elif mode == "wrong-target-function":

        target = replace(target, function="other-function")

    elif mode == "wrong-target-id":

        target = replace(target, component_id="other-target")

    elif mode == "wrong-active-id":

        active = replace(active, component_id="other-active")

    elif mode == "active-role-changed":

        active = replace(
            active,
            role=ComponentRole.STANDBY,
            standby_for="other-active",
        )

    else:

        target = replace(
            target,
            role=ComponentRole.ACTIVE,
            standby_for=None,
        )

    with pytest.raises(PermissionError):

        validate_reintegration_pair(
            case["reintegration_policy"],
            case["record"],
            case["context"],
            target=target,
            active_partner=active,
        )


@pytest.mark.parametrize("mode", [
    "same-resource",
    "same-component",
    "wrong-partner-deployment",
    "wrong-partner-formation",
    "wrong-partner-layer",
    "wrong-partner-function",
    "operational-mode",
    "missing-active-protection",
    "target-protected",
    "empty-operators",
    "mutable-operators",
    "missing-conflict",
    "conflicting-operator",
    "zero-validity",
    "excess-validity",
    "boolean-validity",
    "invalid-enabled",
])
def test_invalid_reintegration_policy(
    reintegration_case,
    mode,
):

    policy = reintegration_case["reintegration_policy"]

    partner = policy.active_partner

    changes = {}

    expected = PermissionError

    if mode == "same-resource":

        changes["active_partner"] = replace(
            partner,
            resource_id=policy.target.resource_id,
        )

    elif mode == "same-component":

        changes["active_partner"] = replace(
            partner,
            component_id=policy.target.component_id,
        )

    elif mode == "wrong-partner-deployment":

        changes["active_partner"] = replace(
            partner,
            deployment_id="other-deployment",
        )

    elif mode == "wrong-partner-formation":

        changes["active_partner"] = replace(
            partner,
            formation=(
                "secondary"
                if partner.formation == "primary"
                else "primary"
            ),
        )

    elif mode == "wrong-partner-layer":

        changes["active_partner"] = replace(
            partner,
            layer_id=1 if partner.layer_id != 1 else 2,
        )

    elif mode == "wrong-partner-function":

        changes["active_partner"] = replace(
            partner,
            function="different-function",
        )

    elif mode == "operational-mode":

        changes["active_partner"] = replace(
            partner,
            mode=IsolationMode.ENFORCEMENT,
        )

    elif mode == "missing-active-protection":

        changes["protected_resource_ids"] = frozenset({
            "other-protected-resource",
        })

    elif mode == "target-protected":

        changes["protected_resource_ids"] = (
            policy.protected_resource_ids
            | {policy.target.resource_id}
        )

    elif mode == "empty-operators":

        changes["permitted_operator_ids"] = frozenset()
        expected = ValueError

    elif mode == "mutable-operators":

        changes["permitted_operator_ids"] = {
            "operator",
        }
        expected = ValueError

    elif mode == "missing-conflict":

        changes["conflicting_principal_ids"] = frozenset({
            "unrelated-principal",
        })

    elif mode == "conflicting-operator":

        changes["permitted_operator_ids"] = (
            policy.permitted_operator_ids
            | policy.conflicting_principal_ids
        )

    elif mode == "zero-validity":

        changes["max_plan_age_seconds"] = 0
        expected = ValueError

    elif mode == "excess-validity":

        changes["max_plan_age_seconds"] = 301
        expected = ValueError

    elif mode == "boolean-validity":

        changes["max_plan_age_seconds"] = True
        expected = ValueError

    else:

        changes["enabled"] = 1
        expected = ValueError

    with pytest.raises(expected):

        replace(policy, **changes)


@pytest.mark.parametrize("mode", [
    "disabled-policy",
    "disabled-assessment",
    "wrong-state",
    "wrong-sequence",
    "boolean-sequence",
    "stale-context",
    "incomplete-assessment",
    "duplicate-category",
    "invalid-signature",
    "expired-assessment",
    "resource-boundary-drift",
])
def test_reintegration_prerequisite_rejection(
    reintegration_case,
    mode,
):

    case = reintegration_case

    policy = case["reintegration_policy"]

    changes = {}

    expected = PermissionError

    if mode == "disabled-policy":

        changes["policy"] = replace(
            policy,
            enabled=False,
        )

    elif mode == "disabled-assessment":

        changes["policy"] = replace(
            policy,
            assessment_policy=replace(
                policy.assessment_policy,
                enabled=False,
            ),
        )

    elif mode == "wrong-state":

        changes["record"] = replace(
            case["record"],
            state=RemediationState.AWAITING_APPROVAL,
        )

    elif mode == "wrong-sequence":

        changes["lifecycle_sequence"] = 6
        expected = ValueError

    elif mode == "boolean-sequence":

        changes["lifecycle_sequence"] = True
        expected = ValueError

    elif mode == "stale-context":

        changes["context"] = replace(
            case["context"],
            strategy_generation=(
                case["context"].strategy_generation + 1
            ),
        )

        expected = ValueError

    elif mode == "incomplete-assessment":

        changes["submissions"] = case["submissions"][:-1]

    elif mode == "duplicate-category":

        changes["submissions"] = (
            case["submissions"][:-1]
            + (case["submissions"][0],)
        )

    elif mode == "invalid-signature":

        item = case["submissions"][0]

        signature = item.attestation.signature

        item = replace(
            item,
            attestation=replace(
                item.attestation,
                signature=(
                    bytes([signature[0] ^ 1])
                    + signature[1:]
                ),
            ),
        )

        changes["submissions"] = (
            (item,) + case["submissions"][1:]
        )

    elif mode == "expired-assessment":

        changes["assessment_time"] = (
            case["assessment"].expires_at
        )

    else:

        changes["policy"] = replace(
            policy,
            protected_resource_ids=(
                policy.protected_resource_ids
                | {"additional-protected-resource"}
            ),
        )

    with pytest.raises(expected):

        build(case, **changes)


@pytest.mark.parametrize("mode", [
    "unpermitted-operator",
    "disabled-operator",
    "conflicting-principal",
    "verifier-principal",
    "controls-target",
    "controls-active",
    "wrong-deployment",
    "wrong-formation",
    "wrong-layer",
    "wrong-policy-version",
    "approval-not-permitted",
    "shared-public-key",
    "shared-key-id",
    "expired-credential",
    "revoked-credential",
    "missing-credential",
])
def test_approval_independence_and_scope_rejection(
    reintegration_case,
    mode,
):

    case = reintegration_case

    operator = case["approval_operator"]
    credential = case["approval_credential"]

    changes = {}

    if mode == "unpermitted-operator":

        changes["operator_id"] = "other-operator"

    elif mode == "disabled-operator":

        operator = replace(operator, enabled=False)

    elif mode == "conflicting-principal":

        operator = replace(
            operator,
            principal_id=case["observation"].executor_id,
        )

    elif mode == "verifier-principal":

        operator = replace(
            operator,
            principal_id=case["verifier"].principal_id,
        )

    elif mode == "controls-target":

        operator = replace(
            operator,
            controlled_component_ids=frozenset({
                case["record"].component_id,
            }),
        )

    elif mode == "controls-active":

        operator = replace(
            operator,
            controlled_component_ids=frozenset({
                case["record"].active_component_id,
            }),
        )

    elif mode == "wrong-deployment":

        operator = replace(
            operator,
            allowed_deployments=frozenset({
                "other-deployment",
            }),
        )

    elif mode == "wrong-formation":

        operator = replace(
            operator,
            allowed_formations=frozenset({
                (
                    "secondary"
                    if case["record"].formation == "primary"
                    else "primary"
                ),
            }),
        )

    elif mode == "wrong-layer":

        operator = replace(
            operator,
            allowed_layers=frozenset({
                1 if case["record"].layer_id != 1 else 2,
            }),
        )

    elif mode == "wrong-policy-version":

        operator = replace(
            operator,
            allowed_policy_versions=frozenset({
                "other-policy",
            }),
        )

    elif mode == "approval-not-permitted":

        operator = replace(
            operator,
            allowed_decisions=frozenset({
                ApprovalDecision.REJECTED,
            }),
        )

    elif mode == "shared-public-key":

        credential = replace(
            credential,
            public_key=case["credential"].public_key,
        )

    elif mode == "shared-key-id":

        credential = replace(
            credential,
            key_id=case["credential"].key_id,
        )

    elif mode == "expired-credential":

        credential = replace(
            credential,
            expires_at=case["assessment_time"],
        )

    elif mode == "revoked-credential":

        credential = replace(
            credential,
            revoked_at=case["assessment_time"],
        )

    credentials = (
        ()
        if mode == "missing-credential"
        else (credential,)
    )

    changes["approval_registry"] = (
        ApprovalAuthorityRegistry(
            operators=(operator,),
            credentials=credentials,
        )
    )

    with pytest.raises(PermissionError):

        build(case, **changes)


@pytest.mark.parametrize("field,value", [
    ("policy_digest", "f" * 64),
    ("remediation_id", "other-remediation"),
    ("recovery_id", "other-recovery"),
    ("assessment_id", "f" * 64),
    ("configuration_digest", "f" * 64),
    ("target_resource_id", "other-target-resource"),
    ("active_strategy_id", "other-strategy"),
    ("operator_principal_id", "other-principal"),
])
def test_reintegration_plan_substitution(
    reintegration_case,
    field,
    value,
):

    case = reintegration_case

    plan = build(case)

    modified = replace(
        plan,
        **{field: value},
    )

    assert modified.plan_id != plan.plan_id

    with pytest.raises(PermissionError):

        validate_laboratory_reintegration_plan(
            modified,
            **plan_arguments(case),
        )


@pytest.mark.parametrize("mode", [
    "generation-unchanged",
    "generation-skipped",
    "operational-plan",
    "duplicate-results",
    "incomplete-results",
    "invalid-time-window",
])
def test_invalid_reintegration_plan_contract(
    reintegration_case,
    mode,
):

    plan = build(reintegration_case)

    changes = {}

    expected = PermissionError

    if mode == "generation-unchanged":

        changes["proposed_target_generation"] = (
            plan.target.component_generation
        )

    elif mode == "generation-skipped":

        changes["proposed_target_generation"] = (
            plan.target.component_generation + 2
        )

    elif mode == "operational-plan":

        changes["mode"] = IsolationMode.ENFORCEMENT

    elif mode == "duplicate-results":

        changes["assessment_result_ids"] = (
            (plan.assessment_result_ids[0],) * 6
        )

        expected = ValueError

    elif mode == "incomplete-results":

        changes["assessment_result_ids"] = (
            plan.assessment_result_ids[:-1]
        )

        expected = ValueError

    else:

        changes["expires_at"] = plan.prepared_at

        expected = ValueError

    with pytest.raises(expected):

        replace(plan, **changes)


def test_reintegration_expiration_boundary(
    reintegration_case,
):

    case = reintegration_case

    plan = build(case)

    arguments = plan_arguments(case)

    arguments["assessment_time"] = plan.expires_at

    with pytest.raises(PermissionError):

        validate_laboratory_reintegration_plan(
            plan,
            **arguments,
        )


def test_approval_revocation_invalidates_plan(
    reintegration_case,
):

    case = reintegration_case

    plan = build(case)

    now = (
        case["assessment_time"]
        + timedelta(seconds=1)
    )

    credential = replace(
        case["approval_credential"],
        revoked_at=now,
    )

    registry = ApprovalAuthorityRegistry(
        operators=(case["approval_operator"],),
        credentials=(credential,),
    )

    arguments = plan_arguments(case)

    arguments.update({
        "approval_registry": registry,
        "assessment_time": now,
    })

    with pytest.raises(PermissionError):

        validate_laboratory_reintegration_plan(
            plan,
            **arguments,
        )


def test_policy_digest_binds_reference_criteria(
    reintegration_case,
):

    policy = reintegration_case["reintegration_policy"]

    modified = replace(
        policy,
        max_plan_age_seconds=(
            policy.max_plan_age_seconds + 1
        ),
    )

    assert modified.policy_digest != policy.policy_digest

    modified = replace(
        policy,
        conflicting_principal_ids=(
            policy.conflicting_principal_ids
            | {"additional-exclusion"}
        ),
    )

    assert modified.policy_digest != policy.policy_digest


def test_plan_preserves_fencing_and_forensic_evidence(
    reintegration_case,
):

    case = reintegration_case

    target_before = replace(
        case["target_component"]
    )

    active_before = replace(
        case["active_component"]
    )

    evidence_before = tuple(
        case["repository"].read(
            item.artifact_id,
            expected_head=item.custody_head,
        )
        for item in case["checkpoints"]
    )

    adapter_before = case["adapter"].snapshot()

    record_before = case["record"]

    plan = build(case)

    with pytest.raises(PermissionError):

        authorize_operational_reintegration(plan)

    with pytest.raises(ValueError):

        validate_ordinary_status_transition(
            ComponentStatus.FENCED,
            ComponentStatus.HEALTHY,
        )

    assert case["target_component"] == target_before

    assert case["active_component"] == active_before

    assert case["record"] == record_before

    assert case["adapter"].snapshot() == adapter_before

    assert evidence_before == tuple(
        case["repository"].read(
            item.artifact_id,
            expected_head=item.custody_head,
        )
        for item in case["checkpoints"]
    )
