"""Permanent independent laboratory assessment policy regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.assessment_policy import (
    LaboratoryAssessmentPolicy,
    LaboratoryAssessmentContext,
    SoftwareReference,
    authorize_laboratory_assessment_scope,
    authorize_operational_assessment,
    build_assessment_context,
    validate_assessment_context,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
)

from backend.app.core.remediation_integration import (
    validate_simulated_remediation_result,
)

from backend.app.core.verification_authority import (
    TrustedVerifier,
)

from backend.app.core.verification_binding import (
    VerificationPolicyBinding,
    derive_verification_run_id,
)

from backend.app.models.acrr_models import (
    RemediationState,
    VerificationType,
)

from test_quarantine_policy import quarantine_case
from test_forensic_evidence import evidence_case

from test_remediation_execution import (
    remediation_case,
    build as build_remediation,
    apply as apply_remediation,
)


@pytest.fixture
def assessment_case(remediation_case):

    case = dict(remediation_case)

    remediation_plan = build_remediation(case)

    before = case["adapter"].snapshot()

    receipt = apply_remediation(
        case,
        remediation_plan,
    )

    observation = validate_simulated_remediation_result(
        remediation_plan,
        receipt,
        expected_before=before,
        observed_after=case["adapter"].snapshot(),
        observer_id="remediation-observer",
        assessment_time=datetime.now(timezone.utc),
    )

    record = replace(
        case["record"],
        state=RemediationState.VERIFYING,
        updated_at=datetime.now(timezone.utc),
    )

    actors = frozenset({
        observation.executor_id,
        observation.observer_id,
    })

    binding = VerificationPolicyBinding(
        deployment_id=remediation_plan.deployment_id,
        policy_version=record.policy_version,
        component_id=record.component_id,
        configuration_digest=(
            remediation_plan.approved_configuration_digest
        ),
        conflicting_principal_ids=actors,
    )

    policy = LaboratoryAssessmentPolicy(
        binding=binding,
        target=remediation_plan.target,
        software_references=(
            SoftwareReference("synthetic-library", "a" * 64),
            SoftwareReference("synthetic-service", "b" * 64),
        ),
        required_credential_ids=frozenset({
            "synthetic-credential",
        }),
        required_health_checks=frozenset({
            "synthetic-service-health",
        }),
        required_security_checks=frozenset({
            "synthetic-security-check",
        }),
        remediation_actor_ids=actors,
    )

    verifier = TrustedVerifier(
        verifier_id="independent-verifier",
        principal_id="independent-principal",
        controlled_component_ids=frozenset(),
        allowed_categories=frozenset(VerificationType),
        allowed_formations=frozenset({
            record.formation,
        }),
        allowed_layers=frozenset({
            record.layer_id,
        }),
    )

    case.update({
        "record": record,
        "assessment_policy": policy,
        "remediation_plan": remediation_plan,
        "observation": observation,
        "verifier": verifier,
        "assessment_time": datetime.now(timezone.utc),
    })

    return case


def context_arguments(case):

    return {
        "policy": case["assessment_policy"],
        "record": case["record"],
        "context": case["context"],
        "remediation_plan": case["remediation_plan"],
        "observation": case["observation"],
        "lifecycle_sequence": 5,
        "assessment_time": case["assessment_time"],
    }


def build(case, **changes):

    arguments = context_arguments(case)
    arguments.update(changes)

    return build_assessment_context(**arguments)


def authorize(case, assessment=None, **changes):

    if assessment is None:
        assessment = build(case)

    arguments = {
        "assessment": assessment,
        "policy": case["assessment_policy"],
        "verifier": case["verifier"],
        "category": VerificationType.CONFIGURATION_INTEGRITY,
        "assessment_time": case["assessment_time"],
    }

    arguments.update(changes)

    return authorize_laboratory_assessment_scope(
        **arguments
    )


def test_valid_assessment_context(assessment_case):

    case = assessment_case

    assessment = build(case)

    assert type(assessment) is LaboratoryAssessmentContext

    assert assessment.mode is IsolationMode.SIMULATION

    assert assessment.component_id == case["record"].component_id

    assert assessment.remediation_observation_id == (
        case["observation"].observation_id
    )

    assert assessment.remediation_plan_id == (
        case["remediation_plan"].plan_id
    )

    assert assessment.policy_digest == (
        case["assessment_policy"].policy_digest
    )

    assert validate_assessment_context(
        assessment,
        **context_arguments(case),
    ) == assessment

    assert assessment == build(case)

    with pytest.raises(FrozenInstanceError):
        assessment.component_id = "other"

    with pytest.raises(FrozenInstanceError):
        case["assessment_policy"].enabled = False


def test_laboratory_identity_domain_separation(
    assessment_case,
):

    case = assessment_case

    assessment = build(case)

    existing_run = derive_verification_run_id(
        case["assessment_policy"].binding,
        case["record"],
        case["context"],
        lifecycle_sequence=5,
    )

    assert assessment.assessment_id != existing_run

    assert len(assessment.assessment_id) == 64

    with pytest.raises(PermissionError):
        authorize_operational_assessment(assessment)

    scope = authorize(case, assessment)

    assert scope.scope_id != assessment.assessment_id
    assert scope.scope_id != existing_run

    with pytest.raises(PermissionError):
        authorize_operational_assessment(scope)


@pytest.mark.parametrize(
    "category",
    tuple(VerificationType),
)
def test_all_six_assessment_categories(
    assessment_case,
    category,
):

    case = assessment_case

    scope = authorize(
        case,
        category=category,
    )

    assert scope.category is category

    assert scope.verifier_id == (
        case["verifier"].verifier_id
    )

    assert scope.principal_id == (
        case["verifier"].principal_id
    )

    with pytest.raises(PermissionError):
        authorize_operational_assessment(scope)


@pytest.mark.parametrize("field,value", [
    ("software_id", ""),
    ("software_id", " invalid"),
    ("software_id", "invalid\x00identifier"),
    ("software_id", "x" * 257),
    ("content_digest", "invalid"),
    ("content_digest", "A" * 64),
])
def test_invalid_software_reference(
    assessment_case,
    field,
    value,
):

    reference = (
        assessment_case["assessment_policy"]
        .software_references[0]
    )

    with pytest.raises(ValueError):

        replace(
            reference,
            **{field: value},
        )


@pytest.mark.parametrize("mode", [
    "empty-software",
    "mutable-software",
    "duplicate-software",
    "invalid-software",
    "empty-credentials",
    "mutable-credentials",
    "empty-health",
    "empty-security",
    "empty-remediation-actors",
    "missing-conflict",
    "missing-category",
    "mutable-categories",
    "string-categories",
    "missing-isolation",
    "mutable-isolation",
    "wrong-target",
    "wrong-deployment",
    "enforcement",
    "zero-validity",
    "excess-validity",
    "boolean-validity",
    "invalid-enabled",
])
def test_invalid_assessment_policy(
    assessment_case,
    mode,
):

    policy = assessment_case["assessment_policy"]

    changes = {}
    expected = ValueError

    if mode == "empty-software":

        changes["software_references"] = ()

    elif mode == "mutable-software":

        changes["software_references"] = list(
            policy.software_references
        )

    elif mode == "duplicate-software":

        changes["software_references"] = (
            policy.software_references
            + (policy.software_references[0],)
        )

    elif mode == "invalid-software":

        changes["software_references"] = ("software",)

    elif mode == "empty-credentials":

        changes["required_credential_ids"] = frozenset()

    elif mode == "mutable-credentials":

        changes["required_credential_ids"] = {"credential"}

    elif mode == "empty-health":

        changes["required_health_checks"] = frozenset()

    elif mode == "empty-security":

        changes["required_security_checks"] = frozenset()

    elif mode == "empty-remediation-actors":

        changes["remediation_actor_ids"] = frozenset()

    elif mode == "missing-conflict":

        changes["binding"] = replace(
            policy.binding,
            conflicting_principal_ids=frozenset(),
        )

        expected = PermissionError

    elif mode == "missing-category":

        changes["required_categories"] = (
            policy.required_categories
            - {VerificationType.CONFIGURATION_INTEGRITY}
        )

    elif mode == "mutable-categories":

        changes["required_categories"] = set(
            policy.required_categories
        )

    elif mode == "string-categories":

        changes["required_categories"] = frozenset(
            category.value
            for category in VerificationType
        )

    elif mode == "missing-isolation":

        changes["required_isolation"] = frozenset()

    elif mode == "mutable-isolation":

        changes["required_isolation"] = set(
            policy.required_isolation
        )

    elif mode == "wrong-target":

        changes["target"] = replace(
            policy.target,
            component_id="other-component",
        )

        expected = PermissionError

    elif mode == "wrong-deployment":

        changes["target"] = replace(
            policy.target,
            deployment_id="other-deployment",
        )

        expected = PermissionError

    elif mode == "enforcement":

        changes["target"] = replace(
            policy.target,
            mode=IsolationMode.ENFORCEMENT,
        )

        expected = PermissionError

    elif mode == "zero-validity":

        changes["max_assessment_age_seconds"] = 0

    elif mode == "excess-validity":

        changes["max_assessment_age_seconds"] = 901

    elif mode == "boolean-validity":

        changes["max_assessment_age_seconds"] = True

    else:

        changes["enabled"] = 1

    with pytest.raises(expected):

        replace(policy, **changes)


@pytest.mark.parametrize("mode", [
    "software",
    "credentials",
    "health",
    "security",
    "conflicts",
    "validity",
    "enabled",
    "configuration",
])
def test_assessment_policy_digest_binding(
    assessment_case,
    mode,
):

    policy = assessment_case["assessment_policy"]

    if mode == "software":

        modified = replace(
            policy,
            software_references=(
                SoftwareReference("other-software", "c" * 64),
            ),
        )

    elif mode == "credentials":

        modified = replace(
            policy,
            required_credential_ids=frozenset({"other"}),
        )

    elif mode == "health":

        modified = replace(
            policy,
            required_health_checks=frozenset({"other"}),
        )

    elif mode == "security":

        modified = replace(
            policy,
            required_security_checks=frozenset({"other"}),
        )

    elif mode == "conflicts":

        modified = replace(
            policy,
            binding=replace(
                policy.binding,
                conflicting_principal_ids=(
                    policy.binding.conflicting_principal_ids
                    | {"additional-conflict"}
                ),
            ),
        )

    elif mode == "validity":

        modified = replace(
            policy,
            max_assessment_age_seconds=301,
        )

    elif mode == "enabled":

        modified = replace(
            policy,
            enabled=False,
        )

    else:

        modified = replace(
            policy,
            binding=replace(
                policy.binding,
                configuration_digest="f" * 64,
            ),
        )

    assert modified.policy_digest != policy.policy_digest


def test_canonical_software_inventory(assessment_case):

    policy = assessment_case["assessment_policy"]

    reordered = replace(
        policy,
        software_references=tuple(
            reversed(policy.software_references)
        ),
    )

    assert reordered == policy

    assert reordered.policy_digest == policy.policy_digest


@pytest.mark.parametrize("mode", [
    "disabled-policy",
    "wrong-state",
    "wrong-sequence",
    "boolean-sequence",
    "stale-generation",
    "wrong-policy-version",
    "wrong-resource",
    "wrong-recovery",
    "wrong-remediation",
    "wrong-strategy",
    "wrong-observation-plan",
    "wrong-observation-resource",
    "wrong-observation-result",
    "missing-actor-exclusion",
    "premature-verification",
    "future-verification",
    "expired-assessment",
    "naive-assessment-time",
])
def test_invalid_assessment_context(
    assessment_case,
    mode,
):

    case = assessment_case

    policy = case["assessment_policy"]
    record = case["record"]
    plan = case["remediation_plan"]
    observation = case["observation"]

    changes = {}
    expected = PermissionError

    if mode == "disabled-policy":

        changes["policy"] = replace(
            policy,
            enabled=False,
        )

    elif mode == "wrong-state":

        changes["record"] = replace(
            record,
            state=RemediationState.REMEDIATING,
        )

    elif mode == "wrong-sequence":

        changes["lifecycle_sequence"] = 6
        expected = ValueError

    elif mode == "boolean-sequence":

        changes["lifecycle_sequence"] = True
        expected = ValueError

    elif mode == "stale-generation":

        changes["context"] = replace(
            case["context"],
            component_generation=(
                record.component_generation + 1
            ),
        )

        expected = ValueError

    elif mode == "wrong-policy-version":

        changes["policy"] = replace(
            policy,
            binding=replace(
                policy.binding,
                policy_version="other-policy",
            ),
        )

    elif mode == "wrong-resource":

        changes["policy"] = replace(
            policy,
            target=replace(
                policy.target,
                resource_id="other-resource",
            ),
        )

    elif mode == "wrong-recovery":

        changes["remediation_plan"] = replace(
            plan,
            recovery_id="other-recovery",
        )

    elif mode == "wrong-remediation":

        changes["remediation_plan"] = replace(
            plan,
            remediation_id="other-remediation",
        )

    elif mode == "wrong-strategy":

        changes["context"] = replace(
            case["context"],
            active_strategy_id="other-strategy",
        )

    elif mode == "wrong-observation-plan":

        changes["observation"] = replace(
            observation,
            plan_id="f" * 64,
        )

    elif mode == "wrong-observation-resource":

        changes["observation"] = replace(
            observation,
            resource_id="other-resource",
        )

    elif mode == "wrong-observation-result":

        changes["observation"] = replace(
            observation,
            after_digest="f" * 64,
        )

    elif mode == "missing-actor-exclusion":

        changes["policy"] = replace(
            policy,
            remediation_actor_ids=frozenset({
                observation.executor_id,
            }),
        )

    elif mode == "premature-verification":

        changes["record"] = replace(
            record,
            updated_at=record.created_at,
        )

    elif mode == "future-verification":

        changes["assessment_time"] = (
            record.updated_at
            - timedelta(microseconds=1)
        )

    elif mode == "expired-assessment":

        changes["assessment_time"] = (
            record.updated_at
            + timedelta(
                seconds=policy.max_assessment_age_seconds
            )
        )

    else:

        changes["assessment_time"] = (
            case["assessment_time"].replace(tzinfo=None)
        )

        expected = ValueError

    with pytest.raises(expected):

        build(case, **changes)


@pytest.mark.parametrize("field,value", [
    ("policy_digest", "f" * 64),
    ("remediation_id", "other-remediation"),
    ("recovery_id", "other-recovery"),
    ("resource_id", "other-resource"),
    ("configuration_digest", "f" * 64),
    ("remediation_plan_id", "f" * 64),
    ("remediation_observation_id", "f" * 64),
    ("active_strategy_id", "other-strategy"),
])
def test_assessment_context_substitution(
    assessment_case,
    field,
    value,
):

    case = assessment_case

    original = build(case)

    modified = replace(
        original,
        **{field: value},
    )

    assert modified.assessment_id != original.assessment_id

    with pytest.raises(
        PermissionError,
        match="context binding mismatch",
    ):

        validate_assessment_context(
            modified,
            **context_arguments(case),
        )


@pytest.mark.parametrize("mode", [
    "disabled-verifier",
    "conflicting-verifier",
    "conflicting-principal",
    "controls-target",
    "controls-partner",
    "wrong-formation",
    "wrong-layer",
    "wrong-category",
    "string-category",
    "expired",
    "premature",
    "policy-substitution",
    "wrong-resource",
    "disabled-policy",
])
def test_independent_assessment_scope_rejection(
    assessment_case,
    mode,
):

    case = assessment_case

    assessment = build(case)
    verifier = case["verifier"]
    policy = case["assessment_policy"]

    changes = {}

    if mode == "disabled-verifier":

        changes["verifier"] = replace(
            verifier,
            enabled=False,
        )

    elif mode == "conflicting-verifier":

        changes["verifier"] = replace(
            verifier,
            verifier_id=case["observation"].executor_id,
        )

    elif mode == "conflicting-principal":

        changes["verifier"] = replace(
            verifier,
            principal_id=case["observation"].observer_id,
        )

    elif mode == "controls-target":

        changes["verifier"] = replace(
            verifier,
            controlled_component_ids=frozenset({
                assessment.component_id,
            }),
        )

    elif mode == "controls-partner":

        changes["verifier"] = replace(
            verifier,
            controlled_component_ids=frozenset({
                assessment.active_component_id,
            }),
        )

    elif mode == "wrong-formation":

        formation = (
            "secondary"
            if policy.target.formation == "primary"
            else "primary"
        )

        changes["verifier"] = replace(
            verifier,
            allowed_formations=frozenset({formation}),
        )

    elif mode == "wrong-layer":

        layer = 1 if policy.target.layer_id != 1 else 2

        changes["verifier"] = replace(
            verifier,
            allowed_layers=frozenset({layer}),
        )

    elif mode == "wrong-category":

        changes["verifier"] = replace(
            verifier,
            allowed_categories=frozenset({
                VerificationType.SOFTWARE_INTEGRITY,
            }),
        )

    elif mode == "string-category":

        changes["category"] = "CONFIGURATION_INTEGRITY"

    elif mode == "expired":

        changes["assessment_time"] = assessment.expires_at

    elif mode == "premature":

        changes["assessment_time"] = (
            assessment.prepared_at
            - timedelta(microseconds=1)
        )

    elif mode == "policy-substitution":

        changes["policy"] = replace(
            policy,
            required_health_checks=frozenset({
                "different-health-check",
            }),
        )

    elif mode == "wrong-resource":

        assessment = replace(
            assessment,
            resource_id="other-resource",
        )

    else:

        changes["policy"] = replace(
            policy,
            enabled=False,
        )

    with pytest.raises(PermissionError):

        authorize(
            case,
            assessment,
            **changes,
        )


def test_assessment_scope_identity_binding(
    assessment_case,
):

    case = assessment_case

    original = authorize(case)

    different_category = authorize(
        case,
        category=VerificationType.SOFTWARE_INTEGRITY,
    )

    assert original.scope_id != (
        different_category.scope_id
    )

    another = authorize(
        case,
        verifier=replace(
            case["verifier"],
            verifier_id="another-verifier",
            principal_id="another-principal",
        ),
    )

    assert original.scope_id != another.scope_id

    with pytest.raises(FrozenInstanceError):
        original.verifier_id = "other"


def test_assessment_expiration_boundary(
    assessment_case,
):

    case = assessment_case

    assessment = build(case)

    valid_time = (
        assessment.expires_at
        - timedelta(microseconds=1)
    )

    scope = authorize(
        case,
        assessment,
        assessment_time=valid_time,
    )

    assert scope.expires_at == assessment.expires_at

    with pytest.raises(PermissionError):

        authorize(
            case,
            assessment,
            assessment_time=assessment.expires_at,
        )


def test_assessment_policy_does_not_change_remediation(
    assessment_case,
):

    case = assessment_case

    adapter_before = case["adapter"].snapshot()

    evidence_before = tuple(
        case["repository"].read(
            item.artifact_id,
            expected_head=item.custody_head,
        )
        for item in case["checkpoints"]
    )

    record_before = case["record"]

    assessment = build(case)

    for category in VerificationType:

        scope = authorize(
            case,
            assessment,
            category=category,
        )

        with pytest.raises(PermissionError):
            authorize_operational_assessment(scope)

    assert case["record"] == record_before

    assert case["adapter"].snapshot() == adapter_before

    assert evidence_before == tuple(
        case["repository"].read(
            item.artifact_id,
            expected_head=item.custody_head,
        )
        for item in case["checkpoints"]
    )
