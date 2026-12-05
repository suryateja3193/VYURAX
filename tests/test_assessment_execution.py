"""Permanent laboratory assessment execution regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import timedelta

import pytest

from backend.app.core.assessment_execution import (
    AssessmentFinding,
    LaboratoryAssessmentObservation,
    authorize_operational_assessment_result,
    evaluate_laboratory_assessment,
    expected_assessment_findings,
    validate_laboratory_assessment_result,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
)

from backend.app.models.acrr_models import (
    VerificationOutcome,
    VerificationType,
)

from test_quarantine_policy import quarantine_case
from test_forensic_evidence import evidence_case
from test_remediation_execution import remediation_case

from test_assessment_policy import (
    assessment_case,
    build,
    authorize,
)


def execution_arguments(case):

    return {
        "policy": case["assessment_policy"],
        "record": case["record"],
        "context": case["context"],
        "remediation_plan": case["remediation_plan"],
        "remediation_observation": case["observation"],
        "verifier": case["verifier"],
        "lifecycle_sequence": 5,
        "assessment_time": case["assessment_time"],
    }


def reference_findings(case, category):

    """Construct expected synthetic inputs independently."""

    policy = case["assessment_policy"]

    if category is VerificationType.CONFIGURATION_INTEGRITY:

        return (
            AssessmentFinding(
                policy.target.resource_id,
                "content_digest",
                policy.binding.configuration_digest,
            ),
        )

    if category is VerificationType.SOFTWARE_INTEGRITY:

        return tuple(
            AssessmentFinding(
                item.software_id,
                "content_digest",
                item.content_digest,
            )
            for item in policy.software_references
        )

    if category is VerificationType.CREDENTIAL_SECURITY:

        return tuple(
            AssessmentFinding(
                identity,
                property_name,
                True,
            )
            for identity in policy.required_credential_ids
            for property_name in (
                "rotation_verified",
                "previous_credential_revoked",
            )
        )

    if category is VerificationType.ISOLATION_VERIFICATION:

        return tuple(
            AssessmentFinding(
                restriction.value,
                "restriction_satisfied",
                True,
            )
            for restriction in policy.required_isolation
        )

    if category is VerificationType.FUNCTIONAL_HEALTH:

        identities = policy.required_health_checks

    else:

        assert category is VerificationType.SECURITY_ASSESSMENT

        identities = policy.required_security_checks

    return tuple(
        AssessmentFinding(
            identity,
            "check_passed",
            True,
        )
        for identity in identities
    )


def create_observation(case, category, findings=None):

    assessment = build(case)

    scope = authorize(
        case,
        assessment,
        category=category,
    )

    if findings is None:

        findings = reference_findings(
            case,
            category,
        )

    observation = LaboratoryAssessmentObservation(
        assessment_id=assessment.assessment_id,
        scope_id=scope.scope_id,
        policy_digest=assessment.policy_digest,
        resource_id=assessment.resource_id,
        verifier_id=scope.verifier_id,
        category=category,
        findings=findings,
        observed_at=case["assessment_time"],
    )

    return assessment, scope, observation


def evaluate(case, assessment, scope, observation, **changes):

    arguments = execution_arguments(case)

    arguments.update(changes)

    return evaluate_laboratory_assessment(
        assessment,
        scope,
        observation,
        **arguments,
    )


def different_value(finding):

    if type(finding.value) is bool:

        return not finding.value

    assert type(finding.value) is str

    return (
        "f" * 64
        if finding.value != "f" * 64
        else "e" * 64
    )


@pytest.mark.parametrize(
    "category",
    tuple(VerificationType),
)
@pytest.mark.parametrize(
    "mode",
    (
        "passed",
        "missing",
        "unknown",
        "mismatch",
        "unexpected",
    ),
)
def test_six_category_assessment_outcomes(
    assessment_case,
    category,
    mode,
):

    case = assessment_case

    findings = reference_findings(
        case,
        category,
    )

    expected = expected_assessment_findings(
        case["assessment_policy"],
        category,
    )

    assert {
        item.key: item.value
        for item in expected
    } == {
        item.key: item.value
        for item in findings
    }

    original = findings[0]

    if mode == "missing":

        findings = findings[1:]

    elif mode == "unknown":

        findings = (
            replace(original, value=None),
        ) + findings[1:]

    elif mode == "mismatch":

        findings = (
            replace(
                original,
                value=different_value(original),
            ),
        ) + findings[1:]

    elif mode == "unexpected":

        findings = findings + (
            replace(
                original,
                reference_id="unexpected-reference",
            ),
        )

    assessment, scope, observation = create_observation(
        case,
        category,
        findings,
    )

    result = evaluate(
        case,
        assessment,
        scope,
        observation,
    )

    if mode == "passed":

        assert result.outcome is VerificationOutcome.PASSED

        assert not (
            result.missing
            or result.unknown
            or result.mismatched
            or result.unexpected
        )

    elif mode == "missing":

        assert result.outcome is (
            VerificationOutcome.INCONCLUSIVE
        )

        assert result.missing == (original.key,)

    elif mode == "unknown":

        assert result.outcome is (
            VerificationOutcome.INCONCLUSIVE
        )

        assert result.unknown == (original.key,)

    elif mode == "mismatch":

        assert result.outcome is VerificationOutcome.FAILED

        assert result.mismatched == (original.key,)

    else:

        assert result.outcome is VerificationOutcome.FAILED

        assert result.unexpected == (
            (
                "unexpected-reference",
                original.property_name,
            ),
        )

    assert result.category is category

    assert result.mode is IsolationMode.SIMULATION

    assert result.observation_id == observation.observation_id

    assert validate_laboratory_assessment_result(
        result,
        assessment,
        scope,
        observation,
        **execution_arguments(case),
    ) == result

    with pytest.raises(PermissionError):

        authorize_operational_assessment_result(
            result
        )


@pytest.mark.parametrize("mode", [
    "duplicate",
    "mutable",
    "invalid-value",
    "wrong-property",
    "wrong-category-type",
])
def test_invalid_observation_contract(
    assessment_case,
    mode,
):

    case = assessment_case

    _, _, observation = create_observation(
        case,
        VerificationType.FUNCTIONAL_HEALTH,
    )

    item = observation.findings[0]

    changes = {}

    if mode == "duplicate":

        changes["findings"] = (
            item,
            item,
        )

    elif mode == "mutable":

        changes["findings"] = list(
            observation.findings
        )

    elif mode == "invalid-value":

        changes["findings"] = (
            replace(
                item,
                value="f" * 64,
            ),
        )

    elif mode == "wrong-property":

        changes["findings"] = (
            replace(
                item,
                property_name="content_digest",
            ),
        )

    else:

        changes["category"] = "FUNCTIONAL_HEALTH"

    with pytest.raises(ValueError):

        replace(
            observation,
            **changes,
        )


@pytest.mark.parametrize("mode", [
    "wrong-assessment",
    "wrong-scope",
    "wrong-policy",
    "wrong-resource",
    "wrong-verifier",
    "wrong-category",
    "premature-observation",
    "future-observation",
])
def test_assessment_observation_binding_rejection(
    assessment_case,
    mode,
):

    case = assessment_case

    assessment, scope, observation = create_observation(
        case,
        VerificationType.FUNCTIONAL_HEALTH,
    )

    if mode == "wrong-assessment":

        changes = {"assessment_id": "f" * 64}

    elif mode == "wrong-scope":

        changes = {"scope_id": "f" * 64}

    elif mode == "wrong-policy":

        changes = {"policy_digest": "f" * 64}

    elif mode == "wrong-resource":

        changes = {"resource_id": "other-resource"}

    elif mode == "wrong-verifier":

        changes = {"verifier_id": "other-verifier"}

    elif mode == "wrong-category":

        changes = {
            "category": VerificationType.SECURITY_ASSESSMENT,
        }

    elif mode == "premature-observation":

        changes = {
            "observed_at": (
                scope.authorized_at
                - timedelta(microseconds=1)
            ),
        }

    else:

        changes = {
            "observed_at": (
                case["assessment_time"]
                + timedelta(microseconds=1)
            ),
        }

    modified = replace(
        observation,
        **changes,
    )

    assert modified.observation_id != (
        observation.observation_id
    )

    with pytest.raises(PermissionError):

        evaluate(
            case,
            assessment,
            scope,
            modified,
        )


def test_definite_failure_precedes_missing_evidence(
    assessment_case,
):

    case = assessment_case

    findings = reference_findings(
        case,
        VerificationType.CREDENTIAL_SECURITY,
    )

    assert len(findings) >= 2

    modified = (
        replace(
            findings[0],
            value=False,
        ),
    )

    assessment, scope, observation = create_observation(
        case,
        VerificationType.CREDENTIAL_SECURITY,
        modified,
    )

    result = evaluate(
        case,
        assessment,
        scope,
        observation,
    )

    assert result.outcome is VerificationOutcome.FAILED

    assert result.mismatched == (findings[0].key,)

    assert result.missing


def test_assessment_determinism_and_canonical_order(
    assessment_case,
):

    case = assessment_case

    assessment, scope, observation = create_observation(
        case,
        VerificationType.CREDENTIAL_SECURITY,
    )

    reordered = replace(
        observation,
        findings=tuple(
            reversed(observation.findings)
        ),
    )

    assert observation == reordered

    assert observation.observation_id == (
        reordered.observation_id
    )

    original = evaluate(
        case,
        assessment,
        scope,
        observation,
    )

    repeated = evaluate(
        case,
        assessment,
        scope,
        reordered,
    )

    assert original == repeated

    assert original.result_id == repeated.result_id

    assert original.result_id != observation.observation_id

    assert original.result_id != assessment.assessment_id

    assert original.result_id != scope.scope_id

    with pytest.raises(FrozenInstanceError):

        original.resource_id = "other-resource"


@pytest.mark.parametrize("mode", [
    "disabled-verifier",
    "different-principal",
    "modified-scope",
    "expired-context",
])
def test_assessment_authority_revalidation(
    assessment_case,
    mode,
):

    case = assessment_case

    assessment, scope, observation = create_observation(
        case,
        VerificationType.SOFTWARE_INTEGRITY,
    )

    changes = {}

    if mode == "disabled-verifier":

        changes["verifier"] = replace(
            case["verifier"],
            enabled=False,
        )

    elif mode == "different-principal":

        changes["verifier"] = replace(
            case["verifier"],
            principal_id="other-principal",
        )

    elif mode == "modified-scope":

        scope = replace(
            scope,
            principal_id="other-principal",
        )

    else:

        changes["assessment_time"] = assessment.expires_at

    with pytest.raises(PermissionError):

        evaluate(
            case,
            assessment,
            scope,
            observation,
            **changes,
        )


@pytest.mark.parametrize("mode", [
    "modified-observation-id",
    "modified-reference-digest",
    "modified-resource",
    "expired-result",
])
def test_assessment_result_validation_rejection(
    assessment_case,
    mode,
):

    case = assessment_case

    assessment, scope, observation = create_observation(
        case,
        VerificationType.CONFIGURATION_INTEGRITY,
    )

    result = evaluate(
        case,
        assessment,
        scope,
        observation,
    )

    arguments = execution_arguments(case)

    if mode == "modified-observation-id":

        result = replace(
            result,
            observation_id="f" * 64,
        )

    elif mode == "modified-reference-digest":

        result = replace(
            result,
            reference_digest="f" * 64,
        )

    elif mode == "modified-resource":

        result = replace(
            result,
            resource_id="other-resource",
        )

    else:

        arguments["assessment_time"] = result.expires_at

    with pytest.raises(PermissionError):

        validate_laboratory_assessment_result(
            result,
            assessment,
            scope,
            observation,
            **arguments,
        )


def test_result_outcome_cannot_contradict_findings(
    assessment_case,
):

    case = assessment_case

    assessment, scope, observation = create_observation(
        case,
        VerificationType.FUNCTIONAL_HEALTH,
    )

    result = evaluate(
        case,
        assessment,
        scope,
        observation,
    )

    assert result.outcome is VerificationOutcome.PASSED

    with pytest.raises(ValueError):

        replace(
            result,
            outcome=VerificationOutcome.FAILED,
        )

    with pytest.raises(ValueError):

        replace(
            result,
            missing=(
                (
                    "synthetic-service-health",
                    "check_passed",
                ),
            ),
        )


def test_operational_observation_and_result_denied(
    assessment_case,
):

    case = assessment_case

    assessment, scope, observation = create_observation(
        case,
        VerificationType.ISOLATION_VERIFICATION,
    )

    result = evaluate(
        case,
        assessment,
        scope,
        observation,
    )

    with pytest.raises(PermissionError):

        replace(
            observation,
            mode=IsolationMode.ENFORCEMENT,
        )

    with pytest.raises(PermissionError):

        replace(
            result,
            mode=IsolationMode.ENFORCEMENT,
        )

    with pytest.raises(PermissionError):

        authorize_operational_assessment_result(
            result
        )


def test_assessment_does_not_mutate_remediation_or_evidence(
    assessment_case,
):

    case = assessment_case

    adapter_before = case["adapter"].snapshot()

    receipt_before = case["adapter"].get_receipt(
        case["remediation_plan"].plan_id
    )

    evidence_before = tuple(
        case["repository"].read(
            checkpoint.artifact_id,
            expected_head=checkpoint.custody_head,
        )
        for checkpoint in case["checkpoints"]
    )

    record_before = case["record"]

    for category in VerificationType:

        assessment, scope, observation = create_observation(
            case,
            category,
        )

        result = evaluate(
            case,
            assessment,
            scope,
            observation,
        )

        assert result.outcome is VerificationOutcome.PASSED

        with pytest.raises(PermissionError):

            authorize_operational_assessment_result(
                result
            )

    assert case["record"] == record_before

    assert case["adapter"].snapshot() == adapter_before

    assert case["adapter"].get_receipt(
        case["remediation_plan"].plan_id
    ) == receipt_before

    assert evidence_before == tuple(
        case["repository"].read(
            checkpoint.artifact_id,
            expected_head=checkpoint.custody_head,
        )
        for checkpoint in case["checkpoints"]
    )
