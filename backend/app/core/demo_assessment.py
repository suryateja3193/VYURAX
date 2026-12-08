"""Authenticated assessment of explicitly synthetic recovery evidence."""

from dataclasses import dataclass, replace
from backend.app.core.demo_journal import emit
from datetime import datetime, timedelta, timezone
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core.demo_remediation import (
    execute_laboratory_remediation,
    _require_denial,
)

from backend.app.core.component_manager import (
    ComponentStatus,
)

from backend.app.models.acrr_models import (
    RemediationState,
    VerificationOutcome,
    VerificationType,
)

from backend.app.core.verification_binding import (
    VerificationPolicyBinding,
)

from backend.app.core.verification_authority import (
    TrustedVerifier,
    VerifierCredential,
    VerificationAuthorityRegistry,
)

from backend.app.core.assessment_policy import (
    LaboratoryAssessmentPolicy,
    SoftwareReference,
    build_assessment_context,
    authorize_laboratory_assessment_scope,
)

from backend.app.core.assessment_execution import (
    AssessmentFinding,
    LaboratoryAssessmentObservation,
    evaluate_laboratory_assessment,
    authorize_operational_assessment_result,
)

from backend.app.core.assessment_integration import (
    LaboratoryAssessmentAttestation,
    LaboratoryAssessmentSubmission,
    canonical_laboratory_attestation_payload,
    authenticate_laboratory_assessment,
    validate_complete_laboratory_assessment,
)


@dataclass(frozen=True, slots=True)
class LaboratoryAssessmentResult:
    scenario_id: str
    recovery_id: str
    remediation_id: str
    component_id: str
    formation: str
    assessment_id: str
    category_outcomes: tuple[tuple[str, str], ...]
    authenticated_result_ids: tuple[str, ...]
    verifier_id: str
    passed_categories: int
    total_categories: int
    durable_remediation_state: str
    component_status: str
    laboratory_state: str
    classification: str = "SYNTHETIC_LABORATORY"
    operational_authorization: bool = False
    trust_restored: bool = False


def execute_laboratory_assessment(
    demonstration,
    recovery,
    *,
    simulate_verification_failure=False,
    _retain_context=False,
):
    """Evaluate synthetic evidence under separate laboratory authority."""

    if type(simulate_verification_failure) is not bool:
        raise ValueError(
            "Invalid verification failure scenario."
        )

    remediation, execution = (
        execute_laboratory_remediation(
            demonstration,
            recovery,
            _retain_context=True,
        )
    )

    runtime = demonstration.runtime
    store = runtime.event_store
    manager = runtime.component_manager

    durable_record = execution["durable_record"]
    context = execution["context"]
    remediation_plan = execution["plan"]
    remediation_observation = execution["observation"]

    before = manager.get_component_snapshot(
        durable_record.component_id
    )

    partner_before = manager.get_component_snapshot(
        durable_record.active_component_id
    )

    if (
        before.status is not ComponentStatus.FENCED
        or before.config_verified
        or execution["adapter"].get_receipt(
            remediation_plan.plan_id
        ) != execution["receipt"]
        or execution["adapter"].snapshot()
            != execution["after"]
    ):
        raise PermissionError(
            "Current simulated recovery evidence unavailable."
        )

    # The detached VERIFYING snapshot belongs exclusively
    # to the laboratory assessment contract.
    # It is never persisted as an operational transition.

    laboratory_record = replace(
        execution["laboratory_record"],
        state=RemediationState.VERIFYING,
        updated_at=datetime.now(timezone.utc),
    )

    actors = frozenset({
        remediation_observation.executor_id,
        remediation_observation.observer_id,
    })

    binding = VerificationPolicyBinding(
        deployment_id=remediation_plan.deployment_id,
        policy_version=laboratory_record.policy_version,
        component_id=laboratory_record.component_id,
        configuration_digest=(
            remediation_plan.approved_configuration_digest
        ),
        conflicting_principal_ids=actors,
    )

    software_digest = sha256(
        b"VYURAX-SYNTHETIC-SOFTWARE-V1"
    ).hexdigest()

    policy = LaboratoryAssessmentPolicy(
        binding=binding,
        target=remediation_plan.target,
        software_references=(
            SoftwareReference(
                "synthetic-library",
                software_digest,
            ),
        ),
        required_credential_ids=frozenset({
            "synthetic-credential",
        }),
        required_health_checks=frozenset({
            "synthetic-functional-health",
        }),
        required_security_checks=frozenset({
            "synthetic-security-check",
        }),
        remediation_actor_ids=actors,
    )

    verifier = TrustedVerifier(
        verifier_id="demo-laboratory-verifier",
        principal_id="demo-verifier-principal",
        controlled_component_ids=frozenset(),
        allowed_categories=frozenset(VerificationType),
        allowed_formations=frozenset({
            laboratory_record.formation,
        }),
        allowed_layers=frozenset({
            laboratory_record.layer_id,
        }),
    )

    private_key = Ed25519PrivateKey.generate()

    now = datetime.now(timezone.utc)

    credential = VerifierCredential(
        key_id="demo-verifier-" + recovery.scenario_id,
        verifier_id=verifier.verifier_id,
        public_key=(
            private_key.public_key().public_bytes_raw()
        ),
        valid_from=now - timedelta(seconds=30),
        expires_at=now + timedelta(minutes=10),
    )

    registry = VerificationAuthorityRegistry(
        verifiers=(verifier,),
        credentials=(credential,),
    )

    assessment = build_assessment_context(
        policy=policy,
        record=laboratory_record,
        context=context,
        remediation_plan=remediation_plan,
        observation=remediation_observation,
        lifecycle_sequence=5,
        assessment_time=now,
    )

    execution_arguments = {
        "policy": policy,
        "record": laboratory_record,
        "context": context,
        "remediation_plan": remediation_plan,
        "remediation_observation": remediation_observation,
        "verifier": verifier,
        "lifecycle_sequence": 5,
        "assessment_time": now,
    }

    authentication_arguments = dict(
        execution_arguments
    )

    authentication_arguments.pop("verifier")
    authentication_arguments["registry"] = registry

    target_resource = remediation_plan.target.resource_id

    restored_resource = next(
        state
        for state in execution["adapter"].snapshot()
        if state.resource_id == target_resource
    )

    containment = execution["containment_execution"]

    observed_isolation = containment["adapter"].observe(
        containment["plan"].target.resource_id
    )

    def findings(category):
        if category is VerificationType.CONFIGURATION_INTEGRITY:
            value = restored_resource.configuration_digest

            if simulate_verification_failure:
                value = sha256(
                    b"SYNTHETIC-VERIFICATION-FAILURE"
                ).hexdigest()

            return (
                AssessmentFinding(
                    target_resource,
                    "content_digest",
                    value,
                ),
            )

        if category is VerificationType.SOFTWARE_INTEGRITY:
            return (
                AssessmentFinding(
                    "synthetic-library",
                    "content_digest",
                    software_digest,
                ),
            )

        if category is VerificationType.CREDENTIAL_SECURITY:
            return (
                AssessmentFinding(
                    "synthetic-credential",
                    "rotation_verified",
                    True,
                ),
                AssessmentFinding(
                    "synthetic-credential",
                    "previous_credential_revoked",
                    True,
                ),
            )

        if category is VerificationType.ISOLATION_VERIFICATION:
            return tuple(
                AssessmentFinding(
                    restriction.value,
                    "restriction_satisfied",
                    restriction in observed_isolation.restrictions,
                )
                for restriction in policy.required_isolation
            )

        if category is VerificationType.FUNCTIONAL_HEALTH:
            return (
                AssessmentFinding(
                    "synthetic-functional-health",
                    "check_passed",
                    restored_resource.configuration_digest
                        == remediation_plan.approved_configuration_digest,
                ),
            )

        if category is VerificationType.SECURITY_ASSESSMENT:
            return (
                AssessmentFinding(
                    "synthetic-security-check",
                    "check_passed",
                    True,
                ),
            )

        raise ValueError("Unsupported laboratory category.")

    submissions = []
    outcomes = []
    authenticated_ids = []
    passed = 0

    for category in VerificationType:
        scope = authorize_laboratory_assessment_scope(
            assessment=assessment,
            policy=policy,
            verifier=verifier,
            category=category,
            assessment_time=now,
        )

        observation = LaboratoryAssessmentObservation(
            assessment_id=assessment.assessment_id,
            scope_id=scope.scope_id,
            policy_digest=assessment.policy_digest,
            resource_id=assessment.resource_id,
            verifier_id=scope.verifier_id,
            category=category,
            findings=findings(category),
            observed_at=now,
        )

        result = evaluate_laboratory_assessment(
            assessment,
            scope,
            observation,
            **execution_arguments,
        )

        signature = private_key.sign(
            canonical_laboratory_attestation_payload(
                result,
                key_id=credential.key_id,
                signed_at=now,
            )
        )

        submission = LaboratoryAssessmentSubmission(
            scope=scope,
            observation=observation,
            result=result,
            attestation=LaboratoryAssessmentAttestation(
                result_id=result.result_id,
                key_id=credential.key_id,
                signed_at=now,
                signature=signature,
            ),
        )

        authenticate_laboratory_assessment(
            submission,
            assessment,
            **authentication_arguments,
        )

        _require_denial(
            authorize_operational_assessment_result,
            result,
        )

        submissions.append(submission)
        authenticated_ids.append(result.result_id)

        outcomes.append((
            category.value,
            result.outcome.value,
        ))

        if result.outcome is VerificationOutcome.PASSED:
            passed += 1

    if len(submissions) != 6:
        raise RuntimeError(
            "Incomplete assessment category inventory."
        )

    complete = None

    if passed == 6:
        complete = validate_complete_laboratory_assessment(
            tuple(submissions),
            assessment,
            **authentication_arguments,
        )

        laboratory_state = "ASSESSMENT_VALIDATED"

    else:
        try:
            validate_complete_laboratory_assessment(
                tuple(submissions),
                assessment,
                **authentication_arguments,
            )

        except (ValueError, PermissionError):
            pass

        else:
            raise RuntimeError(
                "Failed verification accepted as complete."
            )

        laboratory_state = "ASSESSMENT_FAILED"

    if simulate_verification_failure:
        if passed != 5:
            raise RuntimeError(
                "Unexpected negative assessment outcome."
            )

    elif passed != 6:
        raise RuntimeError(
            "Unexpected positive assessment failure."
        )

    if (
        store.get_remediation_record(
            durable_record.remediation_id
        ) != durable_record
        or durable_record.state
            is not RemediationState.PREPARED
        or store.get_operation_restrictions(
            durable_record.component_id
        ) != {durable_record.component_id}
        or manager.get_component_snapshot(
            durable_record.component_id
        ) != before
        or manager.get_component_snapshot(
            durable_record.active_component_id
        ) != partner_before
    ):
        raise RuntimeError(
            "Assessment violated durable security boundaries."
        )

    final = LaboratoryAssessmentResult(
        scenario_id=recovery.scenario_id,
        recovery_id=recovery.recovery_id,
        remediation_id=durable_record.remediation_id,
        component_id=durable_record.component_id,
        formation=recovery.formation,
        assessment_id=assessment.assessment_id,
        category_outcomes=tuple(outcomes),
        authenticated_result_ids=tuple(authenticated_ids),
        verifier_id=verifier.verifier_id,
        passed_categories=passed,
        total_categories=len(submissions),
        durable_remediation_state=durable_record.state.value,
        component_status=before.status.value,
        laboratory_state=laboratory_state,
    )

    emit(laboratory_state, {
        "assessment_id": final.assessment_id,
        "passed_categories": passed,
        "total_categories": len(submissions),
        "authenticated_result_ids": authenticated_ids,
    })

    if _retain_context:
        return final, {
            "remediation_execution": execution,
            "laboratory_record": laboratory_record,
            "assessment_policy": policy,
            "assessment": assessment,
            "submissions": tuple(submissions),
            "verification_registry": registry,
            "authenticated_complete_result": complete,
            "assessment_time": now,
        }

    return final
