"""Complete simulation-only recovery demonstration.

Healthy laboratory resources are deliberately separate
from durable component-manager trust and authorization.
"""

from dataclasses import dataclass, replace
from backend.app.core.demo_journal import emit
from datetime import timedelta
from time import monotonic_ns

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core.demo_assessment import (
    execute_laboratory_assessment,
)

from backend.app.core.demo_remediation import (
    _require_denial,
)

from backend.app.core.component_manager import (
    ComponentStatus,
    ComponentRole,
)

from backend.app.models.acrr_models import (
    ApprovalDecision,
    RemediationState,
)

from backend.app.core.approval_authority import (
    TrustedApprovalOperator,
    ApprovalCredential,
    ApprovalAuthorityRegistry,
)

from backend.app.core.reintegration_policy import (
    LaboratoryComponentSnapshot,
    LaboratoryReintegrationPolicy,
    build_laboratory_reintegration_plan,
    authorize_operational_reintegration,
)

from backend.app.core.reintegration_execution import (
    LaboratoryReintegrationAuthorization,
    SimulatedReintegrationResource,
    SimulatedReintegrationAdapter,
    canonical_reintegration_authorization_payload,
    authenticate_reintegration_authorization,
    authorize_operational_reintegration_execution,
)

from backend.app.core.reintegration_integration import (
    validate_simulated_reintegration_receipt,
)


@dataclass(frozen=True, slots=True)
class LaboratoryRecoveryCompletion:
    scenario_id: str
    recovery_id: str
    remediation_id: str
    component_id: str
    active_component_id: str
    formation: str
    assessment_id: str
    passed_categories: int
    total_categories: int
    category_outcomes: tuple[tuple[str, str], ...]
    approval_operator_id: str | None
    reintegration_plan_id: str | None
    authorization_id: str | None
    reintegration_receipt_id: str | None
    laboratory_resource_status: str
    laboratory_resource_role: str
    laboratory_reintegration_validated: bool
    durable_component_status: str
    durable_remediation_state: str
    laboratory_state: str
    duration_ns: int
    classification: str = "SYNTHETIC_LABORATORY"
    operational_authorization: bool = False
    operational_trust_restored: bool = False


def execute_complete_laboratory_recovery(
    demonstration,
    recovery,
    *,
    simulate_verification_failure=False,
):
    """Complete authenticated simulated reintegration.

    No operational journal progression, trust restoration,
    or release of remediation ownership is permitted.
    """

    if type(simulate_verification_failure) is not bool:
        raise ValueError(
            "Invalid verification scenario."
        )

    started = monotonic_ns()

    assessment_result, assessment_execution = (
        execute_laboratory_assessment(
            demonstration,
            recovery,
            simulate_verification_failure=(
                simulate_verification_failure
            ),
            _retain_context=True,
        )
    )

    remediation_execution = (
        assessment_execution["remediation_execution"]
    )

    runtime = demonstration.runtime
    manager = runtime.component_manager
    store = runtime.event_store

    durable_record = (
        remediation_execution["durable_record"]
    )

    record = assessment_execution["laboratory_record"]
    context = remediation_execution["context"]

    target_before = manager.get_component_snapshot(
        record.component_id
    )

    active_before = manager.get_component_snapshot(
        record.active_component_id
    )

    if (
        target_before.status is not ComponentStatus.FENCED
        or target_before.config_verified
        or target_before.role is not ComponentRole.STANDBY
        or active_before.status is not ComponentStatus.HEALTHY
        or active_before.role is not ComponentRole.ACTIVE
    ):
        raise PermissionError(
            "Invalid durable recovery component pair."
        )

    def verify_durable_boundary():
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
                record.component_id
            ) != target_before
            or manager.get_component_snapshot(
                record.active_component_id
            ) != active_before
        ):
            raise RuntimeError(
                "Laboratory execution changed durable security state."
            )

    def completion(
        *,
        laboratory_state,
        resource_status,
        resource_role,
        validated=False,
        operator=None,
        plan=None,
        authorization=None,
        receipt=None,
    ):
        verify_durable_boundary()

        return LaboratoryRecoveryCompletion(
            scenario_id=recovery.scenario_id,
            recovery_id=recovery.recovery_id,
            remediation_id=record.remediation_id,
            component_id=record.component_id,
            active_component_id=record.active_component_id,
            formation=recovery.formation,
            assessment_id=assessment_result.assessment_id,
            passed_categories=(
                assessment_result.passed_categories
            ),
            total_categories=(
                assessment_result.total_categories
            ),
            category_outcomes=(
                assessment_result.category_outcomes
            ),
            approval_operator_id=(
                operator.operator_id if operator else None
            ),
            reintegration_plan_id=(
                plan.plan_id if plan else None
            ),
            authorization_id=(
                authorization.authorization_id
                if authorization else None
            ),
            reintegration_receipt_id=(
                receipt.receipt_id if receipt else None
            ),
            laboratory_resource_status=resource_status,
            laboratory_resource_role=resource_role,
            laboratory_reintegration_validated=validated,
            durable_component_status=(
                target_before.status.value
            ),
            durable_remediation_state=(
                durable_record.state.value
            ),
            laboratory_state=laboratory_state,
            duration_ns=(
                recovery.duration_ns
                + monotonic_ns() - started
            ),
        )

    # Failed assessments cannot reach approval creation
    # or the simulated reintegration adapter.

    if (
        assessment_result.laboratory_state
        == "ASSESSMENT_FAILED"
    ):
        return completion(
            laboratory_state="ASSESSMENT_FAILED",
            resource_status=target_before.status.value,
            resource_role=target_before.role.value,
        )

    if (
        assessment_result.laboratory_state
            != "ASSESSMENT_VALIDATED"
        or assessment_result.passed_categories != 6
    ):
        raise PermissionError(
            "Complete authenticated assessment required."
        )

    remediation_plan = remediation_execution["plan"]
    remediation_observation = (
        remediation_execution["observation"]
    )

    assessment_policy = (
        assessment_execution["assessment_policy"]
    )

    verification_registry = (
        assessment_execution["verification_registry"]
    )

    now = assessment_execution["assessment_time"]

    # Separate simulated approval identity and signing key.

    operator = TrustedApprovalOperator(
        operator_id="demo-approval-operator",
        principal_id="demo-approval-principal",
        controlled_component_ids=frozenset(),
        allowed_deployments=frozenset({
            remediation_plan.deployment_id,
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
        key_id="demo-approval-" + recovery.scenario_id,
        operator_id=operator.operator_id,
        public_key=(
            approval_key.public_key().public_bytes_raw()
        ),
        valid_from=now - timedelta(seconds=30),
        expires_at=now + timedelta(minutes=10),
    )

    approval_registry = ApprovalAuthorityRegistry(
        operators=(operator,),
        credentials=(credential,),
    )

    policy = LaboratoryReintegrationPolicy(
        assessment_policy=assessment_policy,
        target=remediation_plan.target,
        active_partner=remediation_plan.active_partner,
        protected_resource_ids=(
            remediation_plan.protected_resource_ids
        ),
        permitted_operator_ids=frozenset({
            operator.operator_id,
        }),
        conflicting_principal_ids=(
            assessment_policy.binding
            .conflicting_principal_ids
        ),
    )

    target = LaboratoryComponentSnapshot.from_component(
        target_before
    )

    partner = LaboratoryComponentSnapshot.from_component(
        active_before
    )

    arguments = {
        "policy": policy,
        "record": record,
        "context": context,
        "target": target,
        "active_partner": partner,
        "assessment": assessment_execution["assessment"],
        "submissions": assessment_execution["submissions"],
        "remediation_plan": remediation_plan,
        "remediation_observation": remediation_observation,
        "verification_registry": verification_registry,
        "approval_registry": approval_registry,
        "operator_id": operator.operator_id,
        "lifecycle_sequence": 5,
        "assessment_time": now,
    }

    plan = build_laboratory_reintegration_plan(
        **arguments
    )

    _require_denial(
        authorize_operational_reintegration,
        plan,
    )

    unsigned = LaboratoryReintegrationAuthorization(
        plan_id=plan.plan_id,
        operator_id=plan.operator_id,
        principal_id=plan.operator_principal_id,
        key_id=credential.key_id,
        decision=ApprovalDecision.APPROVED,
        signed_at=now,
        expires_at=plan.expires_at,
        signature=bytes(64),
    )

    authorization = replace(
        unsigned,
        signature=approval_key.sign(
            canonical_reintegration_authorization_payload(
                unsigned
            )
        ),
    )

    authenticate_reintegration_authorization(
        authorization,
        plan,
        **arguments,
    )

    _require_denial(
        authorize_operational_reintegration_execution,
        authorization,
    )

    emit("LABORATORY_APPROVAL_VALIDATED", {
        "authorization_id": authorization.authorization_id,
        "operator_id": operator.operator_id,
    })

    # Reuse the actual current simulated configuration
    # inventory from the remediation adapter.

    configuration_inventory = {
        state.resource_id: state.configuration_digest
        for state in
        remediation_execution["adapter"].snapshot()
    }

    if (
        configuration_inventory.get(plan.target_resource_id)
        != plan.configuration_digest
    ):
        raise PermissionError(
            "Current restored configuration mismatch."
        )

    if (
        remediation_execution["adapter"].get_receipt(
            remediation_plan.plan_id
        ) != remediation_execution["receipt"]
    ):
        raise PermissionError(
            "Current remediation receipt mismatch."
        )

    for checkpoint in remediation_plan.evidence_checkpoints:
        evidence = remediation_execution["repository"].read(
            checkpoint.artifact_id,
            expected_head=checkpoint.custody_head,
        )

        if evidence is None:
            raise PermissionError(
                "Current laboratory evidence unavailable."
            )

    resources = [
        SimulatedReintegrationResource(
            resource_id=plan.target_resource_id,
            configuration_digest=configuration_inventory[
                plan.target_resource_id
            ],
            component=plan.target,
        ),
        SimulatedReintegrationResource(
            resource_id=plan.active_resource_id,
            configuration_digest=configuration_inventory[
                plan.active_resource_id
            ],
            component=plan.active_partner,
        ),
    ]

    for identity in sorted(
        policy.protected_resource_ids
        - {
            plan.target_resource_id,
            plan.active_resource_id,
        }
    ):
        resources.append(
            SimulatedReintegrationResource(
                resource_id=identity,
                configuration_digest=(
                    configuration_inventory[identity]
                ),
            )
        )

    adapter = SimulatedReintegrationAdapter(
        tuple(resources)
    )

    before = adapter.snapshot()

    receipt = adapter.execute(
        plan,
        authorization,
        **arguments,
    )

    after = adapter.snapshot()

    validate_simulated_reintegration_receipt(
        plan,
        authorization,
        receipt,
        expected_before=before,
        observed_after=after,
        assessment_time=now,
    )

    _require_denial(
        authorize_operational_reintegration_execution,
        receipt,
    )

    if adapter.get_receipt(plan.plan_id) != receipt:
        raise RuntimeError(
            "Reintegration receipt readback mismatch."
        )

    before_inventory = {
        item.resource_id: item
        for item in before
    }

    after_inventory = {
        item.resource_id: item
        for item in after
    }

    restored = after_inventory[
        plan.target_resource_id
    ].component

    if (
        restored is None
        or restored.status is not ComponentStatus.HEALTHY
        or restored.role is not ComponentRole.STANDBY
        or restored.config_verified is not True
        or restored.standby_for != record.active_component_id
        or restored.component_generation
            != record.component_generation + 1
        or after_inventory[
            plan.target_resource_id
        ].configuration_digest != plan.configuration_digest
    ):
        raise RuntimeError(
            "Simulated healthy standby validation failed."
        )

    if set(before_inventory) != set(after_inventory):
        raise RuntimeError(
            "Reintegration resource inventory changed."
        )

    for identity in before_inventory:
        if identity != plan.target_resource_id:
            if (
                before_inventory[identity]
                != after_inventory[identity]
            ):
                raise RuntimeError(
                    "Protected simulated resource changed."
                )

    verify_durable_boundary()

    emit("LABORATORY_REINTEGRATION_VALIDATED", {
        "receipt_id": receipt.receipt_id,
        "resource_status": restored.status.value,
        "resource_role": restored.role.value,
    })

    return completion(
        laboratory_state="LABORATORY_RECOVERY_COMPLETED",
        resource_status=restored.status.value,
        resource_role=restored.role.value,
        validated=True,
        operator=operator,
        plan=plan,
        authorization=authorization,
        receipt=receipt,
    )
