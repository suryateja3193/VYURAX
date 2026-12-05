"""Durable-context integration for simulated ACRR reintegration.

Successful validation is read-only and laboratory-only.

Uncertain outcomes may be recorded through the existing durable
reconciliation mechanism by an authorized caller.

No operational approval is consumed, no operational component
is restored, and no operation ownership is released.

The caller must provide the correct EventStore connection,
BEGIN IMMEDIATE transaction, trusted policy and registry snapshots,
current assessment time and authenticated reconciliation actor.

Separate evidence repositories and simulated adapters do not
participate in a shared SQLite transaction.
"""

from dataclasses import replace

from backend.app.core.assessment_integration import (
    _current_durable_record,
    validate_durable_complete_laboratory_run,
)

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
)

from backend.app.core.forensic_evidence import (
    LaboratoryEvidenceRepository,
    validate_artifact_content,
    validate_custody_chain,
)

from backend.app.core.remediation_execution import (
    SimulatedRemediationAdapter,
)

from backend.app.core.remediation_integration import (
    validate_simulated_remediation_result,
)

from backend.app.core.reintegration_policy import (
    LaboratoryComponentSnapshot,
    LaboratoryReintegrationPlan,
    _identifier,
    _timestamp,
)

from backend.app.core.reintegration_execution import (
    LaboratoryReintegrationAuthorization,
    LaboratoryReintegrationReceipt,
    SimulatedReintegrationAdapter,
    _inventory,
    authenticate_reintegration_authorization,
    inventory_digest,
)

from backend.app.models.acrr_models import (
    RemediationState,
)


def _read_component_snapshot(connection, component_id):

    _identifier(component_id, "component_id")

    row = connection.execute(
        """
        SELECT component_id, formation, layer_id, function,
               role, status, standby_for, config_verified,
               component_generation
        FROM security_components
        WHERE component_id = ?
        """,
        (component_id,),
    ).fetchone()

    if row is None:

        raise PermissionError(
            "Durable component is missing."
        )

    if (
        type(row["config_verified"]) is not int
        or row["config_verified"] not in (0, 1)
    ):

        raise RuntimeError(
            "Invalid durable component verification flag."
        )

    return LaboratoryComponentSnapshot(
        component_id=row["component_id"],
        formation=Formation(row["formation"]),
        layer_id=row["layer_id"],
        function=row["function"],
        role=ComponentRole(row["role"]),
        status=ComponentStatus(row["status"]),
        standby_for=row["standby_for"],
        config_verified=bool(row["config_verified"]),
        component_generation=row["component_generation"],
    )


def _validate_current_evidence(
    repository,
    remediation_plan,
):

    if type(repository) is not LaboratoryEvidenceRepository:

        raise ValueError(
            "Expected laboratory forensic evidence repository."
        )

    evidence = []

    for checkpoint in remediation_plan.evidence_checkpoints:

        preserved = repository.read(
            checkpoint.artifact_id,
            expected_head=checkpoint.custody_head,
        )

        if preserved is None:

            raise PermissionError(
                "Required forensic artifact is unavailable."
            )

        validate_artifact_content(
            preserved.artifact,
            preserved.content,
        )

        validate_custody_chain(
            preserved.artifact,
            preserved.custody,
            expected_head=checkpoint.custody_head,
        )

        if (
            preserved.artifact.artifact_id
            != checkpoint.artifact_id
            or preserved.custody_head
            != checkpoint.custody_head
        ):

            raise PermissionError(
                "Forensic checkpoint substitution."
            )

        evidence.append(preserved)

    if len(evidence) != 2:

        raise PermissionError(
            "Complete forensic checkpoint inventory required."
        )

    return tuple(evidence)


def validate_current_reintegration_context(
    store,
    connection,
    plan,
    authorization,
    *,
    repository,
    remediation_adapter,
    remediation_before,
    **arguments,
):
    """Read-only validation of current durable laboratory context."""

    if type(plan) is not LaboratoryReintegrationPlan:

        raise ValueError(
            "Expected laboratory reintegration plan."
        )

    if type(authorization) is not LaboratoryReintegrationAuthorization:

        raise ValueError(
            "Expected laboratory authorization."
        )

    if type(remediation_adapter) is not SimulatedRemediationAdapter:

        raise ValueError(
            "Expected simulated remediation adapter."
        )

    plan = replace(plan)
    authorization = replace(authorization)

    policy = arguments["policy"]
    record = arguments["record"]

    remediation_plan = arguments["remediation_plan"]
    observation = arguments["remediation_observation"]

    now = arguments["assessment_time"]

    _timestamp(now)

    validate_durable_complete_laboratory_run(
        store,
        connection,
        arguments["submissions"],
        arguments["assessment"],
        registry=arguments["verification_registry"],
        policy=policy.assessment_policy,
        record=record,
        context=arguments["context"],
        remediation_plan=remediation_plan,
        remediation_observation=observation,
        lifecycle_sequence=arguments["lifecycle_sequence"],
        assessment_time=now,
    )

    target = _read_component_snapshot(
        connection,
        record.component_id,
    )

    partner = _read_component_snapshot(
        connection,
        record.active_component_id,
    )

    if (
        target != plan.target
        or partner != plan.active_partner
        or target != arguments["target"]
        or partner != arguments["active_partner"]
    ):

        raise PermissionError(
            "Durable component snapshot mismatch."
        )

    evidence_before = _validate_current_evidence(
        repository,
        remediation_plan,
    )

    remediation_receipt = remediation_adapter.get_receipt(
        remediation_plan.plan_id
    )

    if remediation_receipt is None:

        raise PermissionError(
            "Current remediation receipt is unavailable."
        )

    observed_inventory = remediation_adapter.snapshot()

    recomputed = validate_simulated_remediation_result(
        remediation_plan,
        remediation_receipt,
        expected_before=remediation_before,
        observed_after=observed_inventory,
        observer_id=observation.observer_id,
        assessment_time=observation.observed_at,
    )

    if recomputed != observation:

        raise PermissionError(
            "Current remediation observation mismatch."
        )

    validated = authenticate_reintegration_authorization(
        authorization,
        plan,
        **arguments,
    )

    # Recheck independently held evidence and adapter state.
    # This detects changes between observations but does not
    # establish a cross-system atomic transaction.

    if evidence_before != _validate_current_evidence(
        repository,
        remediation_plan,
    ):

        raise PermissionError(
            "Forensic evidence changed during validation."
        )

    if (
        remediation_adapter.snapshot()
        != observed_inventory
        or remediation_adapter.get_receipt(
            remediation_plan.plan_id
        ) != remediation_receipt
    ):

        raise PermissionError(
            "Remediation state changed during validation."
        )

    return validated


def validate_simulated_reintegration_receipt(
    plan,
    authorization,
    receipt,
    *,
    expected_before,
    observed_after,
    assessment_time,
):
    """Recompute the permitted synthetic resource transition."""

    if type(plan) is not LaboratoryReintegrationPlan:

        raise ValueError(
            "Expected laboratory reintegration plan."
        )

    if type(authorization) is not LaboratoryReintegrationAuthorization:

        raise ValueError(
            "Expected laboratory authorization."
        )

    if type(receipt) is not LaboratoryReintegrationReceipt:

        raise ValueError(
            "Expected laboratory reintegration receipt."
        )

    plan = replace(plan)
    authorization = replace(authorization)
    receipt = replace(receipt)

    _timestamp(assessment_time)

    if (
        receipt.plan_id != plan.plan_id
        or receipt.authorization_id
        != authorization.authorization_id
        or authorization.plan_id != plan.plan_id
        or receipt.remediation_id != plan.remediation_id
        or receipt.resource_id != plan.target_resource_id
        or receipt.previous_generation
        != plan.target.component_generation
        or receipt.resulting_generation
        != plan.proposed_target_generation
    ):

        raise PermissionError(
            "Reintegration receipt identity mismatch."
        )

    if not (
        plan.prepared_at
        <= authorization.signed_at
        <= receipt.executed_at
        <= assessment_time
        < authorization.expires_at
        <= plan.expires_at
    ):

        raise PermissionError(
            "Reintegration receipt chronology mismatch."
        )

    before = _inventory(expected_before)
    after = _inventory(observed_after)

    if before.keys() != after.keys():

        raise PermissionError(
            "Reintegration resource inventory changed."
        )

    if not {
        plan.target_resource_id,
        plan.active_resource_id,
    } <= before.keys():

        raise PermissionError(
            "Required reintegration resources are missing."
        )

    target = before[plan.target_resource_id]
    partner = before[plan.active_resource_id]

    if (
        target.component != plan.target
        or partner.component != plan.active_partner
        or target.configuration_digest
        != plan.configuration_digest
    ):

        raise PermissionError(
            "Reintegration receipt baseline mismatch."
        )

    restored = replace(
        target,
        component=replace(
            plan.target,
            status=ComponentStatus.HEALTHY,
            role=ComponentRole.STANDBY,
            config_verified=True,
            component_generation=(
                plan.proposed_target_generation
            ),
        ),
    )

    if after[plan.target_resource_id] != restored:

        raise PermissionError(
            "Unexpected simulated target restoration."
        )

    for identity in before:

        if identity == plan.target_resource_id:
            continue

        if before[identity] != after[identity]:

            raise PermissionError(
                "Non-target resource mutation detected."
            )

    if (
        receipt.before_inventory_digest
        != inventory_digest(expected_before)
        or receipt.after_inventory_digest
        != inventory_digest(observed_after)
    ):

        raise PermissionError(
            "Reintegration receipt inventory digest mismatch."
        )

    return receipt


def validate_durable_reintegration_result(
    store,
    connection,
    plan,
    authorization,
    receipt,
    *,
    adapter,
    expected_before,
    repository,
    remediation_adapter,
    remediation_before,
    **arguments,
):
    """Validate a current laboratory receipt without restoring trust."""

    if type(adapter) is not SimulatedReintegrationAdapter:

        raise ValueError(
            "Expected simulated reintegration adapter."
        )

    validated = validate_current_reintegration_context(
        store,
        connection,
        plan,
        authorization,
        repository=repository,
        remediation_adapter=remediation_adapter,
        remediation_before=remediation_before,
        **arguments,
    )

    current_receipt = adapter.get_receipt(plan.plan_id)

    if current_receipt is None or current_receipt != receipt:

        raise PermissionError(
            "Current reintegration receipt is unavailable or changed."
        )

    after = adapter.snapshot()

    required = (
        arguments["policy"].protected_resource_ids
        | {
            plan.target_resource_id,
            plan.active_resource_id,
        }
    )

    if not required <= _inventory(expected_before).keys():

        raise PermissionError(
            "Protected reintegration inventory is incomplete."
        )

    result = validate_simulated_reintegration_receipt(
        plan,
        validated,
        receipt,
        expected_before=expected_before,
        observed_after=after,
        assessment_time=arguments["assessment_time"],
    )

    validate_current_reintegration_context(
        store,
        connection,
        plan,
        validated,
        repository=repository,
        remediation_adapter=remediation_adapter,
        remediation_before=remediation_before,
        **arguments,
    )

    if (
        adapter.get_receipt(plan.plan_id) != current_receipt
        or adapter.snapshot() != after
    ):

        raise PermissionError(
            "Reintegration state changed during validation."
        )

    return result


def reconcile_uncertain_reintegration(
    store,
    connection,
    *,
    record,
    lifecycle_sequence,
    actor_id,
    reason,
):
    """Record uncertainty without clearing fencing or ownership.

    Caller authentication, authorization, transaction ownership,
    commit and rollback remain external responsibilities.
    """

    _identifier(actor_id, "actor_id")

    if (
        type(reason) is not str
        or not reason.strip()
        or "\x00" in reason
        or len(reason) > 2048
    ):

        raise ValueError(
            "Invalid reintegration uncertainty reason."
        )

    reason.encode("utf-8")

    current, _ = _current_durable_record(
        store,
        connection,
        record,
        lifecycle_sequence,
    )

    if current.state not in (
        RemediationState.VERIFYING,
        RemediationState.AWAITING_APPROVAL,
        RemediationState.REINTEGRATING,
        RemediationState.REQUIRES_RECONCILIATION,
    ):

        raise PermissionError(
            "State outside reintegration reconciliation scope."
        )

    return store._persist_remediation_reconciliation(
        connection,
        expected_record=current,
        expected_sequence=lifecycle_sequence,
        actor_id=actor_id,
        reason="Reintegration uncertainty: " + reason,
    )
