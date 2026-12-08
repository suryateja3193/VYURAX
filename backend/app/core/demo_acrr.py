"""Simulation-only ACRR preparation and containment.

No operational remediation transition or restoration
of component trust is authorized by this module.
"""

from contextlib import closing
from backend.app.core.demo_journal import emit
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4

from backend.app.demo_runtime import DemonstrationRuntime

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
)

from backend.app.core.trust_generation import (
    build_trust_generation_context,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
    QuarantinePolicy,
    QuarantineResourceBinding,
    REQUIRED_RESTRICTIONS,
    build_quarantine_plan,
)

from backend.app.core.quarantine_execution import (
    SimulatedIsolationAdapter,
)

from backend.app.core.quarantine_integration import (
    validate_durable_quarantine_context,
    observe_current_simulated_quarantine,
    authorize_operational_quarantine,
)


@dataclass(frozen=True, slots=True)
class LaboratoryContainmentResult:
    scenario_id: str
    remediation_id: str
    recovery_id: str
    component_id: str
    formation: str
    layer_id: int
    receipt_id: str
    observation_id: str
    restrictions: tuple[str, ...]
    observed_at: str
    durable_remediation_state: str
    component_status: str
    laboratory_state: str = "CONTAINMENT_VALIDATED"
    classification: str = "SYNTHETIC_LABORATORY"
    operational_authorization: bool = False
    trust_restored: bool = False


def execute_laboratory_quarantine(
    demonstration,
    recovery,
    *,
    _retain_context=False,
):
    """Prepare and validate containment on simulated resources."""

    from backend.app.core.demo_service import (
        AutomatedRecoveryResult,
    )

    if type(demonstration) is not DemonstrationRuntime:
        raise TypeError(
            "Explicit demonstration runtime required."
        )

    if type(recovery) is not AutomatedRecoveryResult:
        raise TypeError(
            "Actual demonstration recovery result required."
        )

    if (
        demonstration.classification
            != "SYNTHETIC_LABORATORY"
        or recovery.classification
            != "SYNTHETIC_LABORATORY"
        or recovery.operational_authorization
        or recovery.trust_restored
        or recovery.outcome != "FAILOVER_COMPLETED"
        or recovery.layer_id != 1
        or recovery.recovery_id is None
    ):
        raise PermissionError(
            "Eligible laboratory failover required."
        )

    database = demonstration.database_path

    if (
        database.parent != demonstration.session_root
        or database.name != "demo.sqlite3"
        or database.resolve() != database
        or not database.is_file()
        or database.stat().st_nlink != 1
    ):
        raise PermissionError(
            "Invalid demonstration database boundary."
        )

    runtime = demonstration.runtime
    store = runtime.event_store
    manager = runtime.component_manager

    durable = store.get_recovery_record(
        recovery.recovery_id
    )

    if (
        durable is None
        or durable["state"] != "COMPLETED"
        or durable["formation"] != recovery.formation
        or durable["layer_id"] != 1
        or durable["active_component_id"]
            != recovery.affected_component_id
        or durable["standby_component_id"]
            != recovery.replacement_component_id
    ):
        raise PermissionError(
            "Durable recovery binding mismatch."
        )

    target = manager.get_component_snapshot(
        recovery.affected_component_id
    )

    partner = manager.get_component_snapshot(
        recovery.replacement_component_id
    )

    if (
        target.status is not ComponentStatus.FENCED
        or target.role is not ComponentRole.STANDBY
        or target.config_verified
        or target.standby_for != partner.component_id
        or partner.status is not ComponentStatus.HEALTHY
        or partner.role is not ComponentRole.ACTIVE
        or not partner.config_verified
    ):
        raise PermissionError(
            "Invalid post-failover component pair."
        )

    if store.get_operation_restrictions(
        target.component_id
    ):
        raise PermissionError(
            "Existing operation restriction."
        )

    policy_version = "demo-laboratory-v1"

    configuration_digest = sha256(
        b"VYURAX-SYNTHETIC-APPROVED-CONFIGURATION"
    ).hexdigest()

    revision = store.initialize_strategy_revision(
        recovery.formation,
        1,
    )

    revision = store.advance_strategy_revision(
        recovery.formation,
        1,
        expected_generation=revision[
            "strategy_generation"
        ],
        active_strategy_id="demo-laboratory-strategy",
        configuration_digest=configuration_digest,
    )

    context = build_trust_generation_context(
        target,
        partner,
        revision,
        policy_version=policy_version,
    )

    now = datetime.now(timezone.utc)

    record = RemediationRecord(
        remediation_id=uuid4().hex,
        recovery_id=recovery.recovery_id,
        component_id=context.component_id,
        active_component_id=context.active_component_id,
        formation=context.formation,
        layer_id=context.layer_id,
        function=context.function,
        state=RemediationState.PREPARED,
        component_generation=context.component_generation,
        active_component_generation=(
            context.active_component_generation
        ),
        strategy_generation=context.strategy_generation,
        policy_version=context.policy_version,
        reason="Synthetic laboratory demonstration",
        created_at=now,
        updated_at=now,
    )

    deployment_id = (
        "demo-" + recovery.scenario_id
    )

    def binding(component, resource_id):
        return QuarantineResourceBinding(
            deployment_id=deployment_id,
            component_id=component.component_id,
            resource_id=resource_id,
            formation=component.formation.value,
            layer_id=component.layer_id,
            function=component.function,
            component_generation=(
                component.component_generation
            ),
            mode=IsolationMode.SIMULATION,
        )

    target_binding = binding(
        target,
        "synthetic-target",
    )

    partner_binding = binding(
        partner,
        "synthetic-active-partner",
    )

    policy = QuarantinePolicy(
        deployment_id=deployment_id,
        policy_version=policy_version,
        bindings=(
            target_binding,
            partner_binding,
        ),
        permitted_target_ids=frozenset({
            target.component_id,
        }),
        protected_resource_ids=frozenset({
            partner_binding.resource_id,
            "synthetic-management",
            "synthetic-host",
        }),
        restrictions=REQUIRED_RESTRICTIONS,
    )

    plan = build_quarantine_plan(
        policy,
        record,
        context,
        lifecycle_sequence=1,
        requested_resource_id=(
            target_binding.resource_id
        ),
        requested_mode=IsolationMode.SIMULATION,
    )

    adapter = SimulatedIsolationAdapter(
        deployment_id=deployment_id,
        bindings=policy.bindings,
        protected_resource_ids=(
            policy.protected_resource_ids
        ),
    )

    if store.create_remediation_record(
        record,
        context,
        actor_id="demo-laboratory-operator",
    ) is not True:
        raise RuntimeError(
            "Remediation preparation failed."
        )

    emit("ACRR_PREPARED", {
        "remediation_id": record.remediation_id,
    })

    before = adapter.snapshot()

    with closing(store._connect()) as connection:
        connection.execute("BEGIN IMMEDIATE")

        try:
            validated = validate_durable_quarantine_context(
                store,
                connection,
                record=record,
                context=context,
                policy=policy,
                plan=plan,
                lifecycle_sequence=1,
            )

            receipt = adapter.execute(
                validated,
                policy=policy,
                record=record,
                context=context,
                lifecycle_sequence=1,
            )

            observation = (
                observe_current_simulated_quarantine(
                    store,
                    connection,
                    adapter=adapter,
                    receipt=receipt,
                    expected_before=before,
                    execution_actor_id=(
                        "demo-quarantine-executor"
                    ),
                    observer_id=(
                        "demo-quarantine-observer"
                    ),
                    record=record,
                    context=context,
                    policy=policy,
                    plan=validated,
                    lifecycle_sequence=1,
                )
            )

            # Laboratory evidence must continue to be
            # explicitly rejected as operational authority.
            try:
                authorize_operational_quarantine(
                    observation
                )

            except PermissionError:
                pass

            else:
                raise RuntimeError(
                    "Operational authorization was not denied."
                )

            connection.commit()

        except BaseException:
            connection.rollback()
            raise

    persisted = store.get_remediation_record(
        record.remediation_id
    )

    if (
        persisted != record
        or persisted.state
            is not RemediationState.PREPARED
        or store.get_operation_restrictions(
            target.component_id
        ) != {target.component_id}
        or manager.get_component_snapshot(
            target.component_id
        ) != target
        or manager.get_component_snapshot(
            partner.component_id
        ) != partner
    ):
        raise RuntimeError(
            "Containment violated the durable boundary."
        )

    result = LaboratoryContainmentResult(
        scenario_id=recovery.scenario_id,
        remediation_id=record.remediation_id,
        recovery_id=recovery.recovery_id,
        component_id=target.component_id,
        formation=recovery.formation,
        layer_id=1,
        receipt_id=receipt.receipt_id,
        observation_id=observation.observation_id,
        restrictions=tuple(sorted(
            item.value
            for item in observation.restrictions
        )),
        observed_at=(
            observation.observed_at.isoformat()
        ),
        durable_remediation_state=(
            persisted.state.value
        ),
        component_status=target.status.value,
    )


    emit("CONTAINMENT_VALIDATED", {
        "receipt_id": result.receipt_id,
        "observation_id": result.observation_id,
        "component_id": result.component_id,
    })

    if _retain_context:
        return result, {
            "demonstration": demonstration,
            "recovery": recovery,
            "record": record,
            "context": context,
            "policy": policy,
            "plan": validated,
            "adapter": adapter,
            "receipt": receipt,
            "observation": observation,
            "before": before,
        }

    return result
