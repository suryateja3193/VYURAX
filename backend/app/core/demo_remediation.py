"""Synthetic configuration recovery for isolated demonstrations.

Laboratory snapshots are not operational lifecycle records.
No operational remediation progression or trust restoration
is permitted by this module.
"""

from contextlib import closing
from backend.app.core.demo_journal import emit
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from hashlib import sha256
import json

from backend.app.demo_runtime import DemonstrationRuntime

from backend.app.core.demo_acrr import (
    execute_laboratory_quarantine,
)

from backend.app.core.component_manager import (
    ComponentStatus,
)

from backend.app.models.acrr_models import (
    RemediationState,
)

from backend.app.core.forensic_evidence import (
    EvidenceCategory,
    ForensicEvidencePolicy,
    LaboratoryEvidenceRepository,
    authorize_operational_evidence_preservation,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
)

from backend.app.core.quarantine_integration import (
    observe_current_simulated_quarantine,
)

from backend.app.core.remediation_execution import (
    EvidenceCheckpoint,
    RemediationAction,
    RemediationPolicy,
    SimulatedConfigurationState,
    SimulatedRemediationAdapter,
    build_remediation_plan,
    authorize_operational_remediation,
)

from backend.app.core.remediation_integration import (
    validate_simulated_remediation_result,
    authorize_operational_remediation_result,
)


@dataclass(frozen=True, slots=True)
class LaboratoryRemediationResult:
    scenario_id: str
    recovery_id: str
    remediation_id: str
    component_id: str
    formation: str
    containment_observation_id: str
    evidence_ids: tuple[str, ...]
    evidence_custody_heads: tuple[str, ...]
    original_configuration_digest: str
    restored_configuration_digest: str
    remediation_plan_id: str
    remediation_receipt_id: str
    remediation_observation_id: str
    durable_remediation_state: str
    component_status: str
    laboratory_state: str = "REMEDIATION_VALIDATED"
    classification: str = "SYNTHETIC_LABORATORY"
    operational_authorization: bool = False
    trust_restored: bool = False


def _require_denial(function, value):
    try:
        function(value)
    except PermissionError:
        return

    raise RuntimeError(
        "Laboratory artifact obtained operational authority."
    )


def execute_laboratory_remediation(
    demonstration,
    recovery,
    *,
    _retain_context=False,
):
    """Execute containment, preserve evidence and restore
    an approved synthetic configuration.

    The operational remediation journal remains PREPARED.
    """

    if type(demonstration) is not DemonstrationRuntime:
        raise TypeError(
            "Explicit demonstration runtime required."
        )

    if demonstration.classification != (
        "SYNTHETIC_LABORATORY"
    ):
        raise PermissionError(
            "Invalid laboratory classification."
        )

    containment, execution = (
        execute_laboratory_quarantine(
            demonstration,
            recovery,
            _retain_context=True,
        )
    )

    runtime = demonstration.runtime
    manager = runtime.component_manager
    store = runtime.event_store

    durable_record = execution["record"]
    context = execution["context"]
    isolation_policy = execution["policy"]
    isolation_plan = execution["plan"]

    target = isolation_plan.target
    partner = isolation_plan.active_partner

    affected_before = manager.get_component_snapshot(
        durable_record.component_id
    )

    partner_before = manager.get_component_snapshot(
        durable_record.active_component_id
    )

    if (
        affected_before.status is not ComponentStatus.FENCED
        or affected_before.config_verified
    ):
        raise PermissionError(
            "Fenced component required."
        )

    # Verify the actual retained quarantine observation
    # before permitting simulated evidence collection.

    with closing(store._connect()) as connection:
        connection.execute("BEGIN IMMEDIATE")

        observation = observe_current_simulated_quarantine(
            store,
            connection,
            adapter=execution["adapter"],
            receipt=execution["receipt"],
            expected_before=execution["before"],
            execution_actor_id="demo-quarantine-executor",
            observer_id="demo-quarantine-observer",
            record=durable_record,
            context=context,
            policy=isolation_policy,
            plan=isolation_plan,
            lifecycle_sequence=1,
        )

        connection.commit()

    if observation.observation_id != (
        containment.observation_id
    ):
        # Re-observation timestamps may differ. Validate
        # the identity and inventory rather than assume
        # that independent observations have equal IDs.
        if (
            observation.plan_id
                != execution["observation"].plan_id
            or observation.receipt_id
                != execution["observation"].receipt_id
            or observation.inventory_digest
                != execution["observation"].inventory_digest
        ):
            raise PermissionError(
                "Containment evidence changed."
            )

    evidence_directory = (
        demonstration.session_root / "laboratory-evidence"
    )

    evidence_directory.mkdir(
        mode=0o700,
        exist_ok=False,
    )

    evidence_policy = ForensicEvidencePolicy(
        deployment_id=isolation_policy.deployment_id,
        policy_version=durable_record.policy_version,
        source_ids=frozenset({
            "demo-synthetic-source",
        }),
        collector_ids=frozenset({
            "demo-evidence-collector",
        }),
        custodian_ids=frozenset({
            "demo-evidence-custodian",
        }),
        allowed_categories=frozenset({
            EvidenceCategory.CONFIGURATION_SNAPSHOT,
            EvidenceCategory.SECURITY_EVENT_SAMPLE,
        }),
    )

    repository = LaboratoryEvidenceRepository(
        evidence_directory
        / "laboratory-forensic-evidence.sqlite3",
        evidence_policy,
        create=True,
    )

    # These detached snapshots belong only to the
    # simulation policy and adapter. They are never
    # written into the operational remediation journal.

    quarantined_snapshot = replace(
        durable_record,
        state=RemediationState.QUARANTINED,
        updated_at=datetime.now(timezone.utc),
    )

    configuration_content = json.dumps(
        {
            "classification": "SYNTHETIC_LABORATORY",
            "component_id": durable_record.component_id,
            "generation": durable_record.component_generation,
            "configuration": "synthetic-compromised",
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    security_content = json.dumps(
        {
            "classification": "SYNTHETIC_LABORATORY",
            "recovery_id": durable_record.recovery_id,
            "containment_receipt": containment.receipt_id,
            "containment_inventory": observation.inventory_digest,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    preserved = []

    for category, content in (
        (
            EvidenceCategory.CONFIGURATION_SNAPSHOT,
            configuration_content,
        ),
        (
            EvidenceCategory.SECURITY_EVENT_SAMPLE,
            security_content,
        ),
    ):
        item = repository.preserve(
            quarantined_snapshot,
            context,
            source_id="demo-synthetic-source",
            collector_id="demo-evidence-collector",
            custodian_id="demo-evidence-custodian",
            category=category,
            content=content,
            collected_at=datetime.now(timezone.utc),
        )

        readback = repository.read(
            item.artifact.artifact_id,
            expected_head=item.custody_head,
        )

        if readback != item:
            raise RuntimeError(
                "Preserved laboratory evidence mismatch."
            )

        _require_denial(
            authorize_operational_evidence_preservation,
            item,
        )

        preserved.append(item)

    emit("FORENSIC_EVIDENCE_PRESERVED", {
        "artifact_ids": [
            item.artifact.artifact_id for item in preserved
        ],
    })

    laboratory_record = replace(
        quarantined_snapshot,
        state=RemediationState.EVIDENCE_PRESERVED,
        updated_at=datetime.now(timezone.utc),
    )

    approved_digest = sha256(
        b"VYURAX-SYNTHETIC-APPROVED-CONFIGURATION"
    ).hexdigest()

    policy = RemediationPolicy(
        deployment_id=isolation_policy.deployment_id,
        policy_version=durable_record.policy_version,
        target=target,
        active_partner=partner,
        protected_resource_ids=(
            isolation_policy.protected_resource_ids
        ),
        executor_ids=frozenset({
            "demo-remediation-executor",
        }),
        evidence_policy_digest=(
            evidence_policy.policy_digest
        ),
        approved_configuration_digest=approved_digest,
    )

    checkpoints = tuple(
        EvidenceCheckpoint(
            artifact_id=item.artifact.artifact_id,
            custody_head=item.custody_head,
        )
        for item in preserved
    )

    original_digest = (
        preserved[0].artifact.content_digest
    )

    states = (
        SimulatedConfigurationState(
            target.resource_id,
            original_digest,
        ),
        *(
            SimulatedConfigurationState(
                resource_id,
                sha256(
                    (
                        "VYURAX-PROTECTED-SYNTHETIC:"
                        + resource_id
                    ).encode("utf-8")
                ).hexdigest(),
            )
            for resource_id in sorted(
                policy.protected_resource_ids
            )
        ),
    )

    adapter = SimulatedRemediationAdapter(
        policy,
        states,
    )

    binding = {
        "policy": policy,
        "evidence_policy": evidence_policy,
        "repository": repository,
        "record": laboratory_record,
        "context": context,
        "lifecycle_sequence": 3,
    }

    plan = build_remediation_plan(
        **binding,
        checkpoints=checkpoints,
        executor_id="demo-remediation-executor",
        requested_resource_id=target.resource_id,
        requested_action=(
            RemediationAction
            .RESTORE_APPROVED_CONFIGURATION
        ),
        requested_mode=IsolationMode.SIMULATION,
    )

    before = adapter.snapshot()

    receipt = adapter.execute(
        plan,
        **binding,
    )

    after = adapter.snapshot()

    observation = validate_simulated_remediation_result(
        plan,
        receipt,
        expected_before=before,
        observed_after=after,
        observer_id="demo-remediation-observer",
        assessment_time=datetime.now(timezone.utc),
    )

    if (
        adapter.get_receipt(plan.plan_id) != receipt
        or observation.before_digest != original_digest
        or observation.after_digest != approved_digest
    ):
        raise RuntimeError(
            "Simulated configuration recovery mismatch."
        )

    _require_denial(
        authorize_operational_remediation,
        receipt,
    )

    _require_denial(
        authorize_operational_remediation_result,
        observation,
    )

    durable_after = store.get_remediation_record(
        durable_record.remediation_id
    )

    if (
        durable_after != durable_record
        or durable_after.state
            is not RemediationState.PREPARED
        or store.get_operation_restrictions(
            durable_record.component_id
        ) != {durable_record.component_id}
        or manager.get_component_snapshot(
            durable_record.component_id
        ) != affected_before
        or manager.get_component_snapshot(
            durable_record.active_component_id
        ) != partner_before
    ):
        raise RuntimeError(
            "Laboratory remediation violated durable restrictions."
        )

    result = LaboratoryRemediationResult(
        scenario_id=recovery.scenario_id,
        recovery_id=recovery.recovery_id,
        remediation_id=durable_record.remediation_id,
        component_id=durable_record.component_id,
        formation=durable_record.formation,
        containment_observation_id=(
            containment.observation_id
        ),
        evidence_ids=tuple(
            item.artifact.artifact_id
            for item in preserved
        ),
        evidence_custody_heads=tuple(
            item.custody_head
            for item in preserved
        ),
        original_configuration_digest=original_digest,
        restored_configuration_digest=approved_digest,
        remediation_plan_id=plan.plan_id,
        remediation_receipt_id=receipt.receipt_id,
        remediation_observation_id=observation.observation_id,
        durable_remediation_state=durable_after.state.value,
        component_status=affected_before.status.value,
    )


    emit("REMEDIATION_VALIDATED", {
        "receipt_id": result.remediation_receipt_id,
        "observation_id": result.remediation_observation_id,
        "restored_configuration_digest":
            result.restored_configuration_digest,
    })

    if _retain_context:
        return result, {
            "demonstration": demonstration,
            "recovery": recovery,
            "durable_record": durable_record,
            "laboratory_record": laboratory_record,
            "context": context,
            "policy": policy,
            "evidence_policy": evidence_policy,
            "repository": repository,
            "checkpoints": checkpoints,
            "plan": plan,
            "adapter": adapter,
            "receipt": receipt,
            "observation": observation,
            "before": before,
            "after": after,
            "containment": containment,
            "containment_execution": execution,
        }

    return result
