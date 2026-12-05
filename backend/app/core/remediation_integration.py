"""Laboratory remediation result validation for VYURAX ACRR.

Durable operation ownership and current component baselines are
validated separately from simulation receipts and observations.

This module does not authorize operational remediation, restore
component trust, release operation claims, execute host commands,
or persist a successful operational lifecycle transition.

Actor authentication, trusted policy provisioning, authoritative
evidence checkpoints and actual quarantine remain external
requirements.
"""

import hashlib
import json
import sqlite3

from dataclasses import dataclass, replace
from datetime import datetime, timezone

from backend.app.core.event_store import EventStore

from backend.app.core.operation_ownership import (
    require_operation_claims,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
)

from backend.app.core.remediation_execution import (
    RemediationPlan,
    RemediationExecutionReceipt,
    SimulatedConfigurationState,
    SimulatedRemediationAdapter,
    validate_remediation_plan,
    validate_remediation_receipt,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)


def _identifier(value, name):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
        or len(value) > 256
    ):
        raise ValueError(
            f"Invalid canonical identifier: {name}."
        )

    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"Invalid UTF-8 identifier: {name}."
        ) from exc

    return value


def _digest(value, name):

    if (
        type(value) is not str
        or len(value) != 64
        or any(
            char not in "0123456789abcdef"
            for char in value
        )
    ):
        raise ValueError(
            f"Invalid SHA-256 digest: {name}."
        )

    return value


def _timestamp(value):

    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError(
            "Exact UTC datetime required."
        )

    return value.isoformat(
        timespec="microseconds"
    )


def _hash(domain, payload):

    return hashlib.sha256(
        domain
        + json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


def _transaction(store, connection):

    if type(store) is not EventStore:
        raise ValueError(
            "Expected EventStore."
        )

    if not isinstance(
        connection,
        sqlite3.Connection,
    ):
        raise ValueError(
            "Expected SQLite connection."
        )

    if not connection.in_transaction:
        raise RuntimeError(
            "Active caller transaction required."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Foreign-key enforcement required."
        )


def _sequence(value):

    if (
        type(value) is not int
        or not 1 <= value <= (1 << 63) - 1
    ):
        raise ValueError(
            "Invalid lifecycle sequence."
        )


def _current_record(
    store,
    connection,
    record,
    lifecycle_sequence,
):

    _transaction(store, connection)

    if type(record) is not RemediationRecord:
        raise ValueError(
            "Expected remediation record."
        )

    record = replace(record)

    _sequence(lifecycle_sequence)

    current, history = (
        store._read_validated_remediation(
            connection,
            record.remediation_id,
        )
    )

    if (
        current != record
        or len(history) != lifecycle_sequence
    ):
        raise PermissionError(
            "Stale durable remediation snapshot."
        )

    require_operation_claims(
        connection,
        "ACRR",
        current.remediation_id,
    )

    return current, history


@dataclass(frozen=True, slots=True)
class SimulatedRemediationObservation:

    plan_id: str
    receipt_id: str
    remediation_id: str
    resource_id: str

    executor_id: str
    observer_id: str

    before_digest: str
    after_digest: str

    before_inventory_digest: str
    after_inventory_digest: str

    observed_at: datetime

    mode: IsolationMode

    def __post_init__(self):

        for field in (
            "plan_id",
            "receipt_id",
            "before_digest",
            "after_digest",
            "before_inventory_digest",
            "after_inventory_digest",
        ):

            _digest(getattr(self, field), field)

        for field in (
            "remediation_id",
            "resource_id",
            "executor_id",
            "observer_id",
        ):

            _identifier(getattr(self, field), field)

        if self.executor_id == self.observer_id:
            raise PermissionError(
                "Executor and observer must differ."
            )

        if self.before_digest == self.after_digest:
            raise ValueError(
                "Observation does not describe restoration."
            )

        if (
            self.before_inventory_digest
            == self.after_inventory_digest
        ):
            raise ValueError(
                "Observation inventory did not change."
            )

        _timestamp(self.observed_at)

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational observations unsupported."
            )

    @property
    def observation_id(self):

        return _hash(
            b"VYURAX:REMEDIATION:OBSERVATION:V1\x00",
            {
                "plan_id": self.plan_id,
                "receipt_id": self.receipt_id,
                "remediation_id": self.remediation_id,
                "resource_id": self.resource_id,
                "executor_id": self.executor_id,
                "observer_id": self.observer_id,
                "before_digest": self.before_digest,
                "after_digest": self.after_digest,
                "before_inventory_digest": (
                    self.before_inventory_digest
                ),
                "after_inventory_digest": (
                    self.after_inventory_digest
                ),
                "observed_at": _timestamp(
                    self.observed_at
                ),
                "mode": self.mode.value,
            },
        )


def _inventory(states):

    if type(states) is not tuple or not states:
        raise ValueError(
            "Immutable observation inventory required."
        )

    result = {}

    for state in states:

        if type(state) is not SimulatedConfigurationState:
            raise ValueError(
                "Invalid configuration observation."
            )

        state = replace(state)

        if state.resource_id in result:
            raise ValueError(
                "Duplicate resource observation."
            )

        result[state.resource_id] = state

    return result


def _inventory_digest(inventory):

    return _hash(
        b"VYURAX:REMEDIATION:INVENTORY:V1\x00",
        [
            {
                "resource_id": key,
                "configuration_digest": (
                    inventory[key].configuration_digest
                ),
                "applied_plan_id": (
                    inventory[key].applied_plan_id
                ),
            }
            for key in sorted(inventory)
        ],
    )


def validate_simulated_remediation_result(
    plan,
    receipt,
    *,
    expected_before,
    observed_after,
    observer_id,
    assessment_time,
):
    """Compare supplied before/after laboratory observations.

    The caller must authenticate actor identities and establish
    authoritative observation provenance independently.
    """

    if type(plan) is not RemediationPlan:
        raise ValueError(
            "Expected remediation plan."
        )

    plan = replace(plan)

    receipt = validate_remediation_receipt(
        receipt,
        plan,
    )

    _identifier(observer_id, "observer_id")
    _timestamp(assessment_time)

    if observer_id == receipt.executor_id:
        raise PermissionError(
            "Executor and observer must differ."
        )

    if assessment_time < receipt.executed_at:
        raise PermissionError(
            "Observation predates execution."
        )

    before = _inventory(expected_before)
    after = _inventory(observed_after)

    if before.keys() != after.keys():
        raise PermissionError(
            "Observed resource inventory changed."
        )

    target = plan.target.resource_id

    required = (
        plan.protected_resource_ids | {target}
    )

    if not required <= before.keys():
        raise PermissionError(
            "Required resource observations missing."
        )

    if (
        before[target].configuration_digest
        != plan.original_configuration_digest
        or before[target].applied_plan_id is not None
    ):
        raise PermissionError(
            "Invalid pre-remediation target baseline."
        )

    if (
        after[target].configuration_digest
        != plan.approved_configuration_digest
        or after[target].applied_plan_id != plan.plan_id
    ):
        raise PermissionError(
            "Observed remediation result mismatch."
        )

    for key in before:

        if key != target and before[key] != after[key]:

            raise PermissionError(
                "Non-target configuration changed."
            )

    for key in plan.protected_resource_ids:

        if (
            before[key].applied_plan_id is not None
            or after[key].applied_plan_id is not None
        ):
            raise PermissionError(
                "Protected resource remediation detected."
            )

    return SimulatedRemediationObservation(
        plan_id=plan.plan_id,
        receipt_id=receipt.receipt_id,
        remediation_id=plan.remediation_id,
        resource_id=target,
        executor_id=receipt.executor_id,
        observer_id=observer_id,
        before_digest=receipt.before_digest,
        after_digest=receipt.after_digest,
        before_inventory_digest=(
            _inventory_digest(before)
        ),
        after_inventory_digest=(
            _inventory_digest(after)
        ),
        observed_at=assessment_time,
        mode=IsolationMode.SIMULATION,
    )


def validate_durable_remediation_context(
    store,
    connection,
    *,
    record,
    context,
    policy,
    evidence_policy,
    repository,
    plan,
    lifecycle_sequence,
):
    """Validate current ownership and supplied evidence binding.

    Caller owns BEGIN IMMEDIATE and must establish that the
    connection belongs to the intended EventStore database.

    A laboratory lifecycle record is not proof of actual
    quarantine or operational evidence preservation.
    """

    current, history = _current_record(
        store,
        connection,
        record,
        lifecycle_sequence,
    )

    if (
        current.state
        is not RemediationState.EVIDENCE_PRESERVED
        or lifecycle_sequence != 3
    ):
        raise PermissionError(
            "Initial EVIDENCE_PRESERVED interval required."
        )

    if type(context) is not TrustGenerationContext:
        raise ValueError(
            "Expected generation context."
        )

    context = replace(context)

    validate_remediation_generation(
        current,
        context,
    )

    require_operational_generation_capacity(
        context
    )

    store._validate_acrr_preparation_baseline(
        connection,
        current,
        context,
    )

    validated = validate_remediation_plan(
        plan,
        policy,
        evidence_policy,
        repository,
        current,
        context,
        lifecycle_sequence=lifecycle_sequence,
    )

    # Require preservation to have occurred within the
    # historical quarantine interval, not merely after
    # initial remediation preparation.

    if (
        history[1]["new_state"]
        != RemediationState.QUARANTINED.value
        or history[2]["new_state"]
        != RemediationState.EVIDENCE_PRESERVED.value
    ):
        raise PermissionError(
            "Unexpected remediation lifecycle history."
        )

    quarantined_at = datetime.fromisoformat(
        history[1]["created_at"]
    )

    for checkpoint in validated.evidence_checkpoints:

        evidence = repository.read(
            checkpoint.artifact_id,
            expected_head=checkpoint.custody_head,
        )

        if (
            evidence is None
            or evidence.artifact.collected_at
            < quarantined_at
            or evidence.custody[0].occurred_at
            > current.updated_at
        ):
            raise PermissionError(
                "Evidence outside durable preservation interval."
            )

    return validated


def observe_current_simulated_remediation(
    store,
    connection,
    *,
    adapter,
    receipt,
    expected_before,
    observer_id,
    record,
    context,
    policy,
    evidence_policy,
    repository,
    plan,
    lifecycle_sequence,
):
    """Observe current simulation state with durable revalidation."""

    if type(adapter) is not SimulatedRemediationAdapter:
        raise ValueError(
            "Expected simulation-only remediation adapter."
        )

    binding = {
        "record": record,
        "context": context,
        "policy": policy,
        "evidence_policy": evidence_policy,
        "repository": repository,
        "plan": plan,
        "lifecycle_sequence": lifecycle_sequence,
    }

    plan = validate_durable_remediation_context(
        store,
        connection,
        **binding,
    )

    receipt = validate_remediation_receipt(
        receipt,
        plan,
    )

    if adapter.get_receipt(plan.plan_id) != receipt:
        raise PermissionError(
            "Current remediation receipt unavailable or mismatched."
        )

    snapshot = adapter.snapshot()

    observation = validate_simulated_remediation_result(
        plan,
        receipt,
        expected_before=expected_before,
        observed_after=snapshot,
        observer_id=observer_id,
        assessment_time=datetime.now(timezone.utc),
    )

    validate_durable_remediation_context(
        store,
        connection,
        **binding,
    )

    if (
        adapter.get_receipt(plan.plan_id) != receipt
        or adapter.snapshot() != snapshot
    ):
        raise PermissionError(
            "Simulation state changed during observation."
        )

    return observation


def authorize_operational_remediation_result(
    observation,
):
    """Simulation must never authorize operational progression."""

    if type(observation) is not SimulatedRemediationObservation:
        raise ValueError(
            "Expected simulated remediation observation."
        )

    replace(observation)

    raise PermissionError(
        "Simulation cannot authorize operational remediation progression."
    )


def reconcile_uncertain_remediation(
    store,
    connection,
    *,
    record,
    lifecycle_sequence,
    actor_id,
    reason,
):
    """Persist uncertainty without releasing ownership.

    The caller must authenticate and authorize the actor.
    Commit and rollback remain the caller's responsibility.

    No successful execution or operational trust is asserted.
    """

    _identifier(actor_id, "actor_id")

    if (
        type(reason) is not str
        or not reason.strip()
        or "\x00" in reason
        or len(reason) > 2048
    ):
        raise ValueError(
            "Invalid remediation uncertainty reason."
        )

    reason.encode("utf-8")

    current, history = _current_record(
        store,
        connection,
        record,
        lifecycle_sequence,
    )

    if current.state not in (
        RemediationState.EVIDENCE_PRESERVED,
        RemediationState.REMEDIATING,
        RemediationState.REQUIRES_RECONCILIATION,
    ):
        raise PermissionError(
            "State outside remediation reconciliation scope."
        )

    return store._persist_remediation_reconciliation(
        connection,
        expected_record=current,
        expected_sequence=lifecycle_sequence,
        actor_id=actor_id,
        reason="Remediation uncertainty: " + reason,
    )
