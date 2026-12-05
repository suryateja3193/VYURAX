"""Controlled quarantine integration for VYURAX ACRR.

Simulation observations are not operational isolation attestations.

The caller must establish administrative authority, resource
provenance, authenticated actor identity and authoritative policy.

No interface in this module executes host isolation, restores
component trust, releases operation claims, or advances a
simulation-only operation to operational QUARANTINED state.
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
    IsolationRestriction,
    QuarantinePlan,
    REQUIRED_RESTRICTIONS,
    validate_quarantine_plan,
)

from backend.app.core.quarantine_execution import (
    QuarantineExecutionReceipt,
    SimulatedIsolationAdapter,
    SimulatedResourceState,
    validate_execution_receipt,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)


OBSERVATION_DOMAIN = (
    b"VYURAX:ACRR:QUARANTINE:OBSERVATION:V1\x00"
)


def _identifier(value, name):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
    ):
        raise ValueError(
            f"Invalid canonical identifier: {name}."
        )

    value.encode("utf-8")

    return value


def _digest(value, name):

    if (
        type(value) is not str
        or len(value) != 64
        or any(
            character not in "0123456789abcdef"
            for character in value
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


@dataclass(frozen=True, slots=True)
class SimulatedContainmentObservation:
    """Validated simulation observation, not actual isolation proof."""

    plan_id: str
    receipt_id: str
    resource_id: str
    observer_id: str

    restrictions: frozenset[IsolationRestriction]

    protected_resource_ids: frozenset[str]

    inventory_digest: str

    observed_at: datetime

    mode: IsolationMode

    def __post_init__(self):

        for name in (
            "plan_id",
            "receipt_id",
            "inventory_digest",
        ):

            _digest(
                getattr(self, name),
                name,
            )

        _identifier(
            self.resource_id,
            "resource_id",
        )

        _identifier(
            self.observer_id,
            "observer_id",
        )

        _timestamp(
            self.observed_at
        )

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Actual isolation observations unsupported."
            )

        if (
            type(self.restrictions) is not frozenset
            or any(
                type(value) is not IsolationRestriction
                for value in self.restrictions
            )
            or self.restrictions != REQUIRED_RESTRICTIONS
        ):
            raise ValueError(
                "Incomplete containment restrictions."
            )

        if (
            type(self.protected_resource_ids)
            is not frozenset
            or not self.protected_resource_ids
        ):
            raise ValueError(
                "Invalid protected resource inventory."
            )

        for identity in self.protected_resource_ids:

            _identifier(
                identity,
                "protected_resource_id",
            )

        if self.resource_id in self.protected_resource_ids:
            raise PermissionError(
                "Observed target is protected."
            )

    @property
    def observation_id(self):

        payload = {
            "plan_id": self.plan_id,
            "receipt_id": self.receipt_id,
            "resource_id": self.resource_id,
            "observer_id": self.observer_id,
            "restrictions": sorted(
                item.value
                for item in self.restrictions
            ),
            "protected_resource_ids": sorted(
                self.protected_resource_ids
            ),
            "inventory_digest": self.inventory_digest,
            "observed_at": _timestamp(
                self.observed_at
            ),
            "mode": self.mode.value,
        }

        return hashlib.sha256(
            OBSERVATION_DOMAIN
            + json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        ).hexdigest()


def validate_simulated_containment(
    plan,
    receipt,
    *,
    expected_before,
    observed_after,
    execution_actor_id,
    observer_id,
    assessment_time,
):
    """Evaluate observed inventory separately from execution claims.

    The caller must independently authenticate actor identities and
    obtain trustworthy before/after observations.

    This function proves neither organizational independence nor
    actual operating-system isolation.
    """

    if type(plan) is not QuarantinePlan:
        raise ValueError(
            "Expected QuarantinePlan."
        )

    plan = replace(plan)

    receipt = validate_execution_receipt(
        receipt,
        plan,
    )

    _identifier(
        execution_actor_id,
        "execution_actor_id",
    )

    _identifier(
        observer_id,
        "observer_id",
    )

    _timestamp(
        assessment_time
    )

    if execution_actor_id == observer_id:
        raise PermissionError(
            "Execution and observation actors must differ."
        )

    if assessment_time < receipt.executed_at:
        raise PermissionError(
            "Observation predates execution."
        )

    def inventory(values):

        if type(values) is not tuple:
            raise ValueError(
                "Immutable observation inventory required."
            )

        result = {}

        for state in values:

            if type(state) is not SimulatedResourceState:
                raise ValueError(
                    "Invalid resource observation."
                )

            state = replace(state)

            if state.resource_id in result:
                raise ValueError(
                    "Duplicate resource observation."
                )

            result[state.resource_id] = state

        return result

    before = inventory(expected_before)
    after = inventory(observed_after)

    if before.keys() != after.keys():
        raise PermissionError(
            "Resource observation inventory changed."
        )

    target_id = plan.target.resource_id

    required = (
        plan.protected_resource_ids
        | {target_id}
    )

    if not required <= after.keys():
        raise PermissionError(
            "Required resources are not observed."
        )

    target_before = before[target_id]
    target_after = after[target_id]

    if (
        target_before.restrictions
        or target_before.quarantine_plan_id is not None
    ):
        raise PermissionError(
            "Target baseline already restricted."
        )

    if (
        target_after.restrictions != plan.restrictions
        or target_after.quarantine_plan_id != plan.plan_id
    ):
        raise PermissionError(
            "Required target containment is absent."
        )

    for identity in before:

        if identity != target_id:

            if before[identity] != after[identity]:
                raise PermissionError(
                    "Non-target resource state changed."
                )

    for identity in plan.protected_resource_ids:

        state = after[identity]

        if (
            state.restrictions
            or state.quarantine_plan_id is not None
        ):
            raise PermissionError(
                "Protected resource is restricted."
            )

    payload = [
        {
            "resource_id": identity,
            "restrictions": sorted(
                item.value
                for item in after[identity].restrictions
            ),
            "quarantine_plan_id": (
                after[identity].quarantine_plan_id
            ),
        }
        for identity in sorted(after)
    ]

    inventory_digest = hashlib.sha256(
        b"VYURAX:ACRR:QUARANTINE:INVENTORY:V1\x00"
        + json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()

    return SimulatedContainmentObservation(
        plan_id=plan.plan_id,
        receipt_id=receipt.receipt_id,
        resource_id=target_id,
        observer_id=observer_id,
        restrictions=plan.restrictions,
        protected_resource_ids=plan.protected_resource_ids,
        inventory_digest=inventory_digest,
        observed_at=assessment_time,
        mode=IsolationMode.SIMULATION,
    )


def validate_durable_quarantine_context(
    store,
    connection,
    *,
    record,
    context,
    policy,
    plan,
    lifecycle_sequence,
):
    """Validate current durable ownership before simulated execution.

    Caller owns BEGIN IMMEDIATE and supplies authoritative policy
    and generation information.

    This method does not mutate durable or simulated state.
    """

    _transaction(
        store,
        connection,
    )

    if type(record) is not RemediationRecord:
        raise ValueError(
            "Expected remediation record."
        )

    if type(context) is not TrustGenerationContext:
        raise ValueError(
            "Expected generation context."
        )

    if (
        type(lifecycle_sequence) is not int
        or lifecycle_sequence != 1
    ):
        raise ValueError(
            "Initial lifecycle sequence required."
        )

    record = replace(record)
    context = replace(context)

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

    if current.state is not RemediationState.PREPARED:
        raise PermissionError(
            "Expected durable PREPARED state."
        )

    validate_remediation_generation(
        current,
        context,
    )

    require_operational_generation_capacity(
        context,
    )

    require_operation_claims(
        connection,
        "ACRR",
        current.remediation_id,
    )

    store._validate_acrr_preparation_baseline(
        connection,
        current,
        context,
    )

    return validate_quarantine_plan(
        plan,
        policy,
        current,
        context,
        lifecycle_sequence=lifecycle_sequence,
    )


def observe_current_simulated_quarantine(
    store,
    connection,
    *,
    adapter,
    receipt,
    expected_before,
    execution_actor_id,
    observer_id,
    record,
    context,
    policy,
    plan,
    lifecycle_sequence,
):
    """Validate current simulation state against durable ACRR context.

    A restarted adapter without the original receipt fails closed.
    No durable success transition is performed.
    """

    if type(adapter) is not SimulatedIsolationAdapter:
        raise ValueError(
            "Expected simulation-only isolation adapter."
        )

    validated = validate_durable_quarantine_context(
        store,
        connection,
        record=record,
        context=context,
        policy=policy,
        plan=plan,
        lifecycle_sequence=lifecycle_sequence,
    )

    receipt = validate_execution_receipt(
        receipt,
        validated,
    )

    current_receipt = adapter.get_receipt(
        validated.plan_id
    )

    if current_receipt != receipt:
        raise PermissionError(
            "Current execution receipt unavailable or mismatched."
        )

    snapshot = adapter.snapshot()

    observation = validate_simulated_containment(
        validated,
        receipt,
        expected_before=expected_before,
        observed_after=snapshot,
        execution_actor_id=execution_actor_id,
        observer_id=observer_id,
        assessment_time=datetime.now(timezone.utc),
    )

    validate_durable_quarantine_context(
        store,
        connection,
        record=record,
        context=context,
        policy=policy,
        plan=validated,
        lifecycle_sequence=lifecycle_sequence,
    )

    if (
        adapter.get_receipt(validated.plan_id)
        != receipt
        or adapter.snapshot() != snapshot
    ):
        raise PermissionError(
            "Simulation state changed during observation."
        )

    return observation


def authorize_operational_quarantine(
    observation,
):
    """Explicitly reject simulation as operational isolation proof."""

    if type(observation) is not SimulatedContainmentObservation:
        raise ValueError(
            "Invalid containment observation."
        )

    replace(observation)

    raise PermissionError(
        "Simulation cannot authorize operational QUARANTINED state."
    )


def reconcile_uncertain_quarantine(
    store,
    connection,
    *,
    record,
    lifecycle_sequence,
    actor_id,
    reason,
):
    """Persist an uncertain quarantine outcome without releasing claims.

    The caller must authenticate and authorize the reconciliation
    actor. No claim is made that actual isolation occurred.

    The caller owns transaction commit and rollback.
    """

    _transaction(
        store,
        connection,
    )

    if type(record) is not RemediationRecord:
        raise ValueError(
            "Expected remediation record."
        )

    if (
        type(lifecycle_sequence) is not int
        or lifecycle_sequence < 1
    ):
        raise ValueError(
            "Invalid lifecycle sequence."
        )

    _identifier(
        actor_id,
        "actor_id",
    )

    if (
        type(reason) is not str
        or not reason.strip()
        or "\x00" in reason
    ):
        raise ValueError(
            "Invalid reconciliation reason."
        )

    reason.encode("utf-8")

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
            "Stale reconciliation snapshot."
        )

    if current.state not in (
        RemediationState.PREPARED,
        RemediationState.REQUIRES_RECONCILIATION,
    ):
        raise PermissionError(
            "State outside quarantine reconciliation scope."
        )

    require_operation_claims(
        connection,
        "ACRR",
        current.remediation_id,
    )

    return store._persist_remediation_reconciliation(
        connection,
        expected_record=current,
        expected_sequence=lifecycle_sequence,
        actor_id=actor_id,
        reason="Quarantine uncertainty: " + reason,
    )
