"""Offline Layer 2 topology inventory reconciliation.

This module describes differences between supplied reference
inventories. It does not authenticate observations, apply changes,
verify live topology, or grant operational authority.
"""

from dataclasses import dataclass, fields
from datetime import datetime, timedelta
from enum import StrEnum

from backend.app.core.layer2_inventory import (
    InventoryReference,
    InventoryState,
    TopologyInventorySnapshot,
    assess_inventory,
)


class ReconciliationState(StrEnum):
    UNCHANGED_REFERENCE = "UNCHANGED_REFERENCE"
    ADVANCED_REFERENCE = "ADVANCED_REFERENCE"
    CHANGE_DETECTED = "CHANGE_DETECTED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class ChangeKind(StrEnum):
    ADDED = "ADDED"
    REMOVED = "REMOVED"
    MODIFIED = "MODIFIED"


@dataclass(frozen=True, slots=True)
class ResourceChange:
    resource_id: str
    kind: ChangeKind
    topology_fields: tuple[str, ...] = ()
    membership_fields: tuple[str, ...] = ()

    @property
    def formation_or_zone_changed(self):
        return (
            any(
                name in self.topology_fields
                for name in ("formation", "zone_id")
            )
            or any(
                name in self.membership_fields
                for name in ("formation", "zone_id")
            )
        )

    @property
    def execution_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class ReconciliationAssessment:
    state: ReconciliationState
    reason_codes: tuple[str, ...]
    previous_inventory_state: InventoryState
    current_inventory_state: InventoryState
    changes: tuple[ResourceChange, ...]

    @property
    def communication_authorized(self):
        return False

    @property
    def execution_authorized(self):
        return False

    @property
    def live_topology_verified(self):
        return False

    @property
    def automatic_reconciliation_authorized(self):
        return False

    @property
    def added_resources(self):
        return tuple(
            item.resource_id
            for item in self.changes
            if item.kind == ChangeKind.ADDED
        )

    @property
    def removed_resources(self):
        return tuple(
            item.resource_id
            for item in self.changes
            if item.kind == ChangeKind.REMOVED
        )

    @property
    def modified_resources(self):
        return tuple(
            item.resource_id
            for item in self.changes
            if item.kind == ChangeKind.MODIFIED
        )


def _changed_fields(previous, current):
    # Refreshing an observation timestamp alone is not
    # classified as a material resource modification.
    return tuple(
        field.name
        for field in fields(previous)
        if field.name not in {
            "observed_at",
            "execution_authorized",
        }
        and getattr(previous, field.name)
        != getattr(current, field.name)
    )


def reconcile_inventory(
    previous: TopologyInventorySnapshot,
    current: TopologyInventorySnapshot,
    *,
    expected_inventory_id: str,
    expected_previous_revision: int,
    expected_current_revision: int,
    previous_references: tuple[InventoryReference, ...],
    current_references: tuple[InventoryReference, ...],
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> ReconciliationAssessment:
    """Compare two independently assessed reference inventories."""

    if type(previous) is not TopologyInventorySnapshot:
        raise TypeError("Invalid previous inventory.")

    if type(current) is not TopologyInventorySnapshot:
        raise TypeError("Invalid current inventory.")

    previous_result = assess_inventory(
        previous,
        expected_inventory_id=expected_inventory_id,
        expected_inventory_revision=expected_previous_revision,
        expected_references=previous_references,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    current_result = assess_inventory(
        current,
        expected_inventory_id=expected_inventory_id,
        expected_inventory_revision=expected_current_revision,
        expected_references=current_references,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    def result(state, reasons, changes=()):
        return ReconciliationAssessment(
            state=state,
            reason_codes=tuple(reasons),
            previous_inventory_state=previous_result.state,
            current_inventory_state=current_result.state,
            changes=tuple(changes),
        )

    reasons = []

    for label, assessment in (
        ("PREVIOUS", previous_result),
        ("CURRENT", current_result),
    ):
        if assessment.state != InventoryState.CURRENT_REFERENCE:
            reasons.append(
                f"{label}_INVENTORY_{assessment.state.value}"
            )

            reasons.extend(
                f"{label}_{code}"
                for code in assessment.reason_codes
            )

    states = (
        previous_result.state,
        current_result.state,
    )

    if InventoryState.REJECTED in states:
        return result(ReconciliationState.REJECTED, reasons)

    chronology_conflict = False

    if previous.inventory_id != current.inventory_id:
        reasons.append("INVENTORY_ID_CHANGED")
        chronology_conflict = True

    if current.collected_at < previous.collected_at:
        reasons.append("COLLECTION_TIME_REGRESSION")
        chronology_conflict = True

    if current.inventory_revision < previous.inventory_revision:
        reasons.append("INVENTORY_REVISION_REGRESSION")
        chronology_conflict = True

    if expected_current_revision < expected_previous_revision:
        reasons.append("EXPECTED_REVISION_REGRESSION")
        chronology_conflict = True

    if (
        chronology_conflict
        or InventoryState.CONFLICTING in states
    ):
        return result(ReconciliationState.CONFLICTING, reasons)

    if InventoryState.STALE in states:
        return result(ReconciliationState.STALE, reasons)

    if any(
        state != InventoryState.CURRENT_REFERENCE
        for state in states
    ):
        return result(
            ReconciliationState.INSUFFICIENT_EVIDENCE,
            reasons,
        )

    # Both inventories have passed unique-identity and
    # reference-consistency assessment before constructing maps.
    previous_observations = {
        item.resource_id: item
        for item in previous.observations
    }

    current_observations = {
        item.resource_id: item
        for item in current.observations
    }

    previous_memberships = {
        item.resource_id: item
        for item in previous.memberships
    }

    current_memberships = {
        item.resource_id: item
        for item in current.memberships
    }

    previous_ids = set(previous_observations)
    current_ids = set(current_observations)

    changes = []
    transition_conflicts = []

    for resource_id in sorted(previous_ids | current_ids):
        if resource_id not in previous_ids:
            changes.append(
                ResourceChange(resource_id, ChangeKind.ADDED)
            )
            continue

        if resource_id not in current_ids:
            changes.append(
                ResourceChange(resource_id, ChangeKind.REMOVED)
            )
            continue

        before = previous_observations[resource_id]
        after = current_observations[resource_id]

        member_before = previous_memberships[resource_id]
        member_after = current_memberships[resource_id]

        topology_changes = _changed_fields(before, after)

        membership_changes = _changed_fields(
            member_before,
            member_after,
        )

        if after.observed_at < before.observed_at:
            transition_conflicts.append(
                f"TOPOLOGY_OBSERVATION_TIME_REGRESSION:{resource_id}"
            )

        if member_after.observed_at < member_before.observed_at:
            transition_conflicts.append(
                f"MEMBERSHIP_OBSERVATION_TIME_REGRESSION:{resource_id}"
            )

        if after.topology_revision < before.topology_revision:
            transition_conflicts.append(
                f"TOPOLOGY_REVISION_REGRESSION:{resource_id}"
            )

        if (
            member_after.membership_generation
            < member_before.membership_generation
        ):
            transition_conflicts.append(
                f"MEMBERSHIP_GENERATION_REGRESSION:{resource_id}"
            )

        if member_after.policy_revision < member_before.policy_revision:
            transition_conflicts.append(
                f"POLICY_REVISION_REGRESSION:{resource_id}"
            )

        if (
            topology_changes
            and after.topology_revision == before.topology_revision
        ):
            transition_conflicts.append(
                f"TOPOLOGY_CHANGE_WITHOUT_REVISION_ADVANCE:{resource_id}"
            )

        if (
            membership_changes
            and member_after.membership_generation
            == member_before.membership_generation
        ):
            transition_conflicts.append(
                f"MEMBERSHIP_CHANGE_WITHOUT_GENERATION_ADVANCE:{resource_id}"
            )

        if topology_changes or membership_changes:
            changes.append(
                ResourceChange(
                    resource_id,
                    ChangeKind.MODIFIED,
                    topology_changes,
                    membership_changes,
                )
            )

    if transition_conflicts:
        return result(
            ReconciliationState.CONFLICTING,
            transition_conflicts,
            changes,
        )

    if changes:
        if current.inventory_revision <= previous.inventory_revision:
            return result(
                ReconciliationState.CONFLICTING,
                ("CHANGE_WITHOUT_INVENTORY_REVISION_ADVANCE",),
                changes,
            )

        if current.collected_at <= previous.collected_at:
            return result(
                ReconciliationState.CONFLICTING,
                ("CHANGE_WITHOUT_COLLECTION_TIME_ADVANCE",),
                changes,
            )

        return result(
            ReconciliationState.CHANGE_DETECTED,
            ("SUPPLIED_REFERENCE_CHANGES_DETECTED",),
            changes,
        )

    if current.inventory_revision > previous.inventory_revision:
        if current.collected_at <= previous.collected_at:
            return result(
                ReconciliationState.CONFLICTING,
                ("REVISION_ADVANCE_WITHOUT_COLLECTION_TIME_ADVANCE",),
            )

        return result(
            ReconciliationState.ADVANCED_REFERENCE,
            ("INVENTORY_REVISION_ADVANCED_WITHOUT_RESOURCE_CHANGES",),
        )

    return result(
        ReconciliationState.UNCHANGED_REFERENCE,
        ("SUPPLIED_RESOURCE_REFERENCES_UNCHANGED",),
    )
