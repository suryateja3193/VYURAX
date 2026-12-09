"""Offline Layer 2 security tool health transition assessment.

Comparisons concern supplied reference evidence only. Improvement,
degradation and capability changes do not establish actual tool
functionality or authorize operational execution or recovery.
"""

from dataclasses import dataclass, fields
from datetime import datetime, timedelta
from enum import StrEnum

from backend.app.core.layer2_tool_health import ToolHealthState

from backend.app.core.layer2_tool_capability import (
    CapabilityAssessmentState,
)

from backend.app.core.layer2_tool_inventory import (
    ToolHealthInventory,
    ToolInventoryReference,
    ToolInventoryState,
    assess_tool_inventory,
)


class ToolTransitionState(StrEnum):
    UNCHANGED_REFERENCE = "UNCHANGED_REFERENCE"
    ADVANCED_REFERENCE = "ADVANCED_REFERENCE"
    DETERIORATION_DETECTED = "DETERIORATION_DETECTED"
    IMPROVEMENT_DETECTED = "IMPROVEMENT_DETECTED"
    MIXED_CHANGE = "MIXED_CHANGE"
    REFERENCE_CHANGE = "REFERENCE_CHANGE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class ToolChangeKind(StrEnum):
    ADDED = "ADDED"
    REMOVED = "REMOVED"
    DETERIORATED = "DETERIORATED"
    IMPROVED = "IMPROVED"
    MIXED = "MIXED"
    REFERENCE_CHANGED = "REFERENCE_CHANGED"


@dataclass(frozen=True, slots=True)
class ToolHealthChange:
    tool_id: str
    kind: ToolChangeKind
    previous_health: ToolHealthState | None
    current_health: ToolHealthState | None
    health_fields: tuple[str, ...] = ()
    capability_fields: tuple[str, ...] = ()
    requirements_changed: bool = False

    @property
    def execution_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class ToolTransitionAssessment:
    state: ToolTransitionState
    reason_codes: tuple[str, ...]
    previous_inventory_state: ToolInventoryState
    current_inventory_state: ToolInventoryState
    changes: tuple[ToolHealthChange, ...] = ()

    @property
    def deteriorated_tools(self):
        return tuple(
            item.tool_id
            for item in self.changes
            if item.kind in (
                ToolChangeKind.DETERIORATED,
                ToolChangeKind.MIXED,
            )
        )

    @property
    def improved_tools(self):
        return tuple(
            item.tool_id
            for item in self.changes
            if item.kind in (
                ToolChangeKind.IMPROVED,
                ToolChangeKind.MIXED,
            )
        )

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def live_health_verified(self):
        return False

    @property
    def live_capabilities_verified(self):
        return False

    @property
    def operational_readiness_verified(self):
        return False


_HEALTH_SEVERITY = {
    ToolHealthState.HEALTHY: 0,
    ToolHealthState.DEGRADED: 1,
    ToolHealthState.UNAVAILABLE: 2,
}


# Revision counters and observation timestamps are checked separately.
# Evidence-reference and observation-ID changes remain visible changes.
_EXCLUDED_FIELDS = frozenset({
    "observed_at",
    "observation_revision",
    "execution_authorized",
})


def _changed_fields(previous, current):
    return tuple(
        item.name
        for item in fields(previous)
        if item.name not in _EXCLUDED_FIELDS
        and getattr(previous, item.name) != getattr(current, item.name)
    )


def assess_tool_transition(
    previous: ToolHealthInventory,
    current: ToolHealthInventory,
    *,
    expected_inventory_id: str,
    expected_previous_revision: int,
    expected_current_revision: int,
    previous_references: tuple[ToolInventoryReference, ...],
    current_references: tuple[ToolInventoryReference, ...],
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> ToolTransitionAssessment:
    """Compare independently assessed, chronologically ordered inventories."""

    if type(previous) is not ToolHealthInventory:
        raise TypeError("Invalid previous inventory.")

    if type(current) is not ToolHealthInventory:
        raise TypeError("Invalid current inventory.")

    before = assess_tool_inventory(
        previous,
        expected_inventory_id=expected_inventory_id,
        expected_inventory_revision=expected_previous_revision,
        expected_references=previous_references,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    after = assess_tool_inventory(
        current,
        expected_inventory_id=expected_inventory_id,
        expected_inventory_revision=expected_current_revision,
        expected_references=current_references,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    def result(state, reasons, changes=()):
        return ToolTransitionAssessment(
            state=state,
            reason_codes=tuple(reasons),
            previous_inventory_state=before.state,
            current_inventory_state=after.state,
            changes=tuple(changes),
        )

    states = (before.state, after.state)

    def reasons_for(state):
        return tuple(
            f"{prefix}_{reason}"
            for prefix, assessment in (
                ("PREVIOUS", before),
                ("CURRENT", after),
            )
            if assessment.state is state
            for reason in assessment.reason_codes
        )

    if ToolInventoryState.REJECTED in states:
        return result(
            ToolTransitionState.REJECTED,
            reasons_for(ToolInventoryState.REJECTED),
        )

    conflicts = []

    if previous.inventory_id != current.inventory_id:
        conflicts.append("INVENTORY_ID_CHANGED")

    if current.inventory_revision < previous.inventory_revision:
        conflicts.append("INVENTORY_REVISION_REGRESSION")

    if expected_current_revision < expected_previous_revision:
        conflicts.append("EXPECTED_INVENTORY_REVISION_REGRESSION")

    if current.collected_at < previous.collected_at:
        conflicts.append("INVENTORY_TIMESTAMP_REGRESSION")

    conflicts.extend(
        reasons_for(ToolInventoryState.CONFLICTING)
    )

    if conflicts:
        return result(
            ToolTransitionState.CONFLICTING,
            conflicts,
        )

    if ToolInventoryState.STALE in states:
        return result(
            ToolTransitionState.STALE,
            reasons_for(ToolInventoryState.STALE),
        )

    if ToolInventoryState.INSUFFICIENT_EVIDENCE in states:
        return result(
            ToolTransitionState.INSUFFICIENT_EVIDENCE,
            reasons_for(ToolInventoryState.INSUFFICIENT_EVIDENCE),
        )

    previous_map = {
        item.source.identity.tool_id: item
        for item in previous.observations
    }

    current_map = {
        item.source.identity.tool_id: item
        for item in current.observations
    }

    previous_ref_map = {
        item.source.identity.tool_id: item
        for item in previous_references
    }

    current_ref_map = {
        item.source.identity.tool_id: item
        for item in current_references
    }

    previous_entries = {
        item.tool_id: item for item in before.entries
    }

    current_entries = {
        item.tool_id: item for item in after.entries
    }

    # A stable identity must not be reassigned to another tool
    # or observation category across the two snapshots.
    def ownership(mapping):
        sources = {}
        observations = {}

        for tool_id, bundle in mapping.items():
            sources[bundle.source.source_id] = tool_id

            observations[bundle.health_observation.observation_id] = (
                tool_id, "health"
            )

            observations[bundle.capability_observation.observation_id] = (
                tool_id, "capability"
            )

        return sources, observations

    old_sources, old_observations = ownership(previous_map)
    new_sources, new_observations = ownership(current_map)

    for name in sorted(set(old_sources) & set(new_sources)):
        if old_sources[name] != new_sources[name]:
            conflicts.append(f"SOURCE_ID_REASSIGNED:{name}")

    for name in sorted(set(old_observations) & set(new_observations)):
        if old_observations[name] != new_observations[name]:
            conflicts.append(f"OBSERVATION_ID_REASSIGNED:{name}")

    changes = []
    deterioration = False
    improvement = False

    for tool_id in sorted(set(previous_map) | set(current_map)):
        old = previous_map.get(tool_id)
        new = current_map.get(tool_id)

        if old is None:
            changes.append(ToolHealthChange(
                tool_id=tool_id,
                kind=ToolChangeKind.ADDED,
                previous_health=None,
                current_health=current_entries[tool_id].effective_health,
            ))
            continue

        if new is None:
            changes.append(ToolHealthChange(
                tool_id=tool_id,
                kind=ToolChangeKind.REMOVED,
                previous_health=previous_entries[tool_id].effective_health,
                current_health=None,
            ))
            continue

        if old.source != new.source:
            conflicts.append(f"TOOL_SOURCE_BINDING_CHANGED:{tool_id}")
            continue

        old_h = old.health_observation
        new_h = new.health_observation
        old_c = old.capability_observation
        new_c = new.capability_observation

        old_ref = previous_ref_map[tool_id]
        new_ref = current_ref_map[tool_id]

        health_fields = _changed_fields(old_h, new_h)
        capability_fields = _changed_fields(old_c, new_c)

        for prefix, old_record, new_record, changed in (
            ("HEALTH", old_h, new_h, health_fields),
            ("CAPABILITY", old_c, new_c, capability_fields),
        ):
            if new_record.observed_at < old_record.observed_at:
                conflicts.append(
                    f"{prefix}_TIMESTAMP_REGRESSION:{tool_id}"
                )

            if (
                new_record.observation_revision
                < old_record.observation_revision
            ):
                conflicts.append(
                    f"{prefix}_REVISION_REGRESSION:{tool_id}"
                )

            if changed and (
                new_record.observation_revision
                <= old_record.observation_revision
            ):
                conflicts.append(
                    f"{prefix}_CHANGE_WITHOUT_REVISION:{tool_id}"
                )

        old_requirements = old_ref.requirements
        new_requirements = new_ref.requirements

        if (
            new_requirements.requirement_revision
            < old_requirements.requirement_revision
        ):
            conflicts.append(
                f"REQUIREMENT_REVISION_REGRESSION:{tool_id}"
            )

        required_changed = (
            old_requirements.required_capabilities
            != new_requirements.required_capabilities
        )

        if required_changed and (
            new_requirements.requirement_revision
            <= old_requirements.requirement_revision
        ):
            conflicts.append(
                f"REQUIREMENTS_CHANGED_WITHOUT_REVISION:{tool_id}"
            )

        requirements_changed = old_requirements != new_requirements

        if not (
            health_fields or capability_fields or requirements_changed
        ):
            continue

        old_entry = previous_entries[tool_id]
        new_entry = current_entries[tool_id]

        old_health = old_entry.effective_health
        new_health = new_entry.effective_health

        old_severity = _HEALTH_SEVERITY.get(old_health)
        new_severity = _HEALTH_SEVERITY.get(new_health)

        if old_severity is None or new_severity is None:
            conflicts.append(
                f"UNCLASSIFIABLE_FUNCTIONAL_HEALTH:{tool_id}"
            )
            continue

        old_missing = (
            old_entry.state
            is CapabilityAssessmentState.MISSING_REQUIRED_CAPABILITIES
        )

        new_missing = (
            new_entry.state
            is CapabilityAssessmentState.MISSING_REQUIRED_CAPABILITIES
        )

        old_declared = set(old_c.declared_capabilities)
        new_declared = set(new_c.declared_capabilities)

        # Capability loss and gain are diagnostic dimensions.
        # A capability gain cannot cancel a health deterioration.
        worse = (
            new_severity > old_severity
            or (new_missing and not old_missing)
            or bool(old_declared-new_declared)
        )

        better = (
            new_severity < old_severity
            or (old_missing and not new_missing)
            or bool(new_declared-old_declared)
        )

        deterioration = deterioration or worse
        improvement = improvement or better

        if worse and better:
            kind = ToolChangeKind.MIXED

        elif worse:
            kind = ToolChangeKind.DETERIORATED

        elif better:
            kind = ToolChangeKind.IMPROVED

        else:
            kind = ToolChangeKind.REFERENCE_CHANGED

        changes.append(ToolHealthChange(
            tool_id=tool_id,
            kind=kind,
            previous_health=old_health,
            current_health=new_health,
            health_fields=health_fields,
            capability_fields=capability_fields,
            requirements_changed=requirements_changed,
        ))

    if conflicts:
        return result(
            ToolTransitionState.CONFLICTING,
            conflicts,
        )

    # Any actual snapshot or expected-reference change requires
    # an advancing inventory revision and collection timestamp.
    snapshot_changed = (
        previous_map != current_map
        or previous_ref_map != current_ref_map
        or previous.collected_at != current.collected_at
    )

    advanced = (
        current.inventory_revision > previous.inventory_revision
    )

    if snapshot_changed and not advanced:
        return result(
            ToolTransitionState.CONFLICTING,
            ("SNAPSHOT_CHANGED_WITHOUT_INVENTORY_REVISION",),
        )

    if advanced and current.collected_at <= previous.collected_at:
        return result(
            ToolTransitionState.CONFLICTING,
            ("ADVANCE_WITHOUT_LATER_COLLECTION",),
        )

    if deterioration and improvement:
        state = ToolTransitionState.MIXED_CHANGE

    elif deterioration:
        state = ToolTransitionState.DETERIORATION_DETECTED

    elif improvement:
        state = ToolTransitionState.IMPROVEMENT_DETECTED

    elif changes:
        state = ToolTransitionState.REFERENCE_CHANGE

    elif advanced:
        state = ToolTransitionState.ADVANCED_REFERENCE

    else:
        state = ToolTransitionState.UNCHANGED_REFERENCE

    return result(
        state,
        (state.value,),
        changes,
    )
