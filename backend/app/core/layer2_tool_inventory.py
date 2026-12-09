"""Offline Layer 2 security tool inventory assessment.

Inventory consistency does not authenticate sources, verify live
security enforcement, or grant operational or recovery authority.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_tool_health import (
    ToolAvailability,
    ToolHealthState,
)

from backend.app.core.layer2_tool_capability import (
    CapabilityAssessmentState,
    ToolCapabilityRequirements,
    assess_tool_capability,
)

from backend.app.core.layer2_tool_observation import (
    ObservationSourceBinding,
    ToolObservationBundle,
)


MAX_TOOL_INVENTORY_RECORDS = 4096


class ToolInventoryState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    DEGRADED_REFERENCE = "DEGRADED_REFERENCE"
    UNAVAILABLE_REFERENCE = "UNAVAILABLE_REFERENCE"
    MISSING_REQUIRED_CAPABILITIES = "MISSING_REQUIRED_CAPABILITIES"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _reference(value, field):
    if type(value) is not str:
        raise TypeError(f"Invalid {field} type.")

    if (
        not value
        or len(value) > 256
        or not all(33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError(f"Invalid {field}.")

    return value


def _revision(value, field):
    if type(value) is not int:
        raise TypeError(f"Invalid {field} type.")

    if not 1 <= value <= 2**63-1:
        raise ValueError(f"Invalid {field}.")

    return value


def _timestamp(value, field):
    if not isinstance(value, datetime):
        raise TypeError(f"Invalid {field} type.")

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} requires timezone information.")

    return value.astimezone(timezone.utc)


def _collection(value, item_type):
    if type(value) is not tuple:
        raise TypeError("Inventory records must be a tuple.")

    if len(value) > MAX_TOOL_INVENTORY_RECORDS:
        raise ValueError("Inventory record limit exceeded.")

    if any(type(item) is not item_type for item in value):
        raise TypeError("Invalid inventory record type.")

    return value


@dataclass(frozen=True, slots=True)
class ToolInventoryReference:
    source: ObservationSourceBinding
    requirements: ToolCapabilityRequirements
    expected_health_revision: int
    expected_capability_revision: int
    expected_version_reference: str
    expected_capability_reference: str
    expected_health_evidence_reference: str
    expected_capability_evidence_reference: str

    def __post_init__(self):
        if type(self.source) is not ObservationSourceBinding:
            raise TypeError("Invalid expected observation source.")

        if type(self.requirements) is not ToolCapabilityRequirements:
            raise TypeError("Invalid capability requirements.")

        if self.source.identity != self.requirements.identity:
            raise ValueError("Expected tool identity mismatch.")

        for field in (
            "expected_health_revision",
            "expected_capability_revision",
        ):
            _revision(getattr(self, field), field)

        for field in (
            "expected_version_reference",
            "expected_capability_reference",
            "expected_health_evidence_reference",
            "expected_capability_evidence_reference",
        ):
            _reference(getattr(self, field), field)


@dataclass(frozen=True, slots=True)
class ToolHealthInventory:
    inventory_id: str
    inventory_revision: int
    collected_at: datetime
    observations: tuple[ToolObservationBundle, ...]
    execution_authorized: bool = False

    def __post_init__(self):
        _reference(self.inventory_id, "inventory_id")

        _revision(
            self.inventory_revision,
            "inventory_revision",
        )

        object.__setattr__(
            self,
            "collected_at",
            _timestamp(self.collected_at, "collected_at"),
        )

        _collection(
            self.observations,
            ToolObservationBundle,
        )

        if self.execution_authorized is not False:
            raise ValueError("Execution authority prohibited.")


@dataclass(frozen=True, slots=True)
class ToolInventoryEntryAssessment:
    tool_id: str
    state: CapabilityAssessmentState
    effective_availability: ToolAvailability
    effective_health: ToolHealthState
    reason_codes: tuple[str, ...]

    @property
    def execution_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class ToolInventoryAssessment:
    state: ToolInventoryState
    reason_codes: tuple[str, ...]
    expected_tools: int
    observed_tools: int
    missing_tools: tuple[str, ...]
    unexpected_tools: tuple[str, ...]
    entries: tuple[ToolInventoryEntryAssessment, ...]

    @property
    def healthy_reference_tools(self):
        return tuple(
            entry.tool_id
            for entry in self.entries
            if entry.state is CapabilityAssessmentState.CURRENT_REFERENCE
            and entry.effective_health is ToolHealthState.HEALTHY
        )

    @property
    def degraded_reference_tools(self):
        return tuple(
            entry.tool_id
            for entry in self.entries
            if entry.effective_health is ToolHealthState.DEGRADED
        )

    @property
    def unavailable_reference_tools(self):
        return tuple(
            entry.tool_id
            for entry in self.entries
            if entry.state is CapabilityAssessmentState.TOOL_UNAVAILABLE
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
    def live_health_verified(self):
        return False

    @property
    def live_capabilities_verified(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def operational_readiness_verified(self):
        return False


def assess_tool_inventory(
    inventory: ToolHealthInventory,
    *,
    expected_inventory_id: str,
    expected_inventory_revision: int,
    expected_references: tuple[ToolInventoryReference, ...],
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> ToolInventoryAssessment:
    """Assess completeness and consistency of supplied references."""

    if type(inventory) is not ToolHealthInventory:
        raise TypeError("Invalid tool inventory.")

    _reference(expected_inventory_id, "expected_inventory_id")

    _revision(
        expected_inventory_revision,
        "expected_inventory_revision",
    )

    _collection(expected_references, ToolInventoryReference)

    now = _timestamp(evaluated_at, "evaluated_at")

    if not isinstance(maximum_age, timedelta):
        raise TypeError("Invalid maximum evidence age.")

    if not timedelta(0) < maximum_age <= timedelta(days=1):
        raise ValueError("Maximum evidence age must be bounded.")

    rejected = []
    conflicts = []
    stale = []
    insufficient = []

    expected_ids = [
        item.source.identity.tool_id
        for item in expected_references
    ]

    observed_ids = [
        item.source.identity.tool_id
        for item in inventory.observations
    ]

    expected_sources = [
        item.source.source_id
        for item in expected_references
    ]

    observed_sources = [
        item.source.source_id
        for item in inventory.observations
    ]

    observation_ids = [
        observation.observation_id
        for bundle in inventory.observations
        for observation in (
            bundle.health_observation,
            bundle.capability_observation,
        )
    ]

    missing = tuple(sorted(
        set(expected_ids)-set(observed_ids)
    ))

    unexpected = tuple(sorted(
        set(observed_ids)-set(expected_ids)
    ))

    duplicate = False

    for values, reason in (
        (expected_ids, "DUPLICATE_EXPECTED_TOOL_ID"),
        (observed_ids, "DUPLICATE_OBSERVED_TOOL_ID"),
        (expected_sources, "DUPLICATE_EXPECTED_SOURCE_ID"),
        (observed_sources, "DUPLICATE_OBSERVED_SOURCE_ID"),
        (observation_ids, "DUPLICATE_OBSERVATION_ID"),
    ):
        if len(values) != len(set(values)):
            conflicts.append(reason)
            duplicate = True

    if inventory.inventory_id != expected_inventory_id:
        conflicts.append("INVENTORY_ID_MISMATCH")

    if inventory.inventory_revision > expected_inventory_revision:
        conflicts.append("UNEXPECTED_FUTURE_INVENTORY_REVISION")

    if inventory.inventory_revision < expected_inventory_revision:
        stale.append("STALE_INVENTORY_REVISION")

    if inventory.collected_at > now:
        rejected.append("FUTURE_INVENTORY_COLLECTION")

    elif now-inventory.collected_at > maximum_age:
        stale.append("STALE_INVENTORY_COLLECTION")

    for bundle in inventory.observations:
        if any(
            item.observed_at > inventory.collected_at
            for item in (
                bundle.health_observation,
                bundle.capability_observation,
            )
        ):
            rejected.append("OBSERVATION_AFTER_INVENTORY_COLLECTION")
            break

    if unexpected:
        conflicts.append("UNEXPECTED_TOOL_IDENTITIES")

    if missing:
        insufficient.append("MISSING_EXPECTED_TOOL_IDENTITIES")

    if not expected_references:
        insufficient.append("EMPTY_EXPECTED_INVENTORY")

    if not inventory.observations:
        insufficient.append("EMPTY_OBSERVED_INVENTORY")

    entries = []

    if not duplicate:
        expected_map = {
            item.source.identity.tool_id: item
            for item in expected_references
        }

        observed_map = {
            item.source.identity.tool_id: item
            for item in inventory.observations
        }

        for tool_id in sorted(set(expected_map) & set(observed_map)):
            reference = expected_map[tool_id]
            bundle = observed_map[tool_id]

            if bundle.source != reference.source:
                conflicts.append(f"SOURCE_BINDING_MISMATCH:{tool_id}")
                continue

            assessed = assess_tool_capability(
                bundle.capability_observation,
                requirements=reference.requirements,
                health_observation=bundle.health_observation,
                expected_observation_revision=(
                    reference.expected_capability_revision
                ),
                expected_health_revision=(
                    reference.expected_health_revision
                ),
                expected_version_reference=(
                    reference.expected_version_reference
                ),
                expected_capability_reference=(
                    reference.expected_capability_reference
                ),
                expected_capability_evidence_reference=(
                    reference.expected_capability_evidence_reference
                ),
                expected_health_evidence_reference=(
                    reference.expected_health_evidence_reference
                ),
                evaluated_at=now,
                maximum_age=maximum_age,
            )

            entries.append(ToolInventoryEntryAssessment(
                tool_id=tool_id,
                state=assessed.state,
                effective_availability=assessed.effective_availability,
                effective_health=assessed.effective_health,
                reason_codes=assessed.reason_codes,
            ))

            reason = f"{assessed.state.value}:{tool_id}"

            if assessed.state is CapabilityAssessmentState.REJECTED:
                rejected.append(reason)

            elif assessed.state is CapabilityAssessmentState.CONFLICTING:
                conflicts.append(reason)

            elif assessed.state is CapabilityAssessmentState.STALE:
                stale.append(reason)

            elif (
                assessed.state
                is CapabilityAssessmentState.INSUFFICIENT_EVIDENCE
            ):
                insufficient.append(reason)

    # Preserve per-tool diagnostic evidence, but never elevate
    # an uncertain or incomplete aggregate to a healthy state.

    if rejected:
        state = ToolInventoryState.REJECTED
        reasons = rejected+conflicts+stale+insufficient

    elif conflicts:
        state = ToolInventoryState.CONFLICTING
        reasons = conflicts+stale+insufficient

    elif stale:
        state = ToolInventoryState.STALE
        reasons = stale+insufficient

    elif insufficient:
        state = ToolInventoryState.INSUFFICIENT_EVIDENCE
        reasons = insufficient

    else:
        unavailable = [
            entry.tool_id for entry in entries
            if entry.state is CapabilityAssessmentState.TOOL_UNAVAILABLE
        ]

        missing_capabilities = [
            entry.tool_id for entry in entries
            if entry.state is CapabilityAssessmentState.MISSING_REQUIRED_CAPABILITIES
        ]

        degraded = [
            entry.tool_id for entry in entries
            if entry.effective_health is ToolHealthState.DEGRADED
        ]

        if unavailable:
            state = ToolInventoryState.UNAVAILABLE_REFERENCE
            reasons = [
                f"UNAVAILABLE_TOOL:{item}"
                for item in unavailable
            ]

        elif missing_capabilities:
            state = ToolInventoryState.MISSING_REQUIRED_CAPABILITIES
            reasons = [
                f"MISSING_CAPABILITIES:{item}"
                for item in missing_capabilities
            ]

        elif degraded:
            state = ToolInventoryState.DEGRADED_REFERENCE
            reasons = [
                f"DEGRADED_TOOL:{item}"
                for item in degraded
            ]

        else:
            state = ToolInventoryState.CURRENT_REFERENCE
            reasons = ["SUPPLIED_TOOL_INVENTORY_CONSISTENT"]

    return ToolInventoryAssessment(
        state=state,
        reason_codes=tuple(reasons),
        expected_tools=len(expected_ids),
        observed_tools=len(observed_ids),
        missing_tools=missing,
        unexpected_tools=unexpected,
        entries=tuple(entries),
    )
