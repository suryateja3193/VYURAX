"""Offline Layer 2 topology inventory consistency management.

Inventory consistency does not authenticate evidence, establish
live resource ownership, or grant operational execution authority.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_membership import ZoneMembership
from backend.app.core.layer2_topology import (
    TopologyObservation,
    TopologyAssessmentState,
    assess_topology,
)


MAX_INVENTORY_RECORDS = 4096


class InventoryState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _reference(value, field):
    if type(value) is not str:
        raise TypeError(f"{field} must be a string.")

    if (
        not value
        or len(value) > 256
        or not all(33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError(f"Invalid {field}.")

    return value


def _revision(value, field):
    if type(value) is not int:
        raise TypeError(f"{field} must be an integer.")

    if not 1 <= value <= 2**63-1:
        raise ValueError(f"Invalid {field}.")

    return value


def _timestamp(value, field):
    if not isinstance(value, datetime):
        raise TypeError(f"{field} must be a datetime.")

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must be timezone-aware.")

    return value.astimezone(timezone.utc)


def _records(values, expected_type, field):
    if type(values) is not tuple:
        raise TypeError(f"{field} must be an immutable tuple.")

    if len(values) > MAX_INVENTORY_RECORDS:
        raise ValueError(f"{field} exceeds inventory limit.")

    if any(type(value) is not expected_type for value in values):
        raise TypeError(f"Invalid record type in {field}.")


@dataclass(frozen=True, slots=True)
class InventoryReference:
    observation: TopologyObservation
    membership_id: str
    membership_binding: str
    membership_generation: int
    policy_revision: int

    def __post_init__(self):
        if type(self.observation) is not TopologyObservation:
            raise TypeError("Invalid expected observation.")

        _reference(self.membership_id, "membership_id")
        _reference(self.membership_binding, "membership_binding")
        _revision(self.membership_generation, "membership_generation")
        _revision(self.policy_revision, "policy_revision")


@dataclass(frozen=True, slots=True)
class TopologyInventorySnapshot:
    inventory_id: str
    inventory_revision: int
    collected_at: datetime
    observations: tuple[TopologyObservation, ...]
    memberships: tuple[ZoneMembership, ...]
    execution_authorized: bool = False

    def __post_init__(self):
        _reference(self.inventory_id, "inventory_id")
        _revision(self.inventory_revision, "inventory_revision")

        object.__setattr__(
            self,
            "collected_at",
            _timestamp(self.collected_at, "collected_at"),
        )

        _records(
            self.observations,
            TopologyObservation,
            "observations",
        )

        _records(
            self.memberships,
            ZoneMembership,
            "memberships",
        )

        if self.execution_authorized is not False:
            raise ValueError("Inventory execution authority prohibited.")


@dataclass(frozen=True, slots=True)
class InventoryAssessment:
    state: InventoryState
    reason_codes: tuple[str, ...]
    expected_resources: int
    observed_resources: int
    consistent_resources: int
    missing_resources: tuple[str, ...]
    unexpected_resources: tuple[str, ...]
    resource_assessments: tuple[
        tuple[str, TopologyAssessmentState, tuple[str, ...]], ...
    ]

    @property
    def communication_authorized(self):
        return False

    @property
    def execution_authorized(self):
        return False

    @property
    def live_inventory_verified(self):
        return False


def _duplicates(records, key):
    seen = set()
    duplicates = set()

    for record in records:
        value = key(record)

        if value in seen:
            duplicates.add(value)

        seen.add(value)

    return duplicates


def assess_inventory(
    snapshot: TopologyInventorySnapshot,
    *,
    expected_inventory_id: str,
    expected_inventory_revision: int,
    expected_references: tuple[InventoryReference, ...],
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> InventoryAssessment:
    """Assess consistency of bounded, caller-supplied inventories."""

    if type(snapshot) is not TopologyInventorySnapshot:
        raise TypeError("Invalid inventory snapshot.")

    _reference(expected_inventory_id, "expected_inventory_id")
    _revision(expected_inventory_revision, "expected_inventory_revision")

    _records(
        expected_references,
        InventoryReference,
        "expected_references",
    )

    now = _timestamp(evaluated_at, "evaluated_at")

    if not isinstance(maximum_age, timedelta):
        raise TypeError("Invalid maximum inventory age.")

    if not timedelta(0) < maximum_age <= timedelta(days=1):
        raise ValueError("Maximum inventory age must be bounded.")

    expected_ids = {
        reference.observation.resource_id
        for reference in expected_references
    }

    observed_ids = {
        record.resource_id
        for record in snapshot.observations
    }

    membership_ids = {
        record.resource_id
        for record in snapshot.memberships
    }

    missing = tuple(sorted(expected_ids-observed_ids))

    unexpected = tuple(sorted(
        (observed_ids | membership_ids)-expected_ids
    ))

    reasons = []
    rejected = False
    conflicting = False
    stale = False
    incomplete = False

    if snapshot.inventory_id != expected_inventory_id:
        reasons.append("INVENTORY_ID_MISMATCH")
        conflicting = True

    if snapshot.inventory_revision > expected_inventory_revision:
        reasons.append("UNEXPECTED_FUTURE_INVENTORY_REVISION")
        conflicting = True

    elif snapshot.inventory_revision < expected_inventory_revision:
        reasons.append("STALE_INVENTORY_REVISION")
        stale = True

    if snapshot.collected_at > now:
        reasons.append("FUTURE_INVENTORY_COLLECTION")
        rejected = True

    elif now-snapshot.collected_at > maximum_age:
        reasons.append("STALE_INVENTORY_COLLECTION")
        stale = True

    if not expected_references:
        reasons.append("EMPTY_EXPECTED_INVENTORY")
        incomplete = True

    if not snapshot.observations:
        reasons.append("EMPTY_OBSERVED_INVENTORY")
        incomplete = True

    if not snapshot.memberships:
        reasons.append("EMPTY_MEMBERSHIP_INVENTORY")
        incomplete = True

    duplicate_checks = (
        (
            expected_references,
            lambda item: item.observation.resource_id,
            "DUPLICATE_EXPECTED_RESOURCE_ID",
        ),
        (
            expected_references,
            lambda item: item.observation.topology_id,
            "DUPLICATE_EXPECTED_TOPOLOGY_ID",
        ),
        (
            expected_references,
            lambda item: item.membership_id,
            "DUPLICATE_EXPECTED_MEMBERSHIP_ID",
        ),
        (
            snapshot.observations,
            lambda item: item.resource_id,
            "DUPLICATE_OBSERVED_RESOURCE_ID",
        ),
        (
            snapshot.observations,
            lambda item: item.topology_id,
            "DUPLICATE_OBSERVED_TOPOLOGY_ID",
        ),
        (
            snapshot.memberships,
            lambda item: item.resource_id,
            "DUPLICATE_MEMBERSHIP_RESOURCE_ID",
        ),
        (
            snapshot.memberships,
            lambda item: item.membership_id,
            "DUPLICATE_MEMBERSHIP_ID",
        ),
    )

    duplicates_present = False

    for records, key, reason in duplicate_checks:
        if _duplicates(records, key):
            reasons.append(reason)
            conflicting = True
            duplicates_present = True

    if missing:
        reasons.append("MISSING_EXPECTED_RESOURCES")
        incomplete = True

    if unexpected:
        reasons.append("UNEXPECTED_RESOURCES")
        conflicting = True

    if expected_ids-membership_ids:
        reasons.append("MISSING_RESOURCE_MEMBERSHIPS")
        incomplete = True

    if membership_ids-observed_ids:
        reasons.append("MEMBERSHIP_WITHOUT_OBSERVATION")
        conflicting = True

    if any(
        item.observed_at > snapshot.collected_at
        for item in (
            *snapshot.observations,
            *snapshot.memberships,
        )
    ):
        reasons.append("OBSERVATION_AFTER_COLLECTION")
        rejected = True

    resource_results = []
    consistent = 0

    # Never resolve duplicate identities by silently selecting
    # the first or last supplied record.
    if not duplicates_present:
        observed = {
            item.resource_id: item
            for item in snapshot.observations
        }

        memberships = {
            item.resource_id: item
            for item in snapshot.memberships
        }

        for reference in sorted(
            expected_references,
            key=lambda item: item.observation.resource_id,
        ):
            resource_id = reference.observation.resource_id

            observation = observed.get(resource_id)
            membership = memberships.get(resource_id)

            if observation is None or membership is None:
                continue

            if membership.membership_id != reference.membership_id:
                resource_results.append((
                    resource_id,
                    TopologyAssessmentState.CONFLICTING,
                    ("MEMBERSHIP_ID_MISMATCH",),
                ))

                conflicting = True
                continue

            result = assess_topology(
                observation,
                expected=reference.observation,
                membership=membership,
                expected_membership_binding=reference.membership_binding,
                expected_membership_generation=reference.membership_generation,
                expected_policy_revision=reference.policy_revision,
                evaluated_at=now,
                maximum_age=maximum_age,
            )

            resource_results.append((
                resource_id,
                result.state,
                result.reason_codes,
            ))

            if result.state == TopologyAssessmentState.CURRENT_REFERENCE:
                consistent += 1

            elif result.state == TopologyAssessmentState.REJECTED:
                rejected = True

            elif result.state == TopologyAssessmentState.CONFLICTING:
                conflicting = True

            elif result.state == TopologyAssessmentState.STALE:
                stale = True

            else:
                incomplete = True

    if consistent != len(expected_ids):
        reasons.append("INVENTORY_NOT_FULLY_CONSISTENT")

    if rejected:
        state = InventoryState.REJECTED

    elif conflicting:
        state = InventoryState.CONFLICTING

    elif stale:
        state = InventoryState.STALE

    elif incomplete or consistent != len(expected_ids):
        state = InventoryState.INSUFFICIENT_EVIDENCE

    else:
        state = InventoryState.CURRENT_REFERENCE
        reasons.append("SUPPLIED_INVENTORY_REFERENCES_CONSISTENT")

    return InventoryAssessment(
        state=state,
        reason_codes=tuple(reasons),
        expected_resources=len(expected_ids),
        observed_resources=len(observed_ids),
        consistent_resources=consistent,
        missing_resources=missing,
        unexpected_resources=unexpected,
        resource_assessments=tuple(resource_results),
    )
