"""Offline Layer 2 ACRR ownership and coordination safeguards.

Shared operation references detect conflicts without acquiring
ownership, performing remediation or authorizing quarantine release.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.component_manager import SecurityComponent
from backend.app.models.acrr_models import RemediationRecord

from backend.app.core.layer2_aslfr_health import MAX_HEALTH_AGE

from backend.app.core.layer2_aslfr_ownership import (
    OwnershipInventoryReference,
)

from backend.app.core.layer2_acrr_contracts import (
    Layer2RemediationReference,
)

from backend.app.core.layer2_acrr_health import (
    RemediationEligibilityState,
    assess_remediation_eligibility,
    _EligibilityReferenceOnly,
)


ACRR_OWNERSHIP_VERSION = 1

COORDINATION_ASSERTIONS = (
    "ownership_inventory_complete",
    "competing_operations_excluded",
    "target_quarantine_retained",
    "target_participation_excluded",
    "active_component_preserved",
    "remediation_plan_consistent",
    "rollback_reference_consistent",
    "quarantine_release_deferred",
)


class RemediationOwnershipState(StrEnum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _OwnershipReferenceOnly(_EligibilityReferenceOnly):
    __slots__ = ()

    operational_coordination_established = property(lambda self: False)
    operational_ownership_established = property(lambda self: False)
    ownership_conflict_resolution_authorized = property(lambda self: False)
    competing_operation_cancellation_authorized = property(lambda self: False)
    durable_ownership_acquired = property(lambda self: False)
    durable_ownership_released = property(lambda self: False)
    operational_fencing_verified = property(lambda self: False)


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError("Invalid reference identity")


def _digest(value):
    if (
        type(value) is not str
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError("Invalid SHA-256 reference")


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class RemediationCoordinationReference(_OwnershipReferenceOnly):
    remediation: Layer2RemediationReference
    operation_id: str
    observer_id: str
    observed_at: datetime
    evidence_sha256: str
    ownership_evidence_sha256: str
    readiness_evidence_sha256: str
    ownership_inventory_complete: bool | None
    competing_operations_excluded: bool | None
    target_quarantine_retained: bool | None
    target_participation_excluded: bool | None
    active_component_preserved: bool | None
    remediation_plan_consistent: bool | None
    rollback_reference_consistent: bool | None
    quarantine_release_deferred: bool | None

    def __post_init__(self):
        if type(self.remediation) is not Layer2RemediationReference:
            raise TypeError("Invalid remediation reference")

        _identity(self.operation_id)
        _identity(self.observer_id)

        for name in (
            "evidence_sha256",
            "ownership_evidence_sha256",
            "readiness_evidence_sha256",
        ):
            _digest(getattr(self, name))

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        for name in COORDINATION_ASSERTIONS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError("Invalid coordination assertion")


@dataclass(frozen=True, slots=True)
class RemediationOwnershipAssessment(_OwnershipReferenceOnly):
    state: RemediationOwnershipState
    reason_codes: tuple[str, ...]
    operation_id: str
    reference: Layer2RemediationReference | None = None

    @property
    def reviewable(self):
        return (
            self.state is
                RemediationOwnershipState.REVIEWABLE_REFERENCE
            and self.reference is not None
        )


def assess_remediation_ownership(
    record,
    target,
    active,
    *,
    operation_id,
    reference,
    expected_remediation_id,
    expected_recovery_id,
    expected_strategy_generation,
    expected_policy_version,
    expected_configuration_sha256,
    expected_policy_reference_sha256,
    target_health,
    expected_target_health,
    active_health,
    expected_active_health,
    readiness,
    expected_readiness,
    expected_readiness_observer,
    ownership,
    expected_ownership,
    coordination,
    expected_coordination,
    expected_ownership_observer,
    expected_coordination_observer,
    evaluated_at,
    maximum_age,
):
    """Reassess remediation eligibility and shared ownership references."""

    for value in (
        operation_id,
        expected_ownership_observer,
        expected_coordination_observer,
    ):
        _identity(value)

    evaluated_at = _utc(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid evidence freshness threshold")

    if (
        type(record) is not RemediationRecord
        or type(target) is not SecurityComponent
        or type(active) is not SecurityComponent
    ):
        raise TypeError("Invalid remediation snapshots")

    record, target, active = (
        replace(record), replace(target), replace(active)
    )

    prior = assess_remediation_eligibility(
        record,
        target,
        active,
        reference=reference,
        expected_remediation_id=expected_remediation_id,
        expected_recovery_id=expected_recovery_id,
        expected_strategy_generation=expected_strategy_generation,
        expected_policy_version=expected_policy_version,
        expected_configuration_sha256=expected_configuration_sha256,
        expected_policy_reference_sha256=
            expected_policy_reference_sha256,
        target_health=target_health,
        expected_target_health=expected_target_health,
        active_health=active_health,
        expected_active_health=expected_active_health,
        readiness=readiness,
        expected_readiness=expected_readiness,
        expected_readiness_observer=expected_readiness_observer,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    rejected, conflicting, stale, insufficient = [], [], [], []

    buckets = {
        "REJECTED": rejected,
        "CONFLICTING": conflicting,
        "STALE": stale,
        "INSUFFICIENT_EVIDENCE": insufficient,
    }

    if prior.state is not RemediationEligibilityState.REVIEWABLE_REFERENCE:
        buckets[prior.state.value].extend(
            "ELIGIBILITY:"+reason for reason in prior.reason_codes
        )

    if (
        operation_id != expected_remediation_id
        or operation_id != record.remediation_id
    ):
        conflicting.append("OPERATION_REMEDIATION_ID_MISMATCH")

    health_observers = {
        observation.observer_id
        for health in (
            target_health,
            expected_target_health,
            active_health,
            expected_active_health,
        )
        if health is not None
        for observation in health.observations
    }

    observer_ids = (
        expected_readiness_observer,
        expected_ownership_observer,
        expected_coordination_observer,
    )

    if (
        len(set(observer_ids)) != len(observer_ids)
        or expected_ownership_observer in health_observers
        or expected_coordination_observer in health_observers
    ):
        rejected.append("COORDINATION_OBSERVER_COLLISION")

    def freshness(label, timestamp):
        if timestamp > evaluated_at:
            rejected.append(label+"_FUTURE")
        elif evaluated_at-timestamp >= maximum_age:
            stale.append(label+"_STALE")

    def compare(label, supplied, expected, model):
        if type(expected) is not model:
            raise TypeError("Invalid expected "+label)

        if supplied is None:
            insufficient.append(label+"_MISSING")
            return (("EXPECTED_"+label, expected),)

        if type(supplied) is not model:
            raise TypeError("Invalid supplied "+label)

        if supplied != expected:
            conflicting.append(label+"_REFERENCE_MISMATCH")

        return (
            ("SUPPLIED_"+label, supplied),
            ("EXPECTED_"+label, expected),
        )

    participating_ids = {
        target.component_id,
        active.component_id,
    }

    inventories = compare(
        "OWNERSHIP",
        ownership,
        expected_ownership,
        OwnershipInventoryReference,
    )

    for label, item in inventories:
        freshness(label, item.observed_at)

        if item.observer_id != expected_ownership_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        if item.observed_at < expected_readiness.observed_at:
            rejected.append(label+"_PREDATES_READINESS")

        for claim in item.claims:
            # Reuse of the proposed operation ID is treated
            # as a conflict, even for unrelated components.
            if claim.operation_id == operation_id:
                conflicting.append(
                    label+"_OPERATION_ID_ALREADY_PRESENT"
                )

            claimed_ids = {
                component.component_id
                for component in claim.components
            }

            # Compare identity independently of generation
            # or snapshot fingerprint to catch stale claims.
            if participating_ids & claimed_ids:
                conflicting.append(
                    label+"_COMPETING_"
                    +claim.operation_kind.value
                    +"_CLAIM"
                )

    for label, item in compare(
        "COORDINATION",
        coordination,
        expected_coordination,
        RemediationCoordinationReference,
    ):
        freshness(label, item.observed_at)

        if (
            reference is not None
            and item.remediation != reference
        ):
            conflicting.append(label+"_REMEDIATION_MISMATCH")

        if (
            item.operation_id != operation_id
            or item.remediation.remediation_id
                != expected_remediation_id
            or item.remediation.recovery_id
                != expected_recovery_id
        ):
            conflicting.append(label+"_IDENTITY_MISMATCH")

        if item.observer_id != expected_coordination_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        if (
            item.ownership_evidence_sha256
            != expected_ownership.evidence_sha256
        ):
            conflicting.append(label+"_OWNERSHIP_EVIDENCE_MISMATCH")

        if (
            item.readiness_evidence_sha256
            != expected_readiness.evidence_sha256
        ):
            conflicting.append(label+"_READINESS_EVIDENCE_MISMATCH")

        if (
            item.observed_at < expected_readiness.observed_at
            or any(
                inventory.observed_at > item.observed_at
                for _, inventory in inventories
            )
        ):
            rejected.append(label+"_INVALID_CHRONOLOGY")

        for name in COORDINATION_ASSERTIONS:
            assertion = getattr(item, name)

            if assertion is False:
                rejected.append(label+"_"+name.upper()+"_FALSE")

            elif assertion is None:
                insufficient.append(label+"_"+name.upper()+"_UNKNOWN")

    if rejected:
        state = RemediationOwnershipState.REJECTED
    elif conflicting:
        state = RemediationOwnershipState.CONFLICTING
    elif stale:
        state = RemediationOwnershipState.STALE
    elif insufficient:
        state = RemediationOwnershipState.INSUFFICIENT_EVIDENCE
    else:
        return RemediationOwnershipAssessment(
            RemediationOwnershipState.REVIEWABLE_REFERENCE,
            ("REMEDIATION_OWNERSHIP_REFERENCE_REVIEWABLE",),
            operation_id,
            reference,
        )

    return RemediationOwnershipAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
        operation_id,
    )
