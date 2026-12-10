"""Offline Layer 2 CADR ownership and coordination references.

Shared ownership inventory comparison only. No durable claim,
lock acquisition, strategy transition, network mutation,
rollback execution or operational rotation authority.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_health import MAX_HEALTH_AGE

from backend.app.core.layer2_aslfr_ownership import (
    OwnershipInventoryReference,
)

from backend.app.core.layer2_cadr_contracts import (
    Layer2RotationReference,
)

from backend.app.core.layer2_cadr_health import (
    RotationEligibilityState,
    assess_rotation_eligibility,
)


CADR_OWNERSHIP_VERSION = 1


class RotationOwnershipState(StrEnum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _ReferenceOnly:
    __slots__ = ()

    reference_decision = property(
        lambda self: ReferenceDecision.DENY
    )

    human_review_required = property(lambda self: True)
    execution_authorized = property(lambda self: False)
    rotation_authorized = property(lambda self: False)
    automatic_rotation_authorized = property(lambda self: False)
    strategy_mutation_authorized = property(lambda self: False)
    configuration_mutation_authorized = property(lambda self: False)
    component_mutation_authorized = property(lambda self: False)
    network_mutation_authorized = property(lambda self: False)
    firewall_modification_authorized = property(lambda self: False)
    ownership_acquisition_authorized = property(lambda self: False)
    ownership_release_authorized = property(lambda self: False)
    rollback_execution_authorized = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    durable_revision_verified = property(lambda self: False)
    operational_coordination_established = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    operational_eligibility_established = property(lambda self: False)
    operational_rotation_completed = property(lambda self: False)
    live_configuration_verified = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)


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
class RotationCoordinationReference(_ReferenceOnly):
    rotation: Layer2RotationReference
    observer_id: str
    observed_at: datetime
    evidence_sha256: str
    expected_strategy_generation: int
    expected_component_generation: int
    preparation_consistent: bool | None
    current_revision_preserved: bool | None
    target_configuration_consistent: bool | None
    rollback_reference_consistent: bool | None
    ownership_inventory_complete: bool | None
    competing_transition_excluded: bool | None

    def __post_init__(self):
        if type(self.rotation) is not Layer2RotationReference:
            raise TypeError("Invalid rotation reference")

        _identity(self.observer_id)
        _digest(self.evidence_sha256)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        for name in (
            "expected_strategy_generation",
            "expected_component_generation",
        ):
            value = getattr(self, name)

            if (
                type(value) is not int
                or not 0 <= value <= 2**63-1
            ):
                raise ValueError("Invalid generation")

        if self.expected_strategy_generation == 0:
            raise ValueError("Invalid strategy generation")

        for name in (
            "preparation_consistent",
            "current_revision_preserved",
            "target_configuration_consistent",
            "rollback_reference_consistent",
            "ownership_inventory_complete",
            "competing_transition_excluded",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError("Invalid coordination assertion")


@dataclass(frozen=True, slots=True)
class RotationOwnershipAssessment(_ReferenceOnly):
    state: RotationOwnershipState
    reason_codes: tuple[str, ...]
    operation_id: str
    reference: Layer2RotationReference | None = None

    @property
    def reviewable(self):
        return (
            self.state is RotationOwnershipState.REVIEWABLE_REFERENCE
            and self.reference is not None
        )


def assess_rotation_ownership(
    current,
    target,
    component,
    *,
    operation_id,
    reference,
    expected_revision,
    expected_target_configuration_sha256,
    component_health,
    expected_component_health,
    readiness,
    expected_readiness,
    timing,
    expected_timing,
    expected_readiness_observer,
    expected_timing_observer,
    ownership,
    expected_ownership,
    coordination,
    expected_coordination,
    expected_ownership_observer,
    expected_coordination_observer,
    evaluated_at,
    maximum_age,
):
    """Recompute eligibility and reconcile shared operation claims."""

    _identity(operation_id)
    _identity(expected_ownership_observer)
    _identity(expected_coordination_observer)

    evaluated_at = _utc(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid evidence freshness threshold")

    eligibility = assess_rotation_eligibility(
        current,
        target,
        component,
        operation_id=operation_id,
        reference=reference,
        expected_revision=expected_revision,
        expected_target_configuration_sha256=
            expected_target_configuration_sha256,
        component_health=component_health,
        expected_component_health=expected_component_health,
        readiness=readiness,
        expected_readiness=expected_readiness,
        timing=timing,
        expected_timing=expected_timing,
        expected_readiness_observer=expected_readiness_observer,
        expected_timing_observer=expected_timing_observer,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    rejected = []
    conflicting = []
    stale = []
    insufficient = []

    buckets = {
        "REJECTED": rejected,
        "CONFLICTING": conflicting,
        "STALE": stale,
        "INSUFFICIENT_EVIDENCE": insufficient,
    }

    if (
        eligibility.state
        is not RotationEligibilityState.REVIEWABLE_REFERENCE
    ):
        buckets[eligibility.state.value].extend(
            "ELIGIBILITY:"+reason
            for reason in eligibility.reason_codes
        )

    observer_ids = (
        expected_readiness_observer,
        expected_timing_observer,
        expected_ownership_observer,
        expected_coordination_observer,
    )

    if len(set(observer_ids)) != len(observer_ids):
        rejected.append("COORDINATION_OBSERVER_COLLISION")

    def freshness(label, observed_at):
        if observed_at > evaluated_at:
            rejected.append(label+"_FUTURE")

        elif evaluated_at-observed_at >= maximum_age:
            stale.append(label+"_STALE")

    def compare(label, supplied, expected, model):
        if type(expected) is not model:
            raise TypeError("Invalid expected "+label)

        if supplied is None:
            insufficient.append(label+"_MISSING")

            return (
                ("EXPECTED_"+label, expected),
            )

        if type(supplied) is not model:
            raise TypeError("Invalid supplied "+label)

        if supplied != expected:
            conflicting.append(label+"_REFERENCE_MISMATCH")

        return (
            ("SUPPLIED_"+label, supplied),
            ("EXPECTED_"+label, expected),
        )

    component_id = component.component_id

    for label, inventory in compare(
        "OWNERSHIP",
        ownership,
        expected_ownership,
        OwnershipInventoryReference,
    ):
        if inventory.observer_id != expected_ownership_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        freshness(label, inventory.observed_at)

        for claim in inventory.claims:
            if claim.operation_id == operation_id:
                conflicting.append(
                    label+"_OPERATION_ID_REUSE"
                )

            for claimed_component in claim.components:
                if claimed_component.component_id == component_id:
                    conflicting.append(
                        label+"_COMPONENT_OWNERSHIP_CONFLICT:"
                        +claim.operation_kind.value
                    )

    for label, current_coordination in compare(
        "COORDINATION",
        coordination,
        expected_coordination,
        RotationCoordinationReference,
    ):
        rotation = current_coordination.rotation

        if (
            reference is not None
            and rotation != reference
        ):
            conflicting.append(label+"_ROTATION_MISMATCH")

        if rotation.operation_id != operation_id:
            conflicting.append(label+"_OPERATION_MISMATCH")

        if rotation.component.component_id != component_id:
            conflicting.append(label+"_COMPONENT_MISMATCH")

        if (
            current_coordination.expected_strategy_generation
            != expected_revision.strategy_generation
            or rotation.revision != expected_revision
        ):
            conflicting.append(label+"_REVISION_MISMATCH")

        if (
            current_coordination.expected_component_generation
            != component.component_generation
            or rotation.component.generation
            != component.component_generation
        ):
            conflicting.append(label+"_GENERATION_MISMATCH")

        if (
            rotation.target_configuration_sha256
            != expected_target_configuration_sha256
        ):
            conflicting.append(label+"_CONFIGURATION_MISMATCH")

        if (
            current_coordination.observer_id
            != expected_coordination_observer
        ):
            conflicting.append(label+"_OBSERVER_MISMATCH")

        freshness(label, current_coordination.observed_at)

        for name in (
            "preparation_consistent",
            "current_revision_preserved",
            "target_configuration_consistent",
            "rollback_reference_consistent",
            "ownership_inventory_complete",
            "competing_transition_excluded",
        ):
            value = getattr(current_coordination, name)

            if value is False:
                rejected.append(label+"_"+name.upper()+"_FALSE")

            elif value is None:
                insufficient.append(
                    label+"_"+name.upper()+"_UNKNOWN"
                )

    if rejected:
        state = RotationOwnershipState.REJECTED

    elif conflicting:
        state = RotationOwnershipState.CONFLICTING

    elif stale:
        state = RotationOwnershipState.STALE

    elif insufficient:
        state = RotationOwnershipState.INSUFFICIENT_EVIDENCE

    else:
        return RotationOwnershipAssessment(
            RotationOwnershipState.REVIEWABLE_REFERENCE,
            ("ROTATION_OWNERSHIP_REFERENCE_REVIEWABLE",),
            operation_id,
            reference,
        )

    return RotationOwnershipAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
        operation_id,
    )
