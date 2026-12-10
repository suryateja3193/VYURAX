"""Offline Layer 2 CADR compatibility contracts.

Strategy rotation references only. No strategy activation,
configuration mutation, durable ownership acquisition,
network enforcement or operational authorization.
"""

from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import StrEnum

from backend.app.core.cadr_engine import (
    DefensiveStrategy,
    RotationStatus,
)

from backend.app.core.cadr_strategy_evidence import (
    strategy_snapshot_fingerprint,
)

from backend.app.core.component_manager import (
    SecurityComponent,
    ComponentRole,
)

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
)

from backend.app.core.layer2_aslfr_contracts import (
    RecoveryComponentReference,
    reference_from_snapshot,
)


CADR_CONTRACT_VERSION = 1
MAX_GENERATION = 2**63 - 1


class RotationContractState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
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
    durable_revision_verified = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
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


def _generation(value, minimum=0):
    if (
        type(value) is not int
        or not minimum <= value <= MAX_GENERATION
    ):
        raise ValueError("Invalid strategy generation")


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class Layer2StrategyReference(_ReferenceOnly):
    strategy_id: str
    formation: Formation
    snapshot_sha256: str

    def __post_init__(self):
        _identity(self.strategy_id)
        _digest(self.snapshot_sha256)

        if type(self.formation) is not Formation:
            raise ValueError("Invalid formation")


def reference_from_strategy(strategy):
    """Capture a detached strategy identity and fingerprint."""

    if type(strategy) is not DefensiveStrategy:
        raise TypeError("Expected DefensiveStrategy")

    strategy = deepcopy(strategy)

    if type(strategy.layer_id) is not int or strategy.layer_id != 2:
        raise ValueError("Expected Layer 2 strategy")

    if (
        type(strategy.formation) is not str
        or strategy.formation not in ("primary", "secondary")
    ):
        raise ValueError("Invalid strategy formation")

    return Layer2StrategyReference(
        strategy.strategy_id,
        Formation(strategy.formation.upper()),
        strategy_snapshot_fingerprint(strategy),
    )


@dataclass(frozen=True, slots=True)
class Layer2StrategyRevision(_ReferenceOnly):
    formation: Formation
    strategy_generation: int
    active_strategy: Layer2StrategyReference
    configuration_sha256: str
    updated_at: datetime

    def __post_init__(self):
        if type(self.formation) is not Formation:
            raise ValueError("Invalid revision formation")

        _generation(self.strategy_generation, minimum=1)
        _digest(self.configuration_sha256)

        if type(self.active_strategy) is not Layer2StrategyReference:
            raise TypeError("Invalid active strategy reference")

        if self.active_strategy.formation is not self.formation:
            raise ValueError("Revision formation mismatch")

        object.__setattr__(
            self, "updated_at", _utc(self.updated_at)
        )

    @property
    def layer_id(self):
        return 2


@dataclass(frozen=True, slots=True)
class Layer2RotationReference(_ReferenceOnly):
    operation_id: str
    revision: Layer2StrategyRevision
    current: Layer2StrategyReference
    target: Layer2StrategyReference
    component: RecoveryComponentReference
    target_configuration_sha256: str

    def __post_init__(self):
        _identity(self.operation_id)
        _digest(self.target_configuration_sha256)

        for item, expected in (
            (self.revision, Layer2StrategyRevision),
            (self.current, Layer2StrategyReference),
            (self.target, Layer2StrategyReference),
            (self.component, RecoveryComponentReference),
        ):
            if type(item) is not expected:
                raise TypeError("Invalid rotation reference")

        if self.current.strategy_id == self.target.strategy_id:
            raise ValueError("Same-strategy rotation prohibited")

        if (
            self.current.formation is not self.target.formation
            or self.current.formation is not self.component.formation
            or self.current.formation is not self.revision.formation
        ):
            raise ValueError("Cross-formation rotation prohibited")

        if self.revision.active_strategy != self.current:
            raise ValueError("Active revision binding mismatch")

        if self.revision.strategy_generation >= MAX_GENERATION-1:
            raise ValueError("Successor generation exhausted")


@dataclass(frozen=True, slots=True)
class RotationContractAssessment(_ReferenceOnly):
    state: RotationContractState
    reason_codes: tuple[str, ...]
    reference: Layer2RotationReference | None = None

    @property
    def reference_consistent(self):
        return (
            self.state is RotationContractState.CURRENT_REFERENCE
            and self.reference is not None
        )


def assess_rotation_contract(
    current,
    target,
    component,
    *,
    operation_id,
    reference,
    expected_revision,
    expected_target_configuration_sha256,
    evaluated_at,
):
    """Recompute strategy, component and revision references."""

    _identity(operation_id)
    _digest(expected_target_configuration_sha256)
    evaluated_at = _utc(evaluated_at)

    if type(expected_revision) is not Layer2StrategyRevision:
        raise TypeError("Invalid expected strategy revision")

    if (
        type(current) is not DefensiveStrategy
        or type(target) is not DefensiveStrategy
        or type(component) is not SecurityComponent
    ):
        raise TypeError("Invalid rotation snapshot")

    if reference is not None and type(reference) is not Layer2RotationReference:
        raise TypeError("Invalid supplied rotation reference")

    current = deepcopy(current)
    target = deepcopy(target)
    component = replace(component)

    rejected = []
    conflicting = []
    insufficient = []

    try:
        current_ref = reference_from_strategy(current)
        target_ref = reference_from_strategy(target)
        component_ref = reference_from_snapshot(component)

    except (TypeError, ValueError):
        return RotationContractAssessment(
            RotationContractState.REJECTED,
            ("INVALID_LAYER2_SNAPSHOT",),
        )

    if current_ref.strategy_id == target_ref.strategy_id:
        rejected.append("SAME_STRATEGY")

    if (
        current_ref.formation is not target_ref.formation
        or current_ref.formation is not component_ref.formation
        or current_ref.formation is not expected_revision.formation
    ):
        rejected.append("FORMATION_MISMATCH")

    if current.status is not RotationStatus.ACTIVE:
        rejected.append("CURRENT_STRATEGY_NOT_ACTIVE")

    if target.status is not RotationStatus.INACTIVE:
        rejected.append("TARGET_STRATEGY_NOT_INACTIVE")

    if current.verified is not True:
        rejected.append("CURRENT_STRATEGY_UNVERIFIED")

    if target.verified is not True:
        rejected.append("TARGET_STRATEGY_UNVERIFIED")

    if component.role is not ComponentRole.ACTIVE:
        rejected.append("COMPONENT_NOT_ACTIVE")

    if component.standby_for is not None:
        rejected.append("INVALID_ACTIVE_COMPONENT_ASSIGNMENT")

    if component.function != "network_segmentation":
        rejected.append("COMPONENT_FUNCTION_MISMATCH")

    if component_ref.generation >= MAX_GENERATION:
        rejected.append("COMPONENT_GENERATION_EXHAUSTED")

    if expected_revision.strategy_generation >= MAX_GENERATION-1:
        rejected.append("SUCCESSOR_GENERATION_EXHAUSTED")

    if expected_revision.updated_at > evaluated_at:
        rejected.append("FUTURE_REVISION")

    if expected_revision.active_strategy != current_ref:
        conflicting.append("CURRENT_REVISION_MISMATCH")

    if reference is None:
        insufficient.append("ROTATION_REFERENCE_MISSING")

    else:
        for actual, expected, reason in (
            (reference.operation_id, operation_id,
                "OPERATION_ID_MISMATCH"),
            (reference.revision, expected_revision,
                "REVISION_REFERENCE_MISMATCH"),
            (reference.current, current_ref,
                "CURRENT_STRATEGY_REFERENCE_MISMATCH"),
            (reference.target, target_ref,
                "TARGET_STRATEGY_REFERENCE_MISMATCH"),
            (reference.component, component_ref,
                "COMPONENT_REFERENCE_MISMATCH"),
            (
                reference.target_configuration_sha256,
                expected_target_configuration_sha256,
                "TARGET_CONFIGURATION_REFERENCE_MISMATCH",
            ),
        ):
            if actual != expected:
                conflicting.append(reason)

    if rejected:
        state = RotationContractState.REJECTED

    elif conflicting:
        state = RotationContractState.CONFLICTING

    elif insufficient:
        state = RotationContractState.INSUFFICIENT_EVIDENCE

    else:
        return RotationContractAssessment(
            RotationContractState.CURRENT_REFERENCE,
            ("ROTATION_COMPATIBILITY_REFERENCE_CURRENT",),
            reference,
        )

    return RotationContractAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+insufficient
        )),
    )
