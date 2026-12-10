"""Layer 2 offline ASLFR architecture compatibility contracts.

No recovery execution, ownership reservation, fencing, health
authentication or component mutation is performed by this module.
"""

from dataclasses import dataclass, replace
from enum import StrEnum

from backend.app.core.component_manager import (
    SecurityComponent,
    ComponentRole,
    Formation as RuntimeFormation,
)

from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
    get_component_formation,
)


ASLFR_CONTRACT_VERSION = 1
MAX_GENERATION = 2**63 - 1


class PairAssessmentState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _ReferenceOnly:
    __slots__ = ()

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def human_review_required(self):
        return True

    @property
    def execution_authorized(self):
        return False

    @property
    def recovery_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False

    @property
    def standby_promotion_authorized(self):
        return False

    @property
    def fencing_authorized(self):
        return False

    @property
    def component_mutation_authorized(self):
        return False

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def durable_ownership_verified(self):
        return False

    @property
    def operational_eligibility_established(self):
        return False

    @property
    def live_segmentation_verified(self):
        return False


@dataclass(frozen=True, slots=True)
class RecoveryComponentReference(_ReferenceOnly):
    component_id: str
    formation: Formation
    generation: int
    snapshot_sha256: str

    def __post_init__(self):
        if type(self.component_id) is not str:
            raise ValueError("Invalid component identity")

        if type(self.formation) is not Formation:
            raise ValueError("Invalid formation")

        allowed = {
            f"L2-{self.formation.value}-ACTIVE",
            f"L2-{self.formation.value}-STANDBY",
        }

        if self.component_id not in allowed:
            raise ValueError("Layer 2 component identity mismatch")

        if get_component_formation(
            self.component_id
        ) is not self.formation:
            raise ValueError("Formation binding mismatch")

        if (
            type(self.generation) is not int
            or not 0 <= self.generation <= MAX_GENERATION
        ):
            raise ValueError("Invalid component generation")

        if (
            type(self.snapshot_sha256) is not str
            or len(self.snapshot_sha256) != 64
            or any(
                char not in "0123456789abcdef"
                for char in self.snapshot_sha256
            )
        ):
            raise ValueError("Invalid snapshot fingerprint")


def reference_from_snapshot(component):
    """Capture detached descriptive identity, not live trust."""

    if type(component) is not SecurityComponent:
        raise TypeError("Expected SecurityComponent")

    component = replace(component)

    if type(component.layer_id) is not int or component.layer_id != 2:
        raise ValueError("Expected Layer 2 component")

    if type(component.formation) is not RuntimeFormation:
        raise ValueError("Invalid runtime formation")

    formation = {
        RuntimeFormation.PRIMARY: Formation.PRIMARY,
        RuntimeFormation.SECONDARY: Formation.SECONDARY,
    }[component.formation]

    return RecoveryComponentReference(
        component.component_id,
        formation,
        component.component_generation,
        component_snapshot_fingerprint(component),
    )


@dataclass(frozen=True, slots=True)
class RecoveryPairReference(_ReferenceOnly):
    active: RecoveryComponentReference
    standby: RecoveryComponentReference

    def __post_init__(self):
        if (
            type(self.active) is not RecoveryComponentReference
            or type(self.standby) is not RecoveryComponentReference
        ):
            raise TypeError("Invalid component references")

        if self.active.component_id == self.standby.component_id:
            raise ValueError("Distinct component identities required")

        if self.active.formation is not self.standby.formation:
            raise ValueError("Cross-formation recovery prohibited")


@dataclass(frozen=True, slots=True)
class RecoveryPairAssessment(_ReferenceOnly):
    state: PairAssessmentState
    reason_codes: tuple[str, ...]
    pair: RecoveryPairReference | None = None

    @property
    def reference_consistent(self):
        return (
            self.state is PairAssessmentState.CURRENT_REFERENCE
            and self.pair is not None
        )


def assess_recovery_pair(active, standby, *, reference):
    """Check structural compatibility against an independent reference.

    Health, current durable generations, recovery eligibility and
    ownership must be assessed independently in subsequent stages.
    """

    if type(reference) is not RecoveryPairReference:
        raise TypeError("Expected RecoveryPairReference")

    if active is None or standby is None:
        return RecoveryPairAssessment(
            PairAssessmentState.INSUFFICIENT_EVIDENCE,
            ("MISSING_COMPONENT_SNAPSHOT",),
        )

    if (
        type(active) is not SecurityComponent
        or type(standby) is not SecurityComponent
    ):
        raise TypeError("Expected component snapshots")

    active = replace(active)
    standby = replace(standby)

    try:
        actual_active = reference_from_snapshot(active)
        actual_standby = reference_from_snapshot(standby)
    except (ValueError, TypeError, KeyError):
        return RecoveryPairAssessment(
            PairAssessmentState.REJECTED,
            ("INVALID_LAYER2_COMPONENT",),
        )

    rejected = []

    if active.component_id == standby.component_id:
        rejected.append("IDENTICAL_COMPONENTS")

    if active.formation is not standby.formation:
        rejected.append("CROSS_FORMATION_PAIR")

    if active.function != standby.function:
        rejected.append("FUNCTION_MISMATCH")

    if (
        active.role is not ComponentRole.ACTIVE
        or standby.role is not ComponentRole.STANDBY
    ):
        rejected.append("ROLE_MISMATCH")

    if active.standby_for is not None:
        rejected.append("ACTIVE_STANDBY_BINDING_INVALID")

    if standby.standby_for != active.component_id:
        rejected.append("STANDBY_ASSIGNMENT_MISMATCH")

    if (
        actual_active.generation >= MAX_GENERATION
        or actual_standby.generation >= MAX_GENERATION
    ):
        rejected.append("GENERATION_EXHAUSTED")

    if rejected:
        return RecoveryPairAssessment(
            PairAssessmentState.REJECTED,
            tuple(rejected),
        )

    conflicts = []

    if actual_active != reference.active:
        conflicts.append("ACTIVE_REFERENCE_MISMATCH")

    if actual_standby != reference.standby:
        conflicts.append("STANDBY_REFERENCE_MISMATCH")

    if conflicts:
        return RecoveryPairAssessment(
            PairAssessmentState.CONFLICTING,
            tuple(conflicts),
        )

    return RecoveryPairAssessment(
        PairAssessmentState.CURRENT_REFERENCE,
        ("CURRENT_RECOVERY_PAIR_REFERENCE",),
        reference,
    )
