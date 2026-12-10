"""Final offline Layer 2 CADR integration boundary.

A reviewable result is not execution permission. This module
does not activate strategies, acquire ownership, write durable
journals, modify configuration or communicate with network tools.
"""

from dataclasses import dataclass
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_cadr_contracts import (
    Layer2RotationReference,
)

from backend.app.core.layer2_cadr_reconciliation import (
    RotationReconciliationState,
    assess_rotation_reconciliation,
)


CADR_INTEGRATION_VERSION = 1


class IntegratedRotationState(StrEnum):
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
    routing_modification_authorized = property(lambda self: False)
    communication_authorized = property(lambda self: False)
    ownership_acquisition_authorized = property(lambda self: False)
    ownership_release_authorized = property(lambda self: False)
    rollback_execution_authorized = property(lambda self: False)
    durable_journal_write_authorized = property(lambda self: False)
    journal_mutation_authorized = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    durable_revision_verified = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    operational_eligibility_established = property(lambda self: False)
    operational_coordination_established = property(lambda self: False)
    operational_continuity_established = property(lambda self: False)
    operational_reconciliation_established = property(lambda self: False)
    operational_rate_limit_enforced = property(lambda self: False)
    operational_rotation_completed = property(lambda self: False)
    live_configuration_verified = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)
    live_topology_verified = property(lambda self: False)
    live_policy_verified = property(lambda self: False)


@dataclass(frozen=True, slots=True)
class IntegratedRotationAssessment(_ReferenceOnly):
    state: IntegratedRotationState
    reason_codes: tuple[str, ...]
    operation_id: str
    reference: Layer2RotationReference | None = None
    journal_sha256: str | None = None

    def __post_init__(self):
        if type(self.state) is not IntegratedRotationState:
            raise TypeError("Invalid integrated state")

        if (
            type(self.operation_id) is not str
            or not 1 <= len(self.operation_id) <= 256
            or any(
                not 33 <= ord(char) <= 126
                for char in self.operation_id
            )
        ):
            raise ValueError("Invalid operation identity")

        if (
            type(self.reason_codes) is not tuple
            or not self.reason_codes
            or any(
                type(reason) is not str or not reason
                for reason in self.reason_codes
            )
        ):
            raise ValueError("Invalid assessment reasons")

        if self.state is IntegratedRotationState.REVIEWABLE_REFERENCE:
            if type(self.reference) is not Layer2RotationReference:
                raise ValueError("Missing rotation reference")

            if self.reference.operation_id != self.operation_id:
                raise ValueError("Operation identity mismatch")

            if (
                type(self.journal_sha256) is not str
                or len(self.journal_sha256) != 64
                or any(
                    char not in "0123456789abcdef"
                    for char in self.journal_sha256
                )
            ):
                raise ValueError("Invalid journal fingerprint")

        elif self.reference is not None or self.journal_sha256 is not None:
            raise ValueError(
                "Non-reviewable result cannot expose accepted references"
            )

    @property
    def reviewable(self):
        return (
            self.state is IntegratedRotationState.REVIEWABLE_REFERENCE
            and self.reference is not None
            and self.journal_sha256 is not None
        )


def assess_integrated_rotation(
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
    continuity,
    expected_continuity,
    expected_continuity_observer,
    journal,
    expected_journal,
    expected_journal_observer,
    evaluated_at,
    maximum_age,
):
    """Evaluate the complete offline CADR reference chain."""

    prior = assess_rotation_reconciliation(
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
        ownership=ownership,
        expected_ownership=expected_ownership,
        coordination=coordination,
        expected_coordination=expected_coordination,
        expected_ownership_observer=expected_ownership_observer,
        expected_coordination_observer=expected_coordination_observer,
        continuity=continuity,
        expected_continuity=expected_continuity,
        expected_continuity_observer=expected_continuity_observer,
        journal=journal,
        expected_journal=expected_journal,
        expected_journal_observer=expected_journal_observer,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    state = IntegratedRotationState(prior.state.value)

    if (
        prior.reference_decision is not ReferenceDecision.DENY
        or prior.execution_authorized is not False
        or prior.rotation_authorized is not False
        or prior.human_review_required is not True
    ):
        return IntegratedRotationAssessment(
            IntegratedRotationState.REJECTED,
            ("UPSTREAM_AUTHORITY_BOUNDARY_VIOLATION",),
            operation_id,
        )

    if prior.state is not RotationReconciliationState.REVIEWABLE_REFERENCE:
        return IntegratedRotationAssessment(
            state,
            tuple(
                "RECONCILIATION:"+reason
                for reason in prior.reason_codes
            ),
            operation_id,
        )

    if (
        not prior.reviewable
        or prior.operation_id != operation_id
        or prior.reference != reference
        or journal is None
        or prior.journal_sha256 != journal.journal_sha256
    ):
        return IntegratedRotationAssessment(
            IntegratedRotationState.CONFLICTING,
            ("INTEGRATED_REFERENCE_BINDING_MISMATCH",),
            operation_id,
        )

    return IntegratedRotationAssessment(
        IntegratedRotationState.REVIEWABLE_REFERENCE,
        ("COMPLETE_CADR_REFERENCE_CHAIN_REVIEWABLE",),
        operation_id,
        prior.reference,
        prior.journal_sha256,
    )
