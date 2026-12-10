"""Layer 2 ASLFR integrated offline reference assessment.

This facade recomputes the complete evidence chain. It cannot
execute recovery, reserve ownership, modify network state,
authenticate observations or write operational journals.
"""

from dataclasses import dataclass, replace
from enum import StrEnum

from backend.app.core.component_manager import SecurityComponent

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_contracts import (
    RecoveryPairReference,
)

from backend.app.core.layer2_aslfr_reconciliation import (
    ReconciliationState,
    assess_recovery_reconciliation,
    reference_fingerprint,
)


INTEGRATION_SCHEMA_VERSION = 1


class IntegrationState(StrEnum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


@dataclass(frozen=True, slots=True)
class IntegratedASLFRReference:
    operation_id: str
    state: IntegrationState
    reason_codes: tuple[str, ...]
    pair: RecoveryPairReference | None = None
    reconciliation_sha256: str | None = None

    @property
    def reviewable(self):
        return (
            self.state is IntegrationState.REVIEWABLE_REFERENCE
            and self.pair is not None
            and self.reconciliation_sha256 is not None
        )

    @property
    def reference_sha256(self):
        return reference_fingerprint(
            "INTEGRATED_ASLFR_REFERENCE",
            self,
        )

    reference_decision = property(
        lambda self: ReferenceDecision.DENY
    )

    human_review_required = property(lambda self: True)
    execution_authorized = property(lambda self: False)
    recovery_authorized = property(lambda self: False)
    automatic_recovery_authorized = property(lambda self: False)
    automatic_failover_authorized = property(lambda self: False)
    ownership_acquisition_authorized = property(lambda self: False)
    ownership_release_authorized = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    fencing_authorized = property(lambda self: False)
    operational_fencing_verified = property(lambda self: False)
    component_mutation_authorized = property(lambda self: False)
    standby_promotion_authorized = property(lambda self: False)
    network_mutation_authorized = property(lambda self: False)
    firewall_modification_authorized = property(lambda self: False)
    routing_modification_authorized = property(lambda self: False)
    communication_authorized = property(lambda self: False)
    durable_journal_write_authorized = property(lambda self: False)
    journal_mutation_authorized = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    operational_eligibility_established = property(lambda self: False)
    operational_reconciliation_established = property(lambda self: False)
    operational_continuity_established = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)
    live_topology_verified = property(lambda self: False)
    compromise_confirmed = property(lambda self: False)


def assess_integrated_aslfr(
    active,
    standby,
    *,
    operation_id,
    pair_reference,
    active_health,
    standby_health,
    expected_active_health,
    expected_standby_health,
    ownership,
    expected_ownership,
    fencing,
    expected_fencing,
    expected_ownership_observer,
    expected_fencing_observer,
    continuity,
    expected_continuity,
    expected_continuity_observer,
    journal,
    expected_journal,
    expected_journal_observer,
    evaluated_at,
    maximum_age,
):
    """Return an integrated reference, never operational authority."""

    if (
        type(active) is not SecurityComponent
        or type(standby) is not SecurityComponent
    ):
        raise TypeError("Invalid component snapshots")

    active_snapshot = replace(active)
    standby_snapshot = replace(standby)

    result = assess_recovery_reconciliation(
        active_snapshot,
        standby_snapshot,
        operation_id=operation_id,
        pair_reference=pair_reference,
        active_health=active_health,
        standby_health=standby_health,
        expected_active_health=expected_active_health,
        expected_standby_health=expected_standby_health,
        ownership=ownership,
        expected_ownership=expected_ownership,
        fencing=fencing,
        expected_fencing=expected_fencing,
        expected_ownership_observer=expected_ownership_observer,
        expected_fencing_observer=expected_fencing_observer,
        continuity=continuity,
        expected_continuity=expected_continuity,
        expected_continuity_observer=expected_continuity_observer,
        journal=journal,
        expected_journal=expected_journal,
        expected_journal_observer=expected_journal_observer,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    state = IntegrationState(result.state.value)

    if result.state is ReconciliationState.REVIEWABLE_REFERENCE:
        if (
            not result.reviewable
            or result.operation_id != operation_id
            or result.pair != pair_reference
            or result.reference_decision is not ReferenceDecision.DENY
            or result.operational_evidence_authenticated
            or result.recovery_authorized
            or result.durable_journal_write_authorized
        ):
            return IntegratedASLFRReference(
                operation_id,
                IntegrationState.REJECTED,
                ("INVALID_RECONCILIATION_CONTRACT",),
            )

        return IntegratedASLFRReference(
            operation_id,
            state,
            result.reason_codes,
            result.pair,
            result.journal_sha256,
        )

    return IntegratedASLFRReference(
        operation_id,
        state,
        result.reason_codes,
    )
