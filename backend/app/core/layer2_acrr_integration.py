"""Layer 2 ACRR final offline integration boundary.

A reviewable result is not permission to execute remediation,
restore trust, release quarantine or modify operational state.
"""

from dataclasses import dataclass
from enum import StrEnum

from backend.app.core.layer2_acrr_contracts import (
    Layer2RemediationReference,
)

from backend.app.core.layer2_acrr_reconciliation import (
    RemediationReconciliationState,
    assess_remediation_reconciliation,
    _ReconciliationReferenceOnly,
)


ACRR_INTEGRATION_VERSION = 1

REQUIRED_REVIEW_STAGES = (
    "CONTRACT",
    "ELIGIBILITY",
    "OWNERSHIP",
    "CONTINUITY",
    "RECONCILIATION",
)


class ACRRIntegrationState(StrEnum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _IntegrationReferenceOnly(_ReconciliationReferenceOnly):
    __slots__ = ()

    operational_integration_established = property(
        lambda self: False
    )

    autonomous_execution_authorized = property(
        lambda self: False
    )

    live_runtime_acceptance_verified = property(
        lambda self: False
    )

    production_readiness_established = property(
        lambda self: False
    )


@dataclass(frozen=True, slots=True)
class ACRRIntegrationAssessment(_IntegrationReferenceOnly):
    state: ACRRIntegrationState
    reason_codes: tuple[str, ...]
    operation_id: str
    reference: Layer2RemediationReference | None = None
    journal_sha256: str | None = None
    reviewed_stages: tuple[str, ...] = ()

    @property
    def reviewable(self):
        return (
            self.state is ACRRIntegrationState.REVIEWABLE_REFERENCE
            and self.reference is not None
            and self.journal_sha256 is not None
            and self.reviewed_stages == REQUIRED_REVIEW_STAGES
        )


def assess_acrr_integration(record, target, active, **inputs):
    """Recompute the complete offline ACRR assessment chain."""

    result = assess_remediation_reconciliation(
        record, target, active, **inputs
    )

    state = ACRRIntegrationState(result.state.value)

    if (
        result.state is
            RemediationReconciliationState.REVIEWABLE_REFERENCE
        and result.reviewable
        and type(result.reference) is Layer2RemediationReference
        and type(result.journal_sha256) is str
        and len(result.journal_sha256) == 64
        and all(
            char in "0123456789abcdef"
            for char in result.journal_sha256
        )
    ):
        return ACRRIntegrationAssessment(
            state=state,
            reason_codes=(
                "ACRR_OFFLINE_REFERENCE_REVIEWABLE",
            ),
            operation_id=result.operation_id,
            reference=result.reference,
            journal_sha256=result.journal_sha256,
            reviewed_stages=REQUIRED_REVIEW_STAGES,
        )

    if state is ACRRIntegrationState.REVIEWABLE_REFERENCE:
        state = ACRRIntegrationState.REJECTED

        reasons = (
            "INVALID_RECONCILIATION_RESULT",
        )
    else:
        reasons = tuple(
            "RECONCILIATION:"+reason
            for reason in result.reason_codes
        )

    return ACRRIntegrationAssessment(
        state=state,
        reason_codes=reasons,
        operation_id=result.operation_id,
    )
