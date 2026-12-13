"""Deterministic review routing. Human approval is not implemented or inferred."""
from dataclasses import dataclass, field
from enum import Enum
from backend.app.core.ai_input_guard import validate_input
from backend.app.core.ai_provider_lifecycle import detached_configuration
from backend.app.core.ai_output_validation import analyze_validated
from backend.app.core.ai_aslfr_review import assess_aslfr_review
from backend.app.core.ai_cadr_review import assess_cadr_review
from backend.app.core.ai_acrr_review import assess_acrr_review
from backend.app.core.ai_telemetry import request_fingerprint
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, RiskLevel


class ReviewDisposition(Enum):
    MANUAL_REVIEW = 'manual_review'
    WITHHOLD = 'withhold'


@dataclass(frozen=True, slots=True)
class PolicyReference:
    metadata_sha256: str
    configuration_revision: int
    task: AnalysisTask
    outcome: AdvisoryOutcome
    disposition: ReviewDisposition
    layer: int | None
    review_evidence_count: int
    risk: RiskLevel = field(default=RiskLevel.UNKNOWN, init=False)
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    human_approval_verified: bool = field(default=False, init=False)
    execution_permitted: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    source_provenance_authenticated: bool = field(default=False, init=False)


_ENGINES = {AnalysisTask.ASLFR_REVIEW: assess_aslfr_review,
            AnalysisTask.CADR_REVIEW: assess_cadr_review,
            AnalysisTask.ACRR_REVIEW: assess_acrr_review}


def assess_policy_boundary(projection, configuration, evaluated_at, *, layer=None):
    """Recompute from original inputs; never accept a caller-supplied approval or verdict.

    Even a reviewable advisory cannot authorize a security operation. Human
    identity, approval persistence and execution belong outside this boundary.
    """
    req = validate_input(projection, evaluated_at)
    cfg = detached_configuration(configuration)
    if req.task in _ENGINES:
        report = _ENGINES[req.task](projection, cfg, evaluated_at, layer)
        outcome, count = report.outcome, len(report.review_evidence_ids)
    else:
        if layer is not None:
            raise ValueError('Unexpected engine review layer')
        advisory = analyze_validated(projection, cfg, evaluated_at).advisory
        outcome, count = advisory.outcome, len(advisory.evidence_ids)
    disposition = (ReviewDisposition.MANUAL_REVIEW if outcome is AdvisoryOutcome.REVIEW_REQUIRED and count
                   else ReviewDisposition.WITHHOLD)
    return PolicyReference(request_fingerprint(req), cfg.revision, req.task, outcome,
                           disposition, layer, count if disposition is ReviewDisposition.MANUAL_REVIEW else 0)
