"""Fixed analyst review codes and evidence explanations; no executable actions."""
from dataclasses import dataclass, field
from enum import Enum
from backend.app.core.ai_input_guard import validate_input
from backend.app.core.ai_output_validation import analyze_validated
from backend.app.core.ai_provider_lifecycle import detached_configuration
from backend.app.core.ai_telemetry import request_fingerprint
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, RiskLevel


class ReviewCode(Enum):
    REVIEW_EVENT_CONTEXT = 'review_event_context'
    REVIEW_HEALTH_REFERENCE = 'review_health_reference'
    REVIEW_POLICY_REFERENCE = 'review_policy_reference'
    REVIEW_INTEGRITY_REFERENCE = 'review_integrity_reference'
    REVIEW_OWNERSHIP_REFERENCE = 'review_ownership_reference'


_CODES = {EvidenceKind.SECURITY_EVENT: ReviewCode.REVIEW_EVENT_CONTEXT,
          EvidenceKind.HEALTH: ReviewCode.REVIEW_HEALTH_REFERENCE,
          EvidenceKind.POLICY: ReviewCode.REVIEW_POLICY_REFERENCE,
          EvidenceKind.INTEGRITY: ReviewCode.REVIEW_INTEGRITY_REFERENCE,
          EvidenceKind.OWNERSHIP: ReviewCode.REVIEW_OWNERSHIP_REFERENCE}


@dataclass(frozen=True, slots=True)
class RecommendationReference:
    code: ReviewCode
    evidence_id: str
    layer: int


@dataclass(frozen=True, slots=True)
class RecommendationReport:
    metadata_sha256: str
    configuration_revision: int
    outcome: AdvisoryOutcome
    recommendations: tuple[RecommendationReference, ...]
    risk: RiskLevel = field(default=RiskLevel.UNKNOWN, init=False)
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)


def recommend_defensive_review(projection, configuration, evaluated_at):
    req = validate_input(projection, evaluated_at)
    cfg = detached_configuration(configuration)
    if req.task is not AnalysisTask.DEFENSIVE_RECOMMENDATION:
        raise ValueError('Defensive recommendation task required')
    advisory = analyze_validated(projection, cfg, evaluated_at).advisory
    items = ()
    if advisory.outcome is AdvisoryOutcome.REVIEW_REQUIRED:
        refs = {r.reference_id: r for r in req.evidence}
        items = tuple(RecommendationReference(_CODES[refs[i].kind], i, refs[i].layer)
                      for i in advisory.evidence_ids)
    return RecommendationReport(request_fingerprint(req), cfg.revision, advisory.outcome, items)
