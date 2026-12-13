"""ACRR analyst review routing from bounded metadata, not remediation readiness."""
from dataclasses import dataclass, field
from backend.app.core.ai_input_guard import validate_input
from backend.app.core.ai_output_validation import analyze_validated
from backend.app.core.ai_provider_lifecycle import detached_configuration
from backend.app.core.ai_telemetry import request_fingerprint
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, RiskLevel

_REQUIRED = frozenset((EvidenceKind.HEALTH, EvidenceKind.OWNERSHIP, EvidenceKind.SECURITY_EVENT, EvidenceKind.INTEGRITY, EvidenceKind.POLICY))


@dataclass(frozen=True, slots=True)
class ACRRReviewReference:
    metadata_sha256: str
    configuration_revision: int
    outcome: AdvisoryOutcome
    layer: int
    review_evidence_ids: tuple[str, ...]
    missing_kinds: tuple[EvidenceKind, ...]
    risk: RiskLevel = field(default=RiskLevel.UNKNOWN, init=False)
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    component_identity_verified: bool = field(default=False, init=False)
    formation_verified: bool = field(default=False, init=False)
    remediation_readiness_verified: bool = field(default=False, init=False)
    remediation_executed: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)


def assess_acrr_review(projection, configuration, evaluated_at, layer):
    req = validate_input(projection, evaluated_at)
    cfg = detached_configuration(configuration)
    if req.task is not AnalysisTask.ACRR_REVIEW:
        raise ValueError('ACRR review task required')
    if type(layer) is not int or not 1 <= layer <= 8:
        raise ValueError('Invalid review layer')
    if any(r.layer != layer for r in req.evidence):
        raise ValueError('Mixed or mismatched review layer')
    advisory = analyze_validated(projection, cfg, evaluated_at).advisory
    outcome, ids = advisory.outcome, ()
    missing = tuple(sorted(_REQUIRED-{r.kind for r in req.evidence}, key=lambda k: k.value))
    if outcome is AdvisoryOutcome.REVIEW_REQUIRED:
        if missing:
            outcome = AdvisoryOutcome.UNKNOWN
        else:
            ids = advisory.evidence_ids
    return ACRRReviewReference(request_fingerprint(req), cfg.revision, outcome, layer, ids, missing)
