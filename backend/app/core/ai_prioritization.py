"""Synthetic model review ordering; no calibrated threat risk or severity inference."""
from dataclasses import dataclass, field
from backend.app.core.ai_input_guard import validate_input
from backend.app.core.ai_output_validation import analyze_validated
from backend.app.core.ai_provider_lifecycle import detached_configuration, known_descriptors
from backend.app.core.ai_telemetry import request_fingerprint
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, RiskLevel


@dataclass(frozen=True, slots=True)
class ReviewOrderReference:
    metadata_sha256: str
    configuration_revision: int
    outcome: AdvisoryOutcome
    ordered_evidence_ids: tuple[str, ...]
    risk: RiskLevel = field(default=RiskLevel.UNKNOWN, init=False)
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    calibrated_risk_verified: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)


def prioritize_evidence(projection, configuration, evaluated_at):
    """Only a pinned, explicitly enabled local model can supply review ordering."""
    req = validate_input(projection, evaluated_at)
    cfg = detached_configuration(configuration)
    if req.task is not AnalysisTask.PRIORITIZATION:
        raise ValueError('Prioritization task required')
    if not cfg.enabled or cfg.descriptor != known_descriptors()[1]:
        return ReviewOrderReference(request_fingerprint(req), cfg.revision, AdvisoryOutcome.UNAVAILABLE, ())
    validated = analyze_validated(projection, cfg, evaluated_at)
    result = validated.advisory
    return ReviewOrderReference(request_fingerprint(req), cfg.revision, result.outcome,
                                result.evidence_ids if result.outcome is AdvisoryOutcome.REVIEW_REQUIRED else ())
