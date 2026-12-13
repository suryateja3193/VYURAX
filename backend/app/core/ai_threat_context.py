"""Bounded threat context from reported metadata; no verified attack path."""
from dataclasses import dataclass, field
from datetime import timedelta
from backend.app.core.ai_input_guard import validate_input
from backend.app.core.ai_reference_provider import reference_outcome
from backend.app.core.ai_telemetry import request_fingerprint
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, RiskLevel


@dataclass(frozen=True, slots=True)
class ThreatContextReference:
    metadata_sha256: str
    outcome: AdvisoryOutcome
    observed_layers: tuple[int, ...]
    temporal_pairs: tuple[tuple[str, str], ...]
    risk: RiskLevel = field(default=RiskLevel.UNKNOWN, init=False)
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    attack_path_verified: bool = field(default=False, init=False)
    source_provenance_authenticated: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)


def assess_threat_context(projection, evaluated_at):
    req = validate_input(projection, evaluated_at)
    if req.task is not AnalysisTask.THREAT_CONTEXT:
        raise ValueError('Threat context task required')
    outcome = reference_outcome(req)
    layers, pairs = (), ()
    if outcome is AdvisoryOutcome.REVIEW_REQUIRED:
        refs = sorted((r for r in req.evidence if r.kind is EvidenceKind.SECURITY_EVENT),
                      key=lambda r: (r.observed_at, r.reference_id))
        layers = tuple(sorted({r.layer for r in refs}))
        # Strict time ordering, not a causal relationship or proof of lateral movement.
        pairs = tuple((a.reference_id, b.reference_id) for i, a in enumerate(refs)
                      for b in refs[i+1:] if a.layer != b.layer
                      and timedelta(0) < b.observed_at-a.observed_at <= timedelta(seconds=60))
        if not refs:
            outcome = AdvisoryOutcome.UNKNOWN
    return ThreatContextReference(request_fingerprint(req), outcome, layers, pairs)
