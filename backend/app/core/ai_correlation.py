"""Bounded cross-layer temporal co-occurrence references, not causal inference."""
from dataclasses import dataclass, field
from datetime import timedelta
from backend.app.core.ai_input_guard import validate_input
from backend.app.core.ai_reference_provider import reference_outcome
from backend.app.core.ai_telemetry import request_fingerprint
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind

CORRELATION_WINDOW = timedelta(seconds=60)


@dataclass(frozen=True, slots=True)
class CorrelationReference:
    metadata_sha256: str
    outcome: AdvisoryOutcome
    pairs: tuple[tuple[str, str], ...]
    reference_only: bool = field(default=True, init=False)
    causal_relationship_verified: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)


def correlate_events(projection, evaluated_at):
    """Same-kind security event references on different layers within 60 seconds.

    At most 64 evidence records and 2016 pairs. No inferred asset identity,
    attack chain, cross-formation identity or source authentication.
    """
    req = validate_input(projection, evaluated_at)
    if req.task is not AnalysisTask.CORRELATION:
        raise ValueError('Correlation task required')
    outcome = reference_outcome(req)
    pairs = ()
    if outcome is AdvisoryOutcome.REVIEW_REQUIRED:
        refs = sorted((r for r in req.evidence if r.kind is EvidenceKind.SECURITY_EVENT),
                      key=lambda r: r.reference_id)
        pairs = tuple((a.reference_id, b.reference_id) for i, a in enumerate(refs)
                      for b in refs[i+1:] if a.layer != b.layer
                      and abs(a.observed_at-b.observed_at) <= CORRELATION_WINDOW)
        if not pairs:
            outcome = AdvisoryOutcome.UNKNOWN
    return CorrelationReference(request_fingerprint(req), outcome, pairs)
