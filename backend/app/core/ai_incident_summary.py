"""Structured, deterministic incident-review summary of pseudonymous metadata."""
from dataclasses import dataclass, field
from backend.app.core.ai_input_guard import validate_input
from backend.app.core.ai_reference_provider import reference_outcome
from backend.app.core.ai_telemetry import request_fingerprint
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, EvidenceState, RiskLevel


@dataclass(frozen=True, slots=True)
class IncidentSummaryReference:
    metadata_sha256: str
    outcome: AdvisoryOutcome
    evidence_count: int
    reported_count: int
    state_counts: tuple[tuple[EvidenceState, int], ...]
    kind_counts: tuple[tuple[EvidenceKind, int], ...]
    reported_layers: tuple[int, ...]
    review_evidence_ids: tuple[str, ...]
    risk: RiskLevel = field(default=RiskLevel.UNKNOWN, init=False)
    incident_confirmed: bool = field(default=False, init=False)
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)


def summarize_incident(projection, evaluated_at):
    req = validate_input(projection, evaluated_at)
    if req.task is not AnalysisTask.INCIDENT_SUMMARY:
        raise ValueError('Incident summary task required')
    outcome = reference_outcome(req)
    reported = tuple(r for r in req.evidence if r.state is EvidenceState.REPORTED)
    states = tuple((state, sum(r.state is state for r in req.evidence)) for state in EvidenceState)
    kinds = tuple((kind, sum(r.kind is kind for r in reported)) for kind in EvidenceKind)
    ids = tuple(sorted(r.reference_id for r in reported)) if outcome is AdvisoryOutcome.REVIEW_REQUIRED else ()
    return IncidentSummaryReference(request_fingerprint(req), outcome, len(req.evidence), len(reported),
                                    states, kinds, tuple(sorted({r.layer for r in reported})), ids)
