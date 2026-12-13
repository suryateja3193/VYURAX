"""Strict advisory output validation for the two pinned Phase 7 providers."""
from dataclasses import dataclass
from backend.app.core.ai_input_guard import validate_input, analyze_guarded
from backend.app.core.ai_provider_lifecycle import detached_configuration, known_descriptors
from backend.app.core.ai_reference_provider import reference_outcome
from backend.app.core.ai_local_model import synthetic_model
from backend.app.core.ai_telemetry import request_fingerprint
from backend.app.models.ai_security_models import (
    AdvisoryReference, AdvisoryOutcome, AnalysisTask, RiskLevel, detached_advisory,
)


@dataclass(frozen=True, slots=True)
class ValidatedAdvisory:
    metadata_sha256: str
    configuration_revision: int
    advisory: AdvisoryReference


def validate_output(projection, configuration, evaluated_at, response):
    """Reconcile exact output against the current pinned provider contract.

    The return value records consistency, not source or provider authenticity.
    Consumers must revalidate against their original projection and configuration.
    """
    req = validate_input(projection, evaluated_at)
    cfg = detached_configuration(configuration)
    def rejected():
        return AdvisoryReference(req.request_id, AdvisoryOutcome.REJECTED, RiskLevel.UNKNOWN)
    try:
        result = detached_advisory(response)
        if cfg.enabled:
            outcome = reference_outcome(req)
            if (outcome is AdvisoryOutcome.REVIEW_REQUIRED and cfg.descriptor == known_descriptors()[1]
                    and req.task is not AnalysisTask.PRIORITIZATION):
                outcome = AdvisoryOutcome.UNKNOWN
        else:
            outcome = AdvisoryOutcome.UNAVAILABLE
        ordered = ()
        if outcome is AdvisoryOutcome.REVIEW_REQUIRED:
            if cfg.descriptor == known_descriptors()[1]:
                model = synthetic_model()
                refs = sorted(req.evidence, key=lambda r: (-model.score(r.kind), r.reference_id))
                ordered = tuple(r.reference_id for r in refs)
            else:
                ordered = tuple(sorted(r.reference_id for r in req.evidence))
        expected = AdvisoryReference(req.request_id, outcome, RiskLevel.UNKNOWN, ordered)
        # An unavailable provider may fail closed, but never report additional support.
        unavailable = AdvisoryReference(req.request_id, AdvisoryOutcome.UNAVAILABLE, RiskLevel.UNKNOWN)
        if result != expected and result != unavailable:
            result = rejected()
    except (ValueError, AttributeError, TypeError):
        result = rejected()
    return ValidatedAdvisory(request_fingerprint(req), cfg.revision, result)


def analyze_validated(projection, configuration, evaluated_at):
    """Invoke guarded provider and independently reconcile its structured response."""
    validate_input(projection, evaluated_at)
    cfg = detached_configuration(configuration)
    return validate_output(projection, cfg, evaluated_at,
                           analyze_guarded(projection, cfg, evaluated_at))
