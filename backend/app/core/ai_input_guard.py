"""Structured-only advisory ingress; no prompt strings, tools or execution authority."""
from backend.app.core.ai_privacy import PrivacyProjection
from backend.app.core.ai_provider_lifecycle import analyze_configured
from backend.app.models.ai_security_models import exact, utc, MAX_AGE, EvidenceState


def validate_input(projection, evaluated_at):
    """Reject raw/unbound inputs and stale request envelopes before provider invocation."""
    exact(projection, PrivacyProjection)
    utc(evaluated_at)
    req = PrivacyProjection(projection.telemetry).telemetry.request
    if req.evaluated_at > evaluated_at or evaluated_at - req.evaluated_at > MAX_AGE:
        raise ValueError('Request outside review window')
    # Do not silently reclassify reported evidence after projection.
    if any(evaluated_at - r.observed_at > MAX_AGE and r.state is EvidenceState.REPORTED for r in req.evidence):
        raise ValueError('Evidence expired before analysis')
    return req


def analyze_guarded(projection, configuration, evaluated_at):
    """Only fixed enum/metadata references reach the pinned in-process provider."""
    req = validate_input(projection, evaluated_at)
    return analyze_configured(req, configuration)
