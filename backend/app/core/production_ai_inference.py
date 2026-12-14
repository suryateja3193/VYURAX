"""Explicitly enabled, bounded local statistical inference reference; no runtime wiring."""
from backend.app.core.ai_privacy import project_telemetry
from backend.app.core.ai_telemetry import normalize_telemetry
from backend.app.core.ai_provider_lifecycle import ProviderConfiguration, known_descriptors
from backend.app.core.ai_resource_boundary import analyze_bounded


def infer_advisory(request_id, task, evaluated_at, rows, privacy_key, *, enabled=False, revision=1, timeout_ms=2000):
    if type(enabled) is not bool:
        raise ValueError('Explicit boolean enablement required')
    configuration=ProviderConfiguration(revision,enabled,known_descriptors()[1])
    telemetry=normalize_telemetry(request_id,task,evaluated_at,rows)
    projected=project_telemetry(telemetry,privacy_key)
    return analyze_bounded(projected,configuration,evaluated_at,timeout_ms=timeout_ms)
