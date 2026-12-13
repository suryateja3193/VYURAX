"""Conservative deterministic advisory baseline; no threat inference or execution."""
from backend.app.core.ai_provider import AnalysisProvider, ProviderDescriptor, ProviderKind
from backend.app.models.ai_security_models import (
    AdvisoryOutcome, AdvisoryReference, EvidenceState, RiskLevel, detached_request,
)

REFERENCE_DESCRIPTOR = ProviderDescriptor('vyurax-reference', 'v1', ProviderKind.DETERMINISTIC_REFERENCE)


def reference_outcome(request):
    req = detached_request(request)
    states = {item.state for item in req.evidence}
    if EvidenceState.CONFLICTING in states or EvidenceState.UNTRUSTED in states:
        return AdvisoryOutcome.REJECTED
    if EvidenceState.UNAVAILABLE in states:
        return AdvisoryOutcome.UNAVAILABLE
    if states != {EvidenceState.REPORTED}:
        return AdvisoryOutcome.UNKNOWN
    return AdvisoryOutcome.REVIEW_REQUIRED


class DeterministicReferenceProvider(AnalysisProvider):
    def descriptor(self):
        return ProviderDescriptor('vyurax-reference', 'v1', ProviderKind.DETERMINISTIC_REFERENCE)

    def analyze(self, request):
        req = detached_request(request)
        outcome = reference_outcome(req)
        ids = tuple(sorted(item.reference_id for item in req.evidence)) if outcome is AdvisoryOutcome.REVIEW_REQUIRED else ()
        return AdvisoryReference(req.request_id, outcome, RiskLevel.UNKNOWN, ids)
