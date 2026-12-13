"""Provider contract only. No inference, network client, tools or execution path."""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from backend.app.models.ai_security_models import (
    AdvisoryOutcome, AdvisoryReference, AnalysisRequest, EvidenceState,
    RiskLevel, detached_advisory, detached_request, exact, identifier,
)


class ProviderKind(Enum):
    DETERMINISTIC_REFERENCE = 'deterministic_reference'
    LOCAL_MODEL = 'local_model'


@dataclass(frozen=True, slots=True)
class ProviderDescriptor:
    provider_id: str
    revision: str
    kind: ProviderKind

    def __post_init__(self):
        identifier(self.provider_id)
        identifier(self.revision)
        exact(self.kind, ProviderKind)


class AnalysisProvider(ABC):
    @abstractmethod
    def descriptor(self) -> ProviderDescriptor:
        """Return the declared provider identity, not authenticated provenance."""
        raise NotImplementedError

    @abstractmethod
    def analyze(self, request: AnalysisRequest) -> AdvisoryReference:
        """Return untrusted advisory data; caller must independently validate it."""
        raise NotImplementedError


def validate_provider_response(request, descriptor, expected_descriptor, response):
    """Validate references only. Does not invoke a provider or establish correctness."""
    req = detached_request(request)
    exact(expected_descriptor, ProviderDescriptor)
    expected = ProviderDescriptor(expected_descriptor.provider_id, expected_descriptor.revision, expected_descriptor.kind)
    def rejected():
        return AdvisoryReference(req.request_id, AdvisoryOutcome.REJECTED, RiskLevel.UNKNOWN)
    try:
        exact(descriptor, ProviderDescriptor)
        declared = ProviderDescriptor(descriptor.provider_id, descriptor.revision, descriptor.kind)
        result = detached_advisory(response)
        if declared != expected or result.request_id != req.request_id:
            return rejected()
        allowed = {ref.reference_id for ref in req.evidence if ref.state is EvidenceState.REPORTED}
        if not set(result.evidence_ids) <= allowed:
            return rejected()
        if result.outcome in (AdvisoryOutcome.REVIEW_REQUIRED, AdvisoryOutcome.NO_INDICATOR_REPORTED):
            if len(allowed) != len(req.evidence):
                return AdvisoryReference(req.request_id, AdvisoryOutcome.UNKNOWN, RiskLevel.UNKNOWN)
            if not result.evidence_ids:
                return rejected()
        return result
    except (ValueError, AttributeError, TypeError):
        return rejected()
