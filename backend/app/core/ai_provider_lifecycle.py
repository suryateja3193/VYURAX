"""Explicit versioned in-process provider selection; no auto-start or external provider."""
from dataclasses import dataclass
from backend.app.core.ai_provider import ProviderDescriptor, validate_provider_response
from backend.app.core.ai_reference_provider import DeterministicReferenceProvider
from backend.app.core.ai_local_model import LocalStatisticalProvider, local_descriptor
from backend.app.models.ai_security_models import AdvisoryOutcome, AdvisoryReference, RiskLevel, detached_request, exact

MAX_CONFIG_REVISION = 2**63 - 1


def known_descriptors():
    return (DeterministicReferenceProvider().descriptor(), local_descriptor())


@dataclass(frozen=True, slots=True)
class ProviderConfiguration:
    revision: int
    enabled: bool
    descriptor: ProviderDescriptor

    def __post_init__(self):
        if type(self.revision) is not int or not 1 <= self.revision <= MAX_CONFIG_REVISION:
            raise ValueError('Invalid configuration revision')
        exact(self.enabled, bool)
        exact(self.descriptor, ProviderDescriptor)
        descriptor = ProviderDescriptor(self.descriptor.provider_id, self.descriptor.revision, self.descriptor.kind)
        if descriptor not in known_descriptors():
            raise ValueError('Provider identity is not pinned')
        object.__setattr__(self, 'descriptor', descriptor)


def detached_configuration(config):
    exact(config, ProviderConfiguration)
    return ProviderConfiguration(config.revision, config.enabled, config.descriptor)


def default_configuration():
    return ProviderConfiguration(1, False, DeterministicReferenceProvider().descriptor())


def transition_configuration(current, proposed):
    old, new = detached_configuration(current), detached_configuration(proposed)
    if old.revision == MAX_CONFIG_REVISION or new.revision != old.revision + 1:
        raise ValueError('Nonconsecutive configuration revision')
    return new


def analyze_configured(request, configuration):
    req = detached_request(request)
    try:
        cfg = detached_configuration(configuration)
    except (ValueError, TypeError, AttributeError):
        return AdvisoryReference(req.request_id, AdvisoryOutcome.REJECTED, RiskLevel.UNKNOWN)
    if not cfg.enabled:
        return AdvisoryReference(req.request_id, AdvisoryOutcome.UNAVAILABLE, RiskLevel.UNKNOWN)
    provider = (DeterministicReferenceProvider() if cfg.descriptor == known_descriptors()[0]
                else LocalStatisticalProvider())
    try:
        result = provider.analyze(req)
        return validate_provider_response(req, provider.descriptor(), cfg.descriptor, result)
    except Exception:
        return AdvisoryReference(req.request_id, AdvisoryOutcome.UNAVAILABLE, RiskLevel.UNKNOWN)
