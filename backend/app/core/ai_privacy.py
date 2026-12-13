"""Minimize AI input with domain-separated keyed pseudonyms; not anonymization."""
from dataclasses import dataclass
import hmac
import re
from backend.app.core.ai_telemetry import BoundTelemetry, bind_request
from backend.app.models.ai_security_models import AnalysisRequest, EvidenceReference, exact


def _token(key, domain, value):
    return hmac.digest(key, b'VYURAX-AI-PRIVACY-v1\0' + domain + b'\0' + value.encode('ascii'), 'sha256').hex()


@dataclass(frozen=True, slots=True)
class PrivacyProjection:
    telemetry: BoundTelemetry

    def __post_init__(self):
        exact(self.telemetry, BoundTelemetry)
        bound = BoundTelemetry(self.telemetry.request, self.telemetry.metadata_sha256)
        req = bound.request
        if not re.fullmatch(r'req:[0-9a-f]{64}', req.request_id):
            raise ValueError('Invalid request pseudonym')
        if any(not re.fullmatch(r'ev:[0-9a-f]{64}', r.reference_id) for r in req.evidence):
            raise ValueError('Invalid evidence pseudonym')
        object.__setattr__(self, 'telemetry', bound)


def project_telemetry(telemetry, key):
    """No free text, raw identifiers or source digest passed to provider; retain typed metadata."""
    exact(telemetry, BoundTelemetry)
    if type(key) is not bytes or len(key) != 32 or len(set(key)) < 2:
        raise ValueError('A dedicated 32-byte pseudonymization key is required')
    req = BoundTelemetry(telemetry.request, telemetry.metadata_sha256).request
    refs = tuple(EvidenceReference('ev:' + _token(key, b'evidence-id', r.reference_id), r.layer, r.kind,
                 r.state, r.observed_at, _token(key, b'evidence-digest', r.evidence_digest)) for r in req.evidence)
    projected = AnalysisRequest('req:' + _token(key, b'request-id', req.request_id), req.task,
                                req.evaluated_at, tuple(sorted(refs, key=lambda r: r.reference_id)))
    return PrivacyProjection(bind_request(projected))
