"""Normalize bounded caller-supplied telemetry; fingerprint metadata, not source trust."""
from dataclasses import dataclass
import hashlib
import json
from backend.app.models.ai_security_models import (
    AnalysisRequest, AnalysisTask, EvidenceReference, EvidenceKind, EvidenceState,
    MAX_AGE, MAX_EVIDENCE, detached_request, exact, utc,
)

_FIELDS = frozenset(('reference_id', 'layer', 'kind', 'state', 'observed_at', 'evidence_digest'))


def request_fingerprint(request):
    req = detached_request(request)
    data = [req.request_id, req.task.value, req.evaluated_at.isoformat(), [
        [r.reference_id, r.layer, r.kind.value, r.state.value, r.observed_at.isoformat(), r.evidence_digest]
        for r in req.evidence]]
    return hashlib.sha256(b'VYURAX-AI-TELEMETRY-v1\0' + json.dumps(
        data, ensure_ascii=True, separators=(',', ':')).encode('ascii')).hexdigest()


@dataclass(frozen=True, slots=True)
class BoundTelemetry:
    request: AnalysisRequest
    metadata_sha256: str

    def __post_init__(self):
        req = detached_request(self.request)
        if type(self.metadata_sha256) is not str or self.metadata_sha256 != request_fingerprint(req):
            raise ValueError('Metadata binding mismatch')
        object.__setattr__(self, 'request', req)


def bind_request(request):
    req = detached_request(request)
    return BoundTelemetry(req, request_fingerprint(req))


def normalize_telemetry(request_id, task, evaluated_at, rows):
    """Exact schema; duplicate conflicts rejected, stale reported evidence downgraded."""
    exact(task, AnalysisTask)
    utc(evaluated_at)
    if type(rows) is not tuple or not 1 <= len(rows) <= MAX_EVIDENCE:
        raise ValueError('Invalid telemetry count')
    refs = {}
    for row in rows:
        if type(row) is not dict or len(row) != len(_FIELDS) or any(type(k) is not str for k in row) or set(row) != _FIELDS:
            raise ValueError('Invalid telemetry schema')
        ref = EvidenceReference(row['reference_id'], row['layer'], row['kind'], row['state'],
                                row['observed_at'], row['evidence_digest'])
        if ref.observed_at > evaluated_at:
            raise ValueError('Future telemetry')
        old = refs.get(ref.reference_id)
        if old is not None and old != ref:
            raise ValueError('Conflicting telemetry identity')
        refs[ref.reference_id] = ref
    normalized = tuple(EvidenceReference(r.reference_id, r.layer, r.kind,
                       EvidenceState.STALE if r.state is EvidenceState.REPORTED and evaluated_at-r.observed_at > MAX_AGE else r.state,
                       r.observed_at, r.evidence_digest) for r in sorted(refs.values(), key=lambda r: r.reference_id))
    return bind_request(AnalysisRequest(request_id, task, evaluated_at, normalized))
