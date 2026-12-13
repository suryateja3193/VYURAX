"""Small fitted categorical model for synthetic review ordering, not a threat detector.

Training labels are constructed laboratory examples, not observed incident outcomes.
Inference is local, bounded and requires no third-party packages, GPU or downloads.
Scores estimate a synthetic review-order label only, never security risk or provenance.
"""
from dataclasses import dataclass
from fractions import Fraction
import hashlib
import json
from backend.app.core.ai_provider import AnalysisProvider, ProviderDescriptor, ProviderKind
from backend.app.core.ai_reference_provider import reference_outcome
from backend.app.models.ai_security_models import (
    AdvisoryOutcome, AdvisoryReference, AnalysisTask, EvidenceKind, RiskLevel, detached_request, exact,
)

MODEL_ID = 'vyurax-synthetic-priority'
MAX_TRAINING_ROWS = 128


@dataclass(frozen=True, slots=True)
class PriorityModel:
    counts: tuple

    def __post_init__(self):
        if type(self.counts) is not tuple or len(self.counts) != len(EvidenceKind):
            raise ValueError('Invalid model shape')
        total = 0
        for row, kind in zip(self.counts, EvidenceKind):
            if type(row) is not tuple or len(row) != 3 or row[0] is not kind:
                raise ValueError('Invalid feature order')
            if any(type(n) is not int or not 1 <= n <= MAX_TRAINING_ROWS for n in row[1:]):
                raise ValueError('Invalid training counts')
            total += row[1] + row[2]
        if total > MAX_TRAINING_ROWS:
            raise ValueError('Training budget exceeded')

    def fingerprint(self):
        model = PriorityModel(self.counts)
        rows = [(kind.value, positive, negative) for kind, positive, negative in model.counts]
        payload = json.dumps(rows, separators=(',', ':'), ensure_ascii=True).encode('ascii')
        return hashlib.sha256(b'VYURAX-synthetic-priority-laplace-v1\x00' + payload).hexdigest()

    def score(self, kind):
        exact(kind, EvidenceKind)
        model = PriorityModel(self.counts)
        for feature, positive, negative in model.counts:
            if feature is kind:
                return Fraction(positive + 1, positive + negative + 2)
        raise ValueError('Unknown feature')


def fit_priority_model(samples):
    if type(samples) is not tuple or not 1 <= len(samples) <= MAX_TRAINING_ROWS:
        raise ValueError('Invalid training batch')
    counts = {kind: [0, 0] for kind in EvidenceKind}
    for sample in samples:
        if type(sample) is not tuple or len(sample) != 2:
            raise ValueError('Invalid sample')
        kind, preferred = sample
        exact(kind, EvidenceKind)
        exact(preferred, bool)
        counts[kind][0 if preferred else 1] += 1
    return PriorityModel(tuple((kind, *counts[kind]) for kind in EvidenceKind))


def synthetic_model():
    # Explicit synthetic preference labels; no real SOC outcomes or sensitive data.
    positives = (6, 3, 4, 5, 7)
    samples = tuple((kind, label) for kind, positive in zip(EvidenceKind, positives)
                    for label in (True, False) for _ in range(positive if label else 8-positive))
    return fit_priority_model(samples)


def local_descriptor():
    return ProviderDescriptor(MODEL_ID, 'sha256:' + synthetic_model().fingerprint(), ProviderKind.LOCAL_MODEL)


class LocalStatisticalProvider(AnalysisProvider):
    """Only prioritization is supported; no free-text generation or risk inference."""
    def descriptor(self):
        return local_descriptor()

    def analyze(self, request):
        req = detached_request(request)
        outcome = reference_outcome(req)
        if outcome is not AdvisoryOutcome.REVIEW_REQUIRED:
            return AdvisoryReference(req.request_id, outcome, RiskLevel.UNKNOWN)
        if req.task is not AnalysisTask.PRIORITIZATION:
            return AdvisoryReference(req.request_id, AdvisoryOutcome.UNKNOWN, RiskLevel.UNKNOWN)
        model = synthetic_model()
        scores = {kind: model.score(kind) for kind in EvidenceKind}
        ordered = sorted(req.evidence, key=lambda ref: (-scores[ref.kind], ref.reference_id))
        return AdvisoryReference(req.request_id, AdvisoryOutcome.REVIEW_REQUIRED, RiskLevel.UNKNOWN,
                                 tuple(ref.reference_id for ref in ordered))
