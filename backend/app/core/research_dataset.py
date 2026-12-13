"""Versioned synthetic contract fixtures, not real incident ground truth."""
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
from random import Random
from backend.app.models.ai_security_models import (
    AnalysisRequest, AnalysisTask, EvidenceReference, EvidenceKind, EvidenceState, AdvisoryOutcome,
)

SEEDS = (8101, 8102, 8103)
STAMP = datetime(2026, 1, 1, tzinfo=timezone.utc)
LABELS = (
    (EvidenceState.REPORTED, AdvisoryOutcome.REVIEW_REQUIRED),
    (EvidenceState.MISSING, AdvisoryOutcome.UNKNOWN),
    (EvidenceState.STALE, AdvisoryOutcome.UNKNOWN),
    (EvidenceState.UNKNOWN, AdvisoryOutcome.UNKNOWN),
    (EvidenceState.UNAVAILABLE, AdvisoryOutcome.UNAVAILABLE),
    (EvidenceState.CONFLICTING, AdvisoryOutcome.REJECTED),
    (EvidenceState.UNTRUSTED, AdvisoryOutcome.REJECTED),
)


@dataclass(frozen=True)
class Fixture:
    request: AnalysisRequest
    expected: AdvisoryOutcome


def contract_dataset(seed):
    if type(seed) is not int or seed not in SEEDS:
        raise ValueError('unregistered seed')
    rows = []
    for layer in range(1, 9):
        for state, outcome in LABELS:
            name = f'p8-{seed}-{layer}-{state.value}'
            ref = EvidenceReference(name, layer, EvidenceKind.SECURITY_EVENT, state, STAMP,
                                    sha256(name.encode('ascii')).hexdigest())
            rows.append(Fixture(AnalysisRequest(name, AnalysisTask.PRIORITIZATION, STAMP, (ref,)), outcome))
    Random(seed).shuffle(rows)
    return tuple(rows)


def dataset_digest(seed):
    rows = [(f.request.request_id, f.request.task.value, f.request.evaluated_at.isoformat(),
             [(r.reference_id, r.layer, r.kind.value, r.state.value, r.observed_at.isoformat(), r.evidence_digest)
              for r in f.request.evidence], f.expected.value) for f in contract_dataset(seed)]
    return sha256(json.dumps(rows, separators=(',', ':'), ensure_ascii=True).encode('ascii')).hexdigest()
