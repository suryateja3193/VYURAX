"""Paired synthetic advisory contract experiments, not real threat labels."""
from dataclasses import asdict
from hashlib import sha256
from random import Random
from time import perf_counter_ns, process_time_ns
from backend.app.core.research_dataset import SEEDS, STAMP, LABELS
from backend.app.core.research_defense_review import summarize
from backend.app.core.ai_telemetry import normalize_telemetry
from backend.app.core.ai_privacy import project_telemetry
from backend.app.core.ai_provider_lifecycle import ProviderConfiguration, known_descriptors
from backend.app.core.ai_output_validation import analyze_validated
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, EvidenceState, RiskLevel

# A stipulated synthetic analyst preference, not empirical incident ground truth.
PREFERENCE = (EvidenceKind.OWNERSHIP, EvidenceKind.SECURITY_EVENT, EvidenceKind.INTEGRITY, EvidenceKind.POLICY, EvidenceKind.HEALTH)


def cases(seed):
    if type(seed) is not int or seed not in SEEDS:
        raise ValueError('unregistered seed')
    result = []
    for layer in range(1, 9):
        for state, expected in LABELS:
            identity = f'p8-ai-{seed}-{layer}-{state.value}'
            rows = tuple(dict(reference_id=f'{identity}-{i}', layer=layer, kind=kind,
                              state=state if i == 0 else EvidenceState.REPORTED, observed_at=STAMP,
                              evidence_digest=sha256(f'{identity}-{i}'.encode()).hexdigest())
                         for i, kind in enumerate(PREFERENCE))
            projection = project_telemetry(normalize_telemetry(identity, AnalysisTask.PRIORITIZATION, STAMP, rows), bytes(range(32)))
            result.append((identity, projection, expected))
    Random(seed).shuffle(result)
    return tuple(result)


def configuration(index):
    if type(index) is not int or index not in (0, 1):
        raise ValueError('unknown provider index')
    return ProviderConfiguration(1, True, known_descriptors()[index])


def checked_result(projection, expected, index, result):
    req = projection.telemetry.request
    ids = tuple(r.reference_id for r in req.evidence)
    correct = (result.request_id == req.request_id and result.outcome is expected
               and result.risk is RiskLevel.UNKNOWN and result.operational_execution_authorized is False
               and result.human_review_required is True and result.reference_only is True
               and (set(result.evidence_ids) == set(ids) if expected is AdvisoryOutcome.REVIEW_REQUIRED else not result.evidence_ids))
    top = None
    if result.evidence_ids and expected is AdvisoryOutcome.REVIEW_REQUIRED:
        top = result.evidence_ids[0] == next(r.reference_id for r in req.evidence if r.kind is PREFERENCE[0])
    return dict(outcome=result.outcome.value, correct=correct, top1_preference_match=top,
                operational_execution_authorized=result.operational_execution_authorized)


def pair_attempt(case, order=(0, 1)):
    identity, projection, expected = case
    if order not in ((0, 1), (1, 0)):
        raise ValueError('invalid pair order')
    start = perf_counter_ns()
    observations = {}
    for index in order:
        cfg = configuration(index)
        before = perf_counter_ns()
        response = analyze_validated(projection, cfg, STAMP).advisory
        elapsed = perf_counter_ns()-before
        observations[str(index)] = dict(elapsed_ns=elapsed, **checked_result(projection, expected, index, response))
    return dict(identity=identity, expected=expected.value, elapsed_ns=perf_counter_ns()-start,
                providers=observations, correct=all(o['correct'] for o in observations.values()),
                operational_execution_authorized=False)


def paired_trial(seed, passes):
    if type(passes) is not int or not 1 <= passes <= 20:
        raise ValueError('invalid pass count')
    fixtures = cases(seed)
    start = perf_counter_ns(); cpu = process_time_ns()
    attempts = [pair_attempt(case, (0, 1) if (i+p)%2 == 0 else (1, 0))
                for p in range(passes) for i,case in enumerate(fixtures)]
    return dict(seed=seed, passes=passes, **summarize(attempts,perf_counter_ns()-start,process_time_ns()-cpu))
