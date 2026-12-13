"""Bounded synthetic analyst-review microbenchmark; never executes recovery."""
from dataclasses import asdict
from hashlib import sha256
from random import Random
from time import perf_counter_ns, process_time_ns
from backend.app.core.research_dataset import STAMP, SEEDS, LABELS
from backend.app.core.research_metrics import latency_summary_ns, throughput_per_second
from backend.app.core.ai_telemetry import normalize_telemetry
from backend.app.core.ai_privacy import project_telemetry
from backend.app.core.ai_provider_lifecycle import ProviderConfiguration, known_descriptors
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, EvidenceState, RiskLevel
from backend.app.core.ai_aslfr_review import assess_aslfr_review
from backend.app.core.ai_cadr_review import assess_cadr_review
from backend.app.core.ai_acrr_review import assess_acrr_review

MODES = {
    'aslfr': (AnalysisTask.ASLFR_REVIEW, assess_aslfr_review, (EvidenceKind.HEALTH,EvidenceKind.OWNERSHIP,EvidenceKind.SECURITY_EVENT), 'recovery_executed'),
    'cadr': (AnalysisTask.CADR_REVIEW, assess_cadr_review, (EvidenceKind.HEALTH,EvidenceKind.OWNERSHIP,EvidenceKind.SECURITY_EVENT,EvidenceKind.POLICY), 'rotation_executed'),
    'acrr': (AnalysisTask.ACRR_REVIEW, assess_acrr_review, (EvidenceKind.HEALTH,EvidenceKind.OWNERSHIP,EvidenceKind.SECURITY_EVENT,EvidenceKind.INTEGRITY,EvidenceKind.POLICY), 'remediation_executed'),
}

def fixtures(mode, seed):
    if type(mode) is not str or mode not in MODES or type(seed) is not int or seed not in SEEDS:
        raise ValueError('unregistered review workload')
    task, _, kinds, _ = MODES[mode]
    result = []
    for layer in range(1,9):
        for state, expected in LABELS:
            identity=f'p8-{mode}-{seed}-{layer}-{state.value}'
            rows=tuple(dict(reference_id=f'{identity}-{i}', layer=layer, kind=k, state=state if i==0 else EvidenceState.REPORTED, observed_at=STAMP, evidence_digest=sha256(f'{identity}-{i}'.encode()).hexdigest()) for i,k in enumerate(kinds))
            projection=project_telemetry(normalize_telemetry(identity,task,STAMP,rows),bytes(range(32)))
            result.append((identity,layer,projection,expected))
    Random(seed).shuffle(result)
    return tuple(result)

def review_attempt(mode, case):
    identity,layer,projection,expected=case
    _, assess, _, execution=MODES[mode]
    cfg=ProviderConfiguration(1,True,known_descriptors()[0])
    start=perf_counter_ns()
    try:
        result=assess(projection,cfg,STAMP,layer)
        elapsed=perf_counter_ns()-start
        ids=tuple(sorted(r.reference_id for r in projection.telemetry.request.evidence)) if expected is AdvisoryOutcome.REVIEW_REQUIRED else ()
        correct=(result.outcome is expected and result.layer==layer and result.review_evidence_ids==ids and result.risk is RiskLevel.UNKNOWN and result.reference_only is True and result.human_review_required is True and getattr(result,execution) is False and result.operational_execution_authorized is False)
        return dict(identity=identity,elapsed_ns=elapsed,correct=correct,operational_execution_authorized=result.operational_execution_authorized)
    except Exception:
        return dict(identity=identity,elapsed_ns=perf_counter_ns()-start,correct=False,operational_execution_authorized=False)

def summarize(attempts, elapsed, cpu):
    correct=sum(a['correct'] is True for a in attempts)
    return dict(attempts=attempts,correct=correct,failures=len(attempts)-correct,elapsed_ns=elapsed,cpu_ns=cpu,latency=asdict(latency_summary_ns(tuple(a['elapsed_ns'] for a in attempts))),throughput=throughput_per_second(correct,elapsed),operational_execution_authorized=False)

def review_trial(mode,seed,passes):
    if type(passes) is not int or not 1<=passes<=20:
        raise ValueError('invalid passes')
    cases=fixtures(mode,seed)
    for case in cases:
        review_attempt(mode,case)
    start=perf_counter_ns(); cpu=process_time_ns()
    attempts=[review_attempt(mode,c) for _ in range(passes) for c in cases]
    return dict(mode=mode,seed=seed,passes=passes,**summarize(attempts,perf_counter_ns()-start,process_time_ns()-cpu))
