"""Offline synthetic security-event metadata processing, never live ingestion."""
from time import perf_counter_ns, process_time_ns
from dataclasses import asdict
from backend.app.core.research_dataset import contract_dataset, dataset_digest, Fixture
from backend.app.core.research_metrics import throughput_per_second, latency_summary_ns
from backend.app.core.ai_telemetry import normalize_telemetry
from backend.app.core.ai_privacy import project_telemetry
from backend.app.core.ai_output_validation import analyze_validated
from backend.app.core.ai_provider_lifecycle import ProviderConfiguration, known_descriptors
from backend.app.core.ai_reference_provider import DeterministicReferenceProvider
from backend.app.models.ai_security_models import detached_advisory, AdvisoryOutcome, RiskLevel

STAGES = ('normalize', 'privacy', 'advisory_validation')


def process_fixture(fixture, mode='pipeline'):
    if type(fixture) is not Fixture or mode not in ('pipeline', 'reference'):
        raise ValueError('invalid research fixture or mode')
    req = fixture.request
    start = perf_counter_ns()
    if mode == 'pipeline':
        rows = tuple(dict(reference_id=r.reference_id, layer=r.layer, kind=r.kind,
                          state=r.state, observed_at=r.observed_at, evidence_digest=r.evidence_digest)
                     for r in req.evidence)
        bound = normalize_telemetry(req.request_id, req.task, req.evaluated_at, rows)
        normalized = perf_counter_ns()
        # Public synthetic fixture key only; no operational credentials.
        projection = project_telemetry(bound, bytes(range(32)))
        projected = perf_counter_ns()
        cfg = ProviderConfiguration(1, True, known_descriptors()[0])
        result = analyze_validated(projection, cfg, req.evaluated_at).advisory
        finished = perf_counter_ns()
        expected_req = projection.telemetry.request
        stages = (normalized-start, projected-normalized, finished-projected)
    else:
        result = DeterministicReferenceProvider().analyze(req)
        finished = perf_counter_ns()
        expected_req = req
        stages = ()
    result = detached_advisory(result)
    ids = tuple(sorted(r.reference_id for r in expected_req.evidence)) if fixture.expected is AdvisoryOutcome.REVIEW_REQUIRED else ()
    correct = result.request_id == expected_req.request_id and result.outcome is fixture.expected and result.risk is RiskLevel.UNKNOWN and result.evidence_ids == ids
    return dict(request_id=req.request_id, elapsed_ns=finished-start, stage_ns=stages,
                correct=correct, operational_execution_authorized=False)


def process_attempt(fixture, mode='pipeline'):
    start = perf_counter_ns()
    try:
        return process_fixture(fixture,mode)
    except Exception:
        return dict(request_id=fixture.request.request_id, elapsed_ns=perf_counter_ns()-start,
                    stage_ns=(), correct=False, operational_execution_authorized=False)


def summarize_attempts(attempts, elapsed_ns, cpu_ns):
    if type(attempts) is not list or not 1 <= len(attempts) <= 100000:
        raise ValueError('invalid attempt count')
    correct = sum(a['correct'] is True for a in attempts)
    return dict(attempts=attempts, correct=correct, failures=len(attempts)-correct,
                elapsed_ns=elapsed_ns, cpu_ns=cpu_ns, throughput=throughput_per_second(correct,elapsed_ns),
                latency=asdict(latency_summary_ns(tuple(a['elapsed_ns'] for a in attempts))),
                operational_execution_authorized=False)


def run_trial(seed, passes, mode='pipeline'):
    if type(passes) is not int or not 1 <= passes <= 100 or mode not in ('pipeline','reference'):
        raise ValueError('invalid experiment plan')
    fixtures = contract_dataset(seed)
    for _ in range(2):
        for f in fixtures:
            if not process_fixture(f,mode)['correct']:
                raise ValueError('warmup mismatch')
    start = perf_counter_ns(); cpu = process_time_ns()
    attempts = [process_attempt(f,mode) for _ in range(passes) for f in fixtures]
    elapsed = perf_counter_ns()-start; consumed = process_time_ns()-cpu
    return dict(seed=seed, passes=passes, mode=mode, dataset_sha256=dataset_digest(seed),
                **summarize_attempts(attempts,elapsed,consumed))
