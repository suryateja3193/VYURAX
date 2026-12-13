"""Bounded timing of a trusted advisory provider. No operational execution."""
from dataclasses import asdict
from time import perf_counter_ns, process_time_ns
from backend.app.core.research_dataset import contract_dataset
from backend.app.core.research_scenarios import validate_trial
from backend.app.core.research_metrics import latency_summary_ns, throughput_per_second
from backend.app.models.ai_security_models import detached_advisory, RiskLevel, AdvisoryOutcome


def _matches(fixture, result):
    r = detached_advisory(result)
    expected_ids = tuple(sorted(x.reference_id for x in fixture.request.evidence)) if fixture.expected is AdvisoryOutcome.REVIEW_REQUIRED else ()
    return (r.request_id == fixture.request.request_id and r.outcome is fixture.expected
            and r.risk is RiskLevel.UNKNOWN and r.evidence_ids == expected_ids)


def measure_trial(plan, provider):
    p = validate_trial(plan)
    data = contract_dataset(p.seed)
    for _ in range(p.warmup_passes):
        for f in data:
            if not _matches(f, provider.analyze(f.request)):
                raise ValueError('warm-up contract mismatch')
    attempts = []
    start = perf_counter_ns()
    cpu_start = process_time_ns()
    for repeat in range(p.measured_passes):
        for f in data:
            t = perf_counter_ns()
            try:
                r = provider.analyze(f.request)
            except Exception:
                elapsed = perf_counter_ns() - t
                state = 'provider_error'
            else:
                elapsed = perf_counter_ns() - t
                try:
                    state = 'correct' if _matches(f,r) else 'contract_mismatch'
                except Exception:
                    state = 'invalid_result'
            attempts.append(dict(request_id=f.request.request_id, repeat=repeat, elapsed_ns=elapsed, state=state))
    cpu = process_time_ns() - cpu_start
    elapsed = perf_counter_ns() - start
    correct = sum(a['state'] == 'correct' for a in attempts)
    return dict(plan=asdict(p), attempts=attempts, correct=correct, failures=len(attempts)-correct,
                elapsed_ns=elapsed, cpu_ns=cpu, throughput=throughput_per_second(correct,elapsed),
                latency=asdict(latency_summary_ns(tuple(a['elapsed_ns'] for a in attempts))),
                operational_execution_authorized=False)
