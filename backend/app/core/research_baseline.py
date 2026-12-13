"""Actual offline deterministic advisory baseline, not a production benchmark."""
from backend.app.core.research_benchmark import measure_trial
from backend.app.core.research_scenarios import baseline_plan
from backend.app.core.ai_reference_provider import DeterministicReferenceProvider


def run_baseline():
    trials = []
    for plan in baseline_plan():
        try:
            trials.append(measure_trial(plan, DeterministicReferenceProvider()))
        except Exception:
            return dict(status='FAILED', trials=trials, failed_seed=plan.seed, failed_repeat=plan.repeat,
                        reason='trial_failed', operational_execution_authorized=False)
    return dict(status='PASSED' if all(t['failures']==0 for t in trials) else 'FAILED',
                trials=trials, scope='synthetic_deterministic_advisory_contract',
                operational_execution_authorized=False)
