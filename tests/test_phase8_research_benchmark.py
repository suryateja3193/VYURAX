from dataclasses import replace
import pytest
from backend.app.core.research_benchmark import measure_trial
from backend.app.core.research_scenarios import baseline_plan
from backend.app.core.ai_reference_provider import DeterministicReferenceProvider
from backend.app.models.ai_security_models import RiskLevel


@pytest.mark.parametrize('index', [0, 1, 2])
def test_actual_reference_trial(index):
    r = measure_trial(baseline_plan()[index], DeterministicReferenceProvider())
    assert len(r['attempts']) == r['correct'] == r['latency']['count'] == 168
    assert r['failures'] == 0 and r['elapsed_ns'] > 0 and r['throughput'] > 0
    assert not r['operational_execution_authorized']
    assert all(a['elapsed_ns'] >= 0 for a in r['attempts'])


class FailAfterWarmup(DeterministicReferenceProvider):
    def __init__(self, mode):
        self.calls = 0
        self.mode = mode
    def analyze(self, request):
        self.calls += 1
        if self.calls > 112:
            if self.mode == 'error':
                raise RuntimeError('test failure')
            if self.mode == 'invalid':
                return None
            return replace(super().analyze(request), request_id='wrong-id')
        return super().analyze(request)


@pytest.mark.parametrize('mode, state', [('error','provider_error'),('invalid','invalid_result'),('wrong','contract_mismatch')])
def test_measured_failure_retained(mode,state):
    r = measure_trial(baseline_plan()[0], FailAfterWarmup(mode))
    assert r['failures'] == 168 and r['correct'] == 0 and r['throughput'] == 0
    assert {a['state'] for a in r['attempts']} == {state}


def test_warmup_failure():
    with pytest.raises(ValueError):
        measure_trial(baseline_plan()[0], type('Bad',(),{'analyze':lambda self,r: replace(DeterministicReferenceProvider().analyze(r),request_id='wrong')})())


def test_invalid_schedule():
    with pytest.raises(ValueError):
        measure_trial(replace(baseline_plan()[0], measured_passes=999), DeterministicReferenceProvider())
