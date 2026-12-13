from backend.app.core import research_baseline as b


def test_complete_baseline():
    r = b.run_baseline()
    assert r['status'] == 'PASSED' and len(r['trials']) == 15
    assert sum(t['correct'] for t in r['trials']) == 2520
    assert r['scope'] == 'synthetic_deterministic_advisory_contract'
    assert not r['operational_execution_authorized']


def test_failure_retained(monkeypatch):
    original = b.measure_trial
    def measured(plan, provider):
        if plan.repeat == 1:
            raise RuntimeError('fixture failure')
        return original(plan,provider)
    monkeypatch.setattr(b,'measure_trial',measured)
    r = b.run_baseline()
    assert r['status'] == 'FAILED' and len(r['trials']) == 3 and r['failed_repeat'] == 1


def test_contract_mismatch_not_passed(monkeypatch):
    monkeypatch.setattr(b,'measure_trial',lambda p,provider: {'failures':1})
    assert b.run_baseline()['status'] == 'FAILED'
