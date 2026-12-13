import pytest
from backend.app.core.research_dataset import contract_dataset
from backend.app.core import research_pipeline as p

@pytest.mark.parametrize('mode',['pipeline','reference'])
def test_contract(mode):
    for f in contract_dataset(8101):
        a=p.process_fixture(f,mode)
        assert a['correct'] and not a['operational_execution_authorized']
        assert len(a['stage_ns'])==(3 if mode=='pipeline' else 0)
        if mode=='pipeline': assert sum(a['stage_ns'])==a['elapsed_ns']

@pytest.mark.parametrize('passes',[0,101,True])
def test_bounds(passes):
    with pytest.raises(ValueError): p.run_trial(8101,passes)

def test_trial():
    r=p.run_trial(8101,1)
    assert r['correct']==56 and not r['failures'] and r['latency']['count']==56

def test_failure_retained(monkeypatch):
    f=contract_dataset(8101)[0]
    def fail(*args): raise RuntimeError('synthetic')
    monkeypatch.setattr(p,'process_fixture',fail)
    assert p.process_attempt(f)['correct'] is False
