import pytest
from backend.app.core.research_topology_evaluation import topology_trial
from backend.app.core.research_defense_review import fixtures

@pytest.mark.parametrize('seed',[8101,8102,8103])
def test_contract_trial(seed):
    r=topology_trial(seed,1)
    assert r['correct']==49 and r['failures']==0 and r['latency']['count']==r['correct']
    assert not r['operational_execution_authorized']
    assert all(not a['operational_execution_authorized'] for a in r['attempts'])

@pytest.mark.parametrize('seed,passes',[(0,1),(8101,0),(8101,21),(8101,True)])
def test_bounded_trial(seed,passes):
    with pytest.raises(ValueError): topology_trial(seed,passes)
