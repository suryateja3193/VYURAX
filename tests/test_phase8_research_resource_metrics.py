import pytest
from backend.app.core.research_resource_metrics import resource_summary

def test_resource():
    r=resource_summary([{'cpu_ns':10,'elapsed_ns':20}],100)
    assert r['cpu_percent_of_one_core']==50 and r['serialized_trials_bytes']>0

def test_zero_unresolved():
    assert resource_summary([{'cpu_ns':0,'elapsed_ns':20}],100)['cpu_percent_of_one_core'] is None

@pytest.mark.parametrize('cpu,wall',[(-1,20),(1,0),(True,20),(1,False)])
def test_invalid(cpu,wall):
    with pytest.raises(ValueError): resource_summary([{'cpu_ns':cpu,'elapsed_ns':wall}],100)
