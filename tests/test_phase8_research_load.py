import pytest
from backend.app.core.research_load import load_trial

@pytest.mark.parametrize('workers',[1,2,4])
def test_load(workers):
    r=load_trial(8101,workers,1)
    assert r['correct']==56 and r['completed_passes']==1 and not r['failures']

@pytest.mark.parametrize('workers,passes,duration',[(0,1,0),(8,1,0),(True,1,0),(1,201,0),(1,1,-1)])
def test_bound(workers,passes,duration):
    with pytest.raises(ValueError): load_trial(8101,workers,passes,duration)

def test_cap():
    r=load_trial(8101,2,1,5_000_000_000)
    assert r['completed_passes']==1 and len(r['attempts'])==56
