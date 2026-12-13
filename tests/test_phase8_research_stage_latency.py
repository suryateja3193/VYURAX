import pytest
from backend.app.core.research_pipeline import run_trial
from backend.app.core.research_stage_latency import stage_summary

def test_stages():
    r=run_trial(8102,1)
    assert all(x['count']==56 for x in stage_summary(r).values())

@pytest.mark.parametrize('value',[(1,2),(-1,2,3),(1,2,True),(1,2,3)])
def test_invalid(value):
    with pytest.raises(ValueError): stage_summary({'mode':'pipeline','failures':0,'attempts':[{'stage_ns':value,'elapsed_ns':100,'correct':True}]})

def test_reference():
    with pytest.raises(ValueError): stage_summary(run_trial(8102,1,'reference'))
