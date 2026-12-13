import pytest
from backend.app.core.research_ai_ablation import MODES, ablation_attempt, ablation_trial
from backend.app.core.research_ai_comparison import cases

@pytest.mark.parametrize('mode',MODES)
def test_modes(mode):
    for case in cases(8101):
        a=ablation_attempt(case,mode)
        assert a['correct'] and a['operational_execution_authorized'] is False

def test_invalid_mode():
    with pytest.raises(ValueError): ablation_attempt(cases(8101)[0],'invalid')

def test_trial_counts():
    t=ablation_trial(8101,1)
    assert t['correct']==168 and t['failures']==0
    assert all(t['mode_latency'][m]['count']==56 for m in MODES)

def test_invalid_budget():
    with pytest.raises(ValueError): ablation_trial(8101,0)
