import pytest
from backend.app.core.research_ai_comparison import cases, configuration, pair_attempt, paired_trial
from backend.app.models.ai_security_models import AdvisoryOutcome

@pytest.mark.parametrize('seed',[8101,8102,8103])
def test_paired_inventory(seed):
    fixtures=cases(seed)
    assert len(fixtures)==len({c[0] for c in fixtures})==56
    assert sum(c[2] is AdvisoryOutcome.REVIEW_REQUIRED for c in fixtures)==8
    assert all(len(c[1].telemetry.request.evidence)==5 for c in fixtures)

def test_unknown_seed():
    with pytest.raises(ValueError): cases(0)

def test_unknown_provider():
    with pytest.raises(ValueError): configuration(True)

def test_pair_both_orders():
    case=next(c for c in cases(8101) if c[2] is AdvisoryOutcome.REVIEW_REQUIRED)
    a,b=pair_attempt(case),pair_attempt(case,(1,0))
    assert a['correct'] and b['correct'] and a['providers']['1']['top1_preference_match'] is True
    assert a['operational_execution_authorized'] is False

def test_trial_inventory():
    a=paired_trial(8101,2)
    assert a['correct']==112 and a['failures']==0
    assert all(len(x['providers'])==2 for x in a['attempts'])
