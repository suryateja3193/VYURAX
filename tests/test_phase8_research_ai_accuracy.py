import pytest
from backend.app.core.research_ai_accuracy import provider_metrics, accuracy_trial

@pytest.mark.parametrize('index',['0','1'])
def test_contract_classification(index):
    t=accuracy_trial(8101,1); m=t['metrics'][index]
    assert m['classification']['true_positive']==8
    assert m['classification']['true_negative']==48
    assert m['classification']['false_positive']==m['classification']['false_negative']==0
    assert m['top1_eligible']==8 and m['latency']['count']==56

def test_model_preference():
    m=accuracy_trial(8102,1)['metrics']['1']; assert m['top1_matches']==m['top1_eligible']==8

def test_false_negative_preserved():
    a=[dict(expected='review_required',providers={'0':dict(outcome='unavailable',top1_preference_match=None,elapsed_ns=1)})]
    m=provider_metrics(a,'0'); assert m['classification']['false_negative']==1 and m['top1_matches']==0

def test_false_positive_preserved():
    a=[dict(expected='unknown',providers={'0':dict(outcome='review_required',top1_preference_match=None,elapsed_ns=1)})]
    assert provider_metrics(a,'0')['classification']['false_positive']==1

def test_empty_rejected():
    with pytest.raises(ValueError): provider_metrics([],'0')
