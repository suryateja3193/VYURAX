import pytest
from backend.app.core.research_ai_robustness import PROBES, probe, robustness_trial
from backend.app.core.research_ai_comparison import cases
from backend.app.models.ai_security_models import AdvisoryOutcome

@pytest.mark.parametrize('kind',PROBES)
def test_rejected_or_unavailable(kind):
    p=next(c[1] for c in cases(8101) if c[2] is AdvisoryOutcome.REVIEW_REQUIRED)
    assert probe(p,kind) is True

def test_unknown_probe():
    with pytest.raises(ValueError): probe(None,'invalid')

def test_trial_inventory():
    t=robustness_trial(8101,1); assert t['correct']==56 and t['failures']==0
    assert len({a['identity'] for a in t['attempts']})==56
    assert all(a['operational_execution_authorized'] is False for a in t['attempts'])
