import pytest
from backend.app.core.production_ai_inference import infer_advisory
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceState
from test_ai_telemetry import NOW, row
from test_ai_privacy import KEY


def call(**kw):
    return infer_advisory('fixture-review',AnalysisTask.PRIORITIZATION,NOW,kw.pop('rows',(row(),)),kw.pop('key',KEY),**kw)


def test_default_disabled():
    assert call().advisory.outcome is AdvisoryOutcome.UNAVAILABLE


def test_real_local_worker():
    result=call(enabled=True,timeout_ms=5000)
    assert result.advisory.outcome is AdvisoryOutcome.REVIEW_REQUIRED
    assert result.advisory.request_id.startswith('req:')
    assert all(x.startswith('ev:') for x in result.advisory.evidence_ids)
    assert not result.advisory.operational_execution_authorized

@pytest.mark.parametrize('state,outcome',[(EvidenceState.MISSING,AdvisoryOutcome.UNKNOWN),(EvidenceState.CONFLICTING,AdvisoryOutcome.REJECTED),(EvidenceState.UNAVAILABLE,AdvisoryOutcome.UNAVAILABLE)])
def test_inconclusive(state,outcome):
    assert call(enabled=True,rows=(row(state=state),),timeout_ms=5000).advisory.outcome is outcome

@pytest.mark.parametrize('kw',[{'enabled':1},{'timeout_ms':0},{'timeout_ms':5001},{'key':b'x'*32},{'rows':()}])
def test_invalid(kw):
    with pytest.raises(ValueError):
        call(**kw)
