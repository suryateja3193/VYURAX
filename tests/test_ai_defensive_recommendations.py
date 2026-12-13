import pytest
from backend.app.core.ai_defensive_recommendations import recommend_defensive_review, ReviewCode
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, EvidenceState, RiskLevel
from test_ai_telemetry import NOW,row
from test_ai_threat_context import project
from test_ai_prioritization import cfg


@pytest.mark.parametrize('kind,code',list(zip(EvidenceKind,ReviewCode)))
def test_fixed_explanation(kind,code):
    p=project(AnalysisTask.DEFENSIVE_RECOMMENDATION,row(kind=kind))
    r=recommend_defensive_review(p,cfg(True,0),NOW)
    assert r.outcome is AdvisoryOutcome.REVIEW_REQUIRED and len(r.recommendations)==1
    item=r.recommendations[0]
    assert item.code is code and item.layer==3 and item.evidence_id==p.telemetry.request.evidence[0].reference_id
    assert r.metadata_sha256==p.telemetry.metadata_sha256 and r.configuration_revision==2
    assert r.risk is RiskLevel.UNKNOWN and r.human_review_required and not r.operational_execution_authorized


@pytest.mark.parametrize('enabled,provider,outcome',[(False,0,AdvisoryOutcome.UNAVAILABLE),(True,1,AdvisoryOutcome.UNKNOWN)])
def test_nonreview_provider(enabled,provider,outcome):
    r=recommend_defensive_review(project(AnalysisTask.DEFENSIVE_RECOMMENDATION,row()),cfg(enabled,provider),NOW)
    assert r.outcome is outcome and not r.recommendations


@pytest.mark.parametrize('state,outcome',[(EvidenceState.UNTRUSTED,AdvisoryOutcome.REJECTED),(EvidenceState.MISSING,AdvisoryOutcome.UNKNOWN),(EvidenceState.UNAVAILABLE,AdvisoryOutcome.UNAVAILABLE)])
def test_uncertainty(state,outcome):
    r=recommend_defensive_review(project(AnalysisTask.DEFENSIVE_RECOMMENDATION,row(state=state)),cfg(True,0),NOW)
    assert r.outcome is outcome and not r.recommendations


def test_wrong_task():
    with pytest.raises(ValueError):
        recommend_defensive_review(project(AnalysisTask.PRIORITIZATION,row()),cfg(True,0),NOW)
