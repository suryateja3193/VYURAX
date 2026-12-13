from datetime import timedelta
import pytest
from backend.app.core.ai_threat_context import assess_threat_context
from backend.app.core.ai_telemetry import normalize_telemetry
from backend.app.core.ai_privacy import project_telemetry
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, EvidenceState, RiskLevel
from test_ai_telemetry import NOW, row
from test_ai_privacy import KEY


def project(task, *rows):
    return project_telemetry(normalize_telemetry('context-1',task,NOW,rows),KEY)


@pytest.mark.parametrize('offset,layer,count',[(0,8,0),(1,8,1),(60,8,1),(61,8,0),(1,3,0)])
def test_temporal_context(offset,layer,count):
    p=project(AnalysisTask.THREAT_CONTEXT,row(),row(reference_id='other',layer=layer,observed_at=NOW-timedelta(seconds=offset)))
    r=assess_threat_context(p,NOW)
    assert len(r.temporal_pairs)==count and r.outcome is AdvisoryOutcome.REVIEW_REQUIRED
    assert r.risk is RiskLevel.UNKNOWN and not r.attack_path_verified and not r.operational_execution_authorized
    assert r.metadata_sha256==p.telemetry.metadata_sha256
    if count:
        ordered=sorted(p.telemetry.request.evidence,key=lambda e:e.observed_at)
        assert r.temporal_pairs==((ordered[0].reference_id,ordered[1].reference_id),)


@pytest.mark.parametrize('state,outcome',[(EvidenceState.UNTRUSTED,AdvisoryOutcome.REJECTED),(EvidenceState.MISSING,AdvisoryOutcome.UNKNOWN),(EvidenceState.UNAVAILABLE,AdvisoryOutcome.UNAVAILABLE),(EvidenceState.CONFLICTING,AdvisoryOutcome.REJECTED)])
def test_uncertainty(state,outcome):
    r=assess_threat_context(project(AnalysisTask.THREAT_CONTEXT,row(state=state)),NOW)
    assert r.outcome is outcome and not r.temporal_pairs and not r.observed_layers


def test_no_event():
    r=assess_threat_context(project(AnalysisTask.THREAT_CONTEXT,row(kind=EvidenceKind.HEALTH)),NOW)
    assert r.outcome is AdvisoryOutcome.UNKNOWN


def test_wrong_task():
    with pytest.raises(ValueError):
        assess_threat_context(project(AnalysisTask.PRIORITIZATION,row()),NOW)


def test_expiry():
    with pytest.raises(ValueError):
        assess_threat_context(project(AnalysisTask.THREAT_CONTEXT,row()),NOW+timedelta(seconds=301))
