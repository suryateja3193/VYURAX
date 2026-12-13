from datetime import timedelta
import pytest
from backend.app.core.ai_incident_summary import summarize_incident
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, EvidenceState, RiskLevel
from test_ai_telemetry import NOW, row
from test_ai_threat_context import project


def test_counts():
    p=project(AnalysisTask.INCIDENT_SUMMARY,row(),row(reference_id='other',layer=8,kind=EvidenceKind.HEALTH))
    r=summarize_incident(p,NOW)
    assert r.evidence_count==r.reported_count==2 and r.reported_layers==(3,8)
    assert dict(r.kind_counts)[EvidenceKind.HEALTH]==1 and dict(r.state_counts)[EvidenceState.REPORTED]==2
    assert r.review_evidence_ids==tuple(sorted(e.reference_id for e in p.telemetry.request.evidence))
    assert r.metadata_sha256==p.telemetry.metadata_sha256 and r.risk is RiskLevel.UNKNOWN
    assert not r.incident_confirmed and not r.operational_execution_authorized and r.human_review_required


@pytest.mark.parametrize('state,outcome',[(EvidenceState.UNTRUSTED,AdvisoryOutcome.REJECTED),(EvidenceState.MISSING,AdvisoryOutcome.UNKNOWN),(EvidenceState.UNAVAILABLE,AdvisoryOutcome.UNAVAILABLE),(EvidenceState.CONFLICTING,AdvisoryOutcome.REJECTED),(EvidenceState.STALE,AdvisoryOutcome.UNKNOWN)])
def test_uncertainty(state,outcome):
    r=summarize_incident(project(AnalysisTask.INCIDENT_SUMMARY,row(),row(reference_id='other',state=state)),NOW)
    assert r.outcome is outcome and not r.review_evidence_ids and r.reported_count==1
    assert dict(r.state_counts)[state]==1 and sum(dict(r.kind_counts).values())==1


def test_order_independent():
    a,b=row(),row(reference_id='other',layer=8)
    assert summarize_incident(project(AnalysisTask.INCIDENT_SUMMARY,a,b),NOW)==summarize_incident(project(AnalysisTask.INCIDENT_SUMMARY,b,a),NOW)


def test_wrong_task():
    with pytest.raises(ValueError):
        summarize_incident(project(AnalysisTask.CORRELATION,row()),NOW)


def test_expiry():
    with pytest.raises(ValueError):
        summarize_incident(project(AnalysisTask.INCIDENT_SUMMARY,row()),NOW+timedelta(seconds=301))
