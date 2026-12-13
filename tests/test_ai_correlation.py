from datetime import timedelta
import pytest
from backend.app.core.ai_correlation import correlate_events
from backend.app.core.ai_telemetry import normalize_telemetry
from backend.app.core.ai_privacy import project_telemetry
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, EvidenceState
from test_ai_telemetry import NOW,row,norm
from test_ai_privacy import KEY


def project(*rows):
    return project_telemetry(normalize_telemetry('correlation-1',AnalysisTask.CORRELATION,NOW,rows),KEY)


@pytest.mark.parametrize('offset,layer,kind,count', [(0,8,EvidenceKind.SECURITY_EVENT,1),(60,8,EvidenceKind.SECURITY_EVENT,1),(61,8,EvidenceKind.SECURITY_EVENT,0),(0,3,EvidenceKind.SECURITY_EVENT,0),(0,8,EvidenceKind.HEALTH,0)])
def test_pairs(offset,layer,kind,count):
    p=project(row(),row(reference_id='other',layer=layer,kind=kind,observed_at=NOW-timedelta(seconds=offset)))
    r=correlate_events(p,NOW)
    assert len(r.pairs)==count and r.outcome is (AdvisoryOutcome.REVIEW_REQUIRED if count else AdvisoryOutcome.UNKNOWN)
    assert r.metadata_sha256==p.telemetry.metadata_sha256 and not r.causal_relationship_verified and not r.operational_execution_authorized
    assert all(set(pair)<={e.reference_id for e in p.telemetry.request.evidence} for pair in r.pairs)


@pytest.mark.parametrize('state,outcome', [(EvidenceState.MISSING,AdvisoryOutcome.UNKNOWN),(EvidenceState.CONFLICTING,AdvisoryOutcome.REJECTED),(EvidenceState.UNTRUSTED,AdvisoryOutcome.REJECTED),(EvidenceState.UNAVAILABLE,AdvisoryOutcome.UNAVAILABLE)])
def test_incomplete(state,outcome):
    p=project(row(),row(reference_id='other',layer=8,state=state))
    r=correlate_events(p,NOW)
    assert r.pairs==() and r.outcome is outcome


def test_bounded_all_layers():
    p=project(*(row(reference_id=f'e{i}',layer=i%8+1) for i in range(64)))
    r=correlate_events(p,NOW)
    assert len(r.pairs)==1792 and len(set(r.pairs))==1792


def test_order_independent():
    a,b=row(),row(reference_id='other',layer=8)
    assert correlate_events(project(a,b),NOW)==correlate_events(project(b,a),NOW)


def test_wrong_task():
    with pytest.raises(ValueError):
        correlate_events(project_telemetry(norm(row()),KEY),NOW)


def test_expired():
    with pytest.raises(ValueError):
        correlate_events(project(row()),NOW+timedelta(seconds=301))
