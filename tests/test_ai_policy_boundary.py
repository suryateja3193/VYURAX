from datetime import timedelta
import pytest
from backend.app.core.ai_policy_boundary import assess_policy_boundary, ReviewDisposition
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, EvidenceState, RiskLevel
from test_ai_telemetry import NOW, row
from test_ai_threat_context import project
from test_ai_prioritization import cfg


ENGINES = (AnalysisTask.ASLFR_REVIEW, AnalysisTask.CADR_REVIEW, AnalysisTask.ACRR_REVIEW)


def evidence():
    return tuple(row(reference_id=f'policy-{i}', kind=k, layer=3) for i,k in enumerate(EvidenceKind))


@pytest.mark.parametrize('task', list(AnalysisTask))
def test_manual_review_only(task):
    p = project(task, *evidence())
    r = assess_policy_boundary(p, cfg(True,0), NOW, layer=3 if task in ENGINES else None)
    assert r.disposition is ReviewDisposition.MANUAL_REVIEW and r.review_evidence_count == 5
    assert r.metadata_sha256 == p.telemetry.metadata_sha256 and r.risk is RiskLevel.UNKNOWN
    assert r.reference_only and r.human_review_required
    assert not any((r.human_approval_verified, r.execution_permitted, r.operational_execution_authorized, r.source_provenance_authenticated))


@pytest.mark.parametrize('task', ENGINES)
def test_incomplete_engine_review(task):
    r = assess_policy_boundary(project(task,row()),cfg(True,0),NOW,layer=3)
    assert r.disposition is ReviewDisposition.WITHHOLD and r.outcome is AdvisoryOutcome.UNKNOWN
    assert r.review_evidence_count == 0


@pytest.mark.parametrize('state,outcome',[(EvidenceState.UNTRUSTED,AdvisoryOutcome.REJECTED),(EvidenceState.MISSING,AdvisoryOutcome.UNKNOWN),(EvidenceState.UNAVAILABLE,AdvisoryOutcome.UNAVAILABLE)])
def test_untrusted_or_missing(state,outcome):
    r = assess_policy_boundary(project(AnalysisTask.PRIORITIZATION,row(state=state)),cfg(True,0),NOW)
    assert r.disposition is ReviewDisposition.WITHHOLD and r.outcome is outcome and not r.execution_permitted


def test_disabled():
    r = assess_policy_boundary(project(AnalysisTask.PRIORITIZATION,row()),cfg(False,0),NOW)
    assert r.disposition is ReviewDisposition.WITHHOLD and r.outcome is AdvisoryOutcome.UNAVAILABLE


def test_no_approval_parameter():
    with pytest.raises(TypeError):
        assess_policy_boundary(project(AnalysisTask.PRIORITIZATION,row()),cfg(True,0),NOW,approved=True)


@pytest.mark.parametrize('task,layer',[(AnalysisTask.CADR_REVIEW,None),(AnalysisTask.ACRR_REVIEW,4),(AnalysisTask.PRIORITIZATION,3)])
def test_bad_scope(task,layer):
    with pytest.raises(ValueError):
        assess_policy_boundary(project(task,*evidence()),cfg(True,0),NOW,layer=layer)


def test_expired():
    with pytest.raises(ValueError):
        assess_policy_boundary(project(AnalysisTask.PRIORITIZATION,row()),cfg(True,0),NOW+timedelta(seconds=301))
