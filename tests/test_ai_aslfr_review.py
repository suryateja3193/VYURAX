from datetime import timedelta
import pytest
from backend.app.core.ai_aslfr_review import assess_aslfr_review
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceKind, EvidenceState, RiskLevel
from test_ai_telemetry import NOW,row
from test_ai_threat_context import project
from test_ai_prioritization import cfg


def evidence(layer=3):
    return tuple(row(reference_id=f'item-{i}',kind=k,layer=layer) for i,k in enumerate((EvidenceKind.HEALTH,EvidenceKind.OWNERSHIP,EvidenceKind.SECURITY_EVENT)))


@pytest.mark.parametrize('layer',range(1,9))
def test_reference_only(layer):
    p=project(AnalysisTask.ASLFR_REVIEW,*evidence(layer))
    r=assess_aslfr_review(p,cfg(True,0),NOW,layer)
    assert r.outcome is AdvisoryOutcome.REVIEW_REQUIRED and r.layer==layer and not r.missing_kinds
    assert r.review_evidence_ids==tuple(sorted(e.reference_id for e in p.telemetry.request.evidence))
    assert r.metadata_sha256==p.telemetry.metadata_sha256 and r.risk is RiskLevel.UNKNOWN
    assert r.reference_only and r.human_review_required and not any((r.component_identity_verified,r.formation_verified,r.recovery_readiness_verified,r.recovery_executed,r.operational_execution_authorized))


@pytest.mark.parametrize('index',range(3))
def test_missing_kind(index):
    rows=evidence(); p=project(AnalysisTask.ASLFR_REVIEW,*(r for i,r in enumerate(rows) if i!=index))
    r=assess_aslfr_review(p,cfg(True,0),NOW,3)
    assert r.outcome is AdvisoryOutcome.UNKNOWN and r.missing_kinds==(rows[index]['kind'],) and not r.review_evidence_ids


@pytest.mark.parametrize('layer',[True,0,9,4])
def test_bad_layer(layer):
    with pytest.raises(ValueError):
        assess_aslfr_review(project(AnalysisTask.ASLFR_REVIEW,*evidence()),cfg(True,0),NOW,layer)


def test_mixed_layer():
    a,b,c=evidence()
    with pytest.raises(ValueError):
        assess_aslfr_review(project(AnalysisTask.ASLFR_REVIEW,a,b,c|{'layer':8}),cfg(True,0),NOW,3)


@pytest.mark.parametrize('enabled,provider,outcome',[(False,0,AdvisoryOutcome.UNAVAILABLE),(True,1,AdvisoryOutcome.UNKNOWN)])
def test_provider(enabled,provider,outcome):
    r=assess_aslfr_review(project(AnalysisTask.ASLFR_REVIEW,*evidence()),cfg(enabled,provider),NOW,3)
    assert r.outcome is outcome and not r.review_evidence_ids


def test_conflict():
    a,b,c=evidence()
    r=assess_aslfr_review(project(AnalysisTask.ASLFR_REVIEW,a,b,c|{'state':EvidenceState.CONFLICTING}),cfg(True,0),NOW,3)
    assert r.outcome is AdvisoryOutcome.REJECTED and not r.review_evidence_ids


def test_wrong_task():
    with pytest.raises(ValueError):
        assess_aslfr_review(project(AnalysisTask.CADR_REVIEW,*evidence()),cfg(True,0),NOW,3)


def test_expiry():
    with pytest.raises(ValueError):
        assess_aslfr_review(project(AnalysisTask.ASLFR_REVIEW,*evidence()),cfg(True,0),NOW+timedelta(seconds=301),3)
