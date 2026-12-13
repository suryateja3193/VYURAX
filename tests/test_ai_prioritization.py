from datetime import timedelta
import pytest
from backend.app.core.ai_prioritization import prioritize_evidence
from backend.app.core.ai_provider_lifecycle import ProviderConfiguration, known_descriptors
from backend.app.core.ai_privacy import project_telemetry
from backend.app.core.ai_local_model import synthetic_model
from backend.app.models.ai_security_models import AdvisoryOutcome, EvidenceKind, EvidenceState, RiskLevel
from test_ai_telemetry import NOW,row,norm
from test_ai_privacy import KEY
from test_ai_correlation import project


def cfg(enabled=True,provider=1):
    return ProviderConfiguration(2,enabled,known_descriptors()[provider])


def test_all_features_review_order():
    p=project_telemetry(norm(*(row(reference_id=f'e{i}',kind=k) for i,k in enumerate(EvidenceKind))),KEY)
    refs=p.telemetry.request.evidence
    result=prioritize_evidence(p,cfg(),NOW)
    assert result.ordered_evidence_ids==tuple(r.reference_id for r in sorted(refs,key=lambda r:(-synthetic_model().score(r.kind),r.reference_id)))
    assert result.outcome is AdvisoryOutcome.REVIEW_REQUIRED and result.risk is RiskLevel.UNKNOWN
    assert result.human_review_required and not result.calibrated_risk_verified and not result.operational_execution_authorized
    assert result.metadata_sha256==p.telemetry.metadata_sha256 and result.configuration_revision==2


@pytest.mark.parametrize('enabled,provider', [(False,1),(True,0),(False,0)])
def test_unavailable(enabled,provider):
    r=prioritize_evidence(project_telemetry(norm(row()),KEY),cfg(enabled,provider),NOW)
    assert r.outcome is AdvisoryOutcome.UNAVAILABLE and not r.ordered_evidence_ids


@pytest.mark.parametrize('state,outcome', [(EvidenceState.MISSING,AdvisoryOutcome.UNKNOWN),(EvidenceState.UNTRUSTED,AdvisoryOutcome.REJECTED),(EvidenceState.CONFLICTING,AdvisoryOutcome.REJECTED),(EvidenceState.UNAVAILABLE,AdvisoryOutcome.UNAVAILABLE)])
def test_uncertain(state,outcome):
    r=prioritize_evidence(project_telemetry(norm(row(state=state)),KEY),cfg(),NOW)
    assert r.outcome is outcome and not r.ordered_evidence_ids and r.risk is RiskLevel.UNKNOWN


def test_ties():
    p=project_telemetry(norm(row(),row(reference_id='other')),KEY)
    r=prioritize_evidence(p,cfg(),NOW)
    assert r.ordered_evidence_ids==tuple(sorted(e.reference_id for e in p.telemetry.request.evidence))


def test_wrong_task():
    with pytest.raises(ValueError):
        prioritize_evidence(project(row()),cfg(),NOW)


def test_expired():
    with pytest.raises(ValueError):
        prioritize_evidence(project_telemetry(norm(row()),KEY),cfg(),NOW+timedelta(seconds=301))
