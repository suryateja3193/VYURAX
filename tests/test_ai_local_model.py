from dataclasses import replace
from fractions import Fraction
import pytest
from backend.app.core.ai_local_model import LocalStatisticalProvider, PriorityModel, fit_priority_model, synthetic_model, local_descriptor
from backend.app.core.ai_provider import ProviderKind, validate_provider_response
from backend.app.models.ai_security_models import AdvisoryOutcome, AnalysisTask, EvidenceKind, EvidenceState, RiskLevel
from test_ai_reference_provider import request_for


def test_reproducible_fit():
    m = synthetic_model()
    assert m == synthetic_model() and len(m.fingerprint()) == 64
    assert m.score(EvidenceKind.SECURITY_EVENT) == Fraction(7,10)
    assert m.score(EvidenceKind.OWNERSHIP) == Fraction(8,10)
    assert local_descriptor().revision == 'sha256:' + m.fingerprint()
    assert local_descriptor().kind is ProviderKind.LOCAL_MODEL


def test_fit_uses_actual_labels():
    samples = tuple((k, b) for k in EvidenceKind for b in (True, False))
    model = fit_priority_model(samples)
    assert model.score(EvidenceKind.HEALTH) == Fraction(1,2)
    trained = fit_priority_model(samples + ((EvidenceKind.HEALTH, True),))
    assert trained.score(EvidenceKind.HEALTH) == Fraction(3,5)
    assert trained.fingerprint() != model.fingerprint()


@pytest.mark.parametrize('samples', [(), [], ((EvidenceKind.HEALTH, 1),), ((EvidenceKind.HEALTH, True),), (('health',True),), ((EvidenceKind.HEALTH, True),)*129])
def test_invalid_training(samples):
    with pytest.raises(ValueError):
        fit_priority_model(samples)


@pytest.mark.parametrize('counts', [(), [], ((EvidenceKind.HEALTH, True, 2),)*5, ((EvidenceKind.HEALTH, 200, 2),)*5])
def test_invalid_artifact(counts):
    with pytest.raises(ValueError):
        PriorityModel(counts)


def test_model_order_is_not_alphabetical():
    p = LocalStatisticalProvider()
    r = request_for(*([EvidenceState.REPORTED]*5))
    a = p.analyze(r)
    assert a.evidence_ids == ('ref-4','ref-0','ref-3','ref-2','ref-1')
    assert a == p.analyze(replace(r,evidence=tuple(reversed(r.evidence))))
    assert a.risk is RiskLevel.UNKNOWN and not a.operational_execution_authorized
    assert validate_provider_response(r,p.descriptor(),p.descriptor(),a) == a


@pytest.mark.parametrize('task', [t for t in AnalysisTask if t is not AnalysisTask.PRIORITIZATION])
def test_unsupported_task(task):
    a = LocalStatisticalProvider().analyze(request_for(EvidenceState.REPORTED,task=task))
    assert a.outcome is AdvisoryOutcome.UNKNOWN and not a.evidence_ids


@pytest.mark.parametrize('state,outcome', [(EvidenceState.MISSING,AdvisoryOutcome.UNKNOWN),(EvidenceState.STALE,AdvisoryOutcome.UNKNOWN),(EvidenceState.UNTRUSTED,AdvisoryOutcome.REJECTED),(EvidenceState.CONFLICTING,AdvisoryOutcome.REJECTED),(EvidenceState.UNAVAILABLE,AdvisoryOutcome.UNAVAILABLE),(EvidenceState.UNKNOWN,AdvisoryOutcome.UNKNOWN)])
def test_no_inference_from_incomplete_evidence(state,outcome):
    a = LocalStatisticalProvider().analyze(request_for(EvidenceState.REPORTED,state))
    assert a.outcome is outcome and not a.evidence_ids


def test_maximum_evidence():
    r = request_for(*([EvidenceState.REPORTED]*64))
    a = LocalStatisticalProvider().analyze(r)
    assert len(a.evidence_ids) == 64 and set(a.evidence_ids) == {x.reference_id for x in r.evidence}
