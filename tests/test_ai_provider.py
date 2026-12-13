from dataclasses import replace
from datetime import datetime, timezone
import pytest
from backend.app.core.ai_provider import AnalysisProvider, ProviderDescriptor, ProviderKind, validate_provider_response
from backend.app.models.ai_security_models import AdvisoryOutcome, AdvisoryReference, AnalysisRequest, AnalysisTask, EvidenceKind, EvidenceReference, EvidenceState, RiskLevel

NOW=datetime(2026,1,1,tzinfo=timezone.utc)


def fixture():
    d=ProviderDescriptor('reference','v1',ProviderKind.DETERMINISTIC_REFERENCE)
    r=AnalysisRequest('request-1',AnalysisTask.CORRELATION,NOW,(EvidenceReference('event-1',1,EvidenceKind.SECURITY_EVENT,EvidenceState.REPORTED,NOW,'a'*64),))
    a=AdvisoryReference(r.request_id,AdvisoryOutcome.REVIEW_REQUIRED,RiskLevel.HIGH,('event-1',))
    return r,d,a


def test_abstract_provider():
    with pytest.raises(TypeError):
        AnalysisProvider()


@pytest.mark.parametrize('field,value',[('provider_id',''),('provider_id','with space'),('revision',''),('kind','local_model')])
def test_descriptor(field,value):
    _,d,_=fixture()
    with pytest.raises(ValueError):
        replace(d,**{field:value})


def test_bound_advisory():
    r,d,a=fixture()
    result=validate_provider_response(r,d,d,a)
    assert result==a and result is not a and not result.operational_execution_authorized


@pytest.mark.parametrize('field,value',[('provider_id','other'),('revision','v2'),('kind',ProviderKind.LOCAL_MODEL)])
def test_provider_mismatch(field,value):
    r,d,a=fixture()
    assert validate_provider_response(r,replace(d,**{field:value}),d,a).outcome is AdvisoryOutcome.REJECTED


@pytest.mark.parametrize('field,value',[('request_id','other'),('evidence_ids',('unknown',))])
def test_response_mismatch(field,value):
    r,d,a=fixture()
    assert validate_provider_response(r,d,d,replace(a,**{field:value})).outcome is AdvisoryOutcome.REJECTED


@pytest.mark.parametrize('value',[None,{},'invalid',True])
def test_bad_response(value):
    r,d,_=fixture()
    assert validate_provider_response(r,d,d,value).outcome is AdvisoryOutcome.REJECTED


@pytest.mark.parametrize('state',[s for s in EvidenceState if s is not EvidenceState.REPORTED])
def test_missing_evidence_cannot_support_review(state):
    r,d,a=fixture()
    r=replace(r,evidence=(replace(r.evidence[0],state=state),))
    assert validate_provider_response(r,d,d,a).outcome is AdvisoryOutcome.REJECTED


def test_partial_evidence_unknown():
    r,d,a=fixture()
    r=replace(r,evidence=r.evidence+(replace(r.evidence[0],reference_id='event-2',state=EvidenceState.MISSING),))
    assert validate_provider_response(r,d,d,a).outcome is AdvisoryOutcome.UNKNOWN


def test_no_indicator_needs_evidence():
    r,d,_=fixture()
    a=AdvisoryReference(r.request_id,AdvisoryOutcome.NO_INDICATOR_REPORTED,RiskLevel.UNKNOWN)
    assert validate_provider_response(r,d,d,a).outcome is AdvisoryOutcome.REJECTED


def test_forged_authority_rejected():
    r,d,a=fixture()
    object.__setattr__(a,'operational_execution_authorized',True)
    assert validate_provider_response(r,d,d,a).outcome is AdvisoryOutcome.REJECTED


@pytest.mark.parametrize('outcome',[AdvisoryOutcome.UNKNOWN,AdvisoryOutcome.UNAVAILABLE,AdvisoryOutcome.REJECTED])
def test_inconclusive_preserved(outcome):
    r,d,_=fixture()
    a=AdvisoryReference(r.request_id,outcome,RiskLevel.UNKNOWN)
    assert validate_provider_response(r,d,d,a)==a
