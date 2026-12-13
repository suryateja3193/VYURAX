from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import pytest
from backend.app.models.ai_security_models import (
    AdvisoryOutcome, AdvisoryReference, AnalysisRequest, AnalysisTask, EvidenceKind,
    EvidenceReference, EvidenceState, RiskLevel, detached_advisory, detached_request,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def ref():
    return EvidenceReference('event-1', 1, EvidenceKind.SECURITY_EVENT, EvidenceState.REPORTED, NOW, 'a'*64)


def request():
    return AnalysisRequest('request-1', AnalysisTask.CORRELATION, NOW, (ref(),))


@pytest.mark.parametrize('field,value', [('reference_id','a b'),('reference_id',''),('reference_id','x'*129),('layer',True),('layer',0),('layer',9),('kind','security_event'),('state','reported'),('observed_at',NOW.replace(tzinfo=None)),('evidence_digest','A'*64),('evidence_digest','a'*63)])
def test_invalid_reference(field,value):
    with pytest.raises(ValueError):
        replace(ref(), **{field:value})


@pytest.mark.parametrize('field,value', [('request_id',''),('task','correlation'),('evaluated_at',NOW.replace(tzinfo=None)),('evidence',()),('evidence',[]),('evidence',(ref(),ref())),('evidence',(None,)),('evidence',(replace(ref(),observed_at=NOW+timedelta(seconds=1)),)),('evidence',(replace(ref(),observed_at=NOW-timedelta(seconds=301)),)),('evidence',tuple(replace(ref(),reference_id=f'e-{i}') for i in range(65)))])
def test_invalid_request(field,value):
    with pytest.raises(ValueError):
        replace(request(), **{field:value})


def test_freshness_boundary_and_detachment():
    r=replace(request(),evidence=(replace(ref(),observed_at=NOW-timedelta(seconds=300)),))
    copy=detached_request(r)
    assert copy==r and copy is not r and copy.evidence[0] is not r.evidence[0]
    with pytest.raises(FrozenInstanceError):
        r.request_id='changed'


@pytest.mark.parametrize('state',[s for s in EvidenceState if s is not EvidenceState.REPORTED])
def test_uncertain_evidence_preserved(state):
    assert replace(request(),evidence=(replace(ref(),state=state,observed_at=NOW-timedelta(days=1)),)).evidence[0].state is state


@pytest.mark.parametrize('outcome,risk,ids',[(AdvisoryOutcome.REVIEW_REQUIRED,RiskLevel.HIGH,()),(AdvisoryOutcome.UNKNOWN,RiskLevel.HIGH,()),(AdvisoryOutcome.UNAVAILABLE,RiskLevel.UNKNOWN,('event-1',)),(AdvisoryOutcome.REJECTED,RiskLevel.UNKNOWN,('event-1',)),(AdvisoryOutcome.REVIEW_REQUIRED,RiskLevel.HIGH,('event-1','event-1')),(AdvisoryOutcome.REVIEW_REQUIRED,RiskLevel.HIGH,['event-1']),('review_required',RiskLevel.HIGH,('event-1',))])
def test_invalid_advisory(outcome,risk,ids):
    with pytest.raises(ValueError):
        AdvisoryReference('request-1',outcome,risk,ids)


def test_advisory_boundary():
    a=AdvisoryReference('request-1',AdvisoryOutcome.REVIEW_REQUIRED,RiskLevel.HIGH,('event-1',))
    assert a.reference_only and a.human_review_required
    assert not a.operational_execution_authorized and not a.source_provenance_authenticated
    assert detached_advisory(a)==a
    object.__setattr__(a,'operational_execution_authorized',True)
    with pytest.raises(ValueError):
        detached_advisory(a)
