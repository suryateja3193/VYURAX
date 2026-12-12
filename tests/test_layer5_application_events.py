from dataclasses import fields, replace
from datetime import timedelta
import hashlib
import runpy
from pathlib import Path

import pytest
from backend.app.models import layer5_application_models as M
from backend.app.core import layer5_application_events as E
from backend.app.core import layer5_application_inventory as I
from backend.app.core import layer5_request_policy as P
from backend.app.core import layer5_application_integrity as G

# Use the actual accepted fixtures and evaluators, not mocked outcomes.
REQUEST=runpy.run_path(str(Path(__file__).with_name('test_layer5_request_policy.py')))
INTEGRITY=runpy.run_path(str(Path(__file__).with_name('test_layer5_application_integrity.py')))
O,R,T=E.EventOutcome,E.EventReason,E.ThreatOutcome
K,A=E.EventKind,E.Availability
PAYLOAD=b'controlled synthetic evidence metadata'


def setup(kind=K.REQUEST_POLICY):
    if kind is K.REQUEST_POLICY:
        data=REQUEST['fixture'](); data['identity_context']=REQUEST['identity'](data)
        scope=data['route'].scope; subject=data['record']['request_id']
        ctx=dict(request_record=data['record'],route=data['route'],policy_reference=data['policy_reference'],policy=data['policy'],identity_context=data['identity_context'])
    else:
        data=INTEGRITY['setup'](); scope=data['report'].scope; subject=data['report'].dependency_manifest_id
        ctx=dict(integrity_report=data['report'],integrity_baseline=data['baseline'])
    now=data['evaluated_at']; inv=data['inventory']
    obs=M.ObservationReference(scope,'sensor-1','event-1',M.ObservationOrigin.SYNTHETIC_LABORATORY,now,now,'evidence-1',hashlib.sha256(PAYLOAD).hexdigest())
    event=E.ApplicationEventReference(obs,kind,subject)
    env=E.EventEnvelope(event,PAYLOAD,E.event_fingerprint(event,inv.revision))
    return dict(records=(E._raw(event),),envelopes=(env,),inventory=inv,expected_inventory_revision=inv.revision,evaluated_at=now),ctx


def process(data,**changes):
    result=E.process_application_events(**{**data,**changes})
    for f in fields(M.ReferenceBoundary): assert getattr(result,f.name) is f.default
    for f in ('durable_deduplication_established','runtime_persistence_performed','event_delivery_performed','evidence_provenance_authenticated','typed_evidence_binding_authenticated'): assert getattr(result,f) is False
    return result


def classify(data,ctx,**changes):
    result=E.classify_application_threats(**{**data,**ctx,**changes})
    for f in fields(M.ReferenceBoundary): assert getattr(result,f.name) is f.default
    for f in ('compromise_confirmed','exploitability_established','threat_absence_established','evidence_provenance_authenticated','typed_evidence_binding_authenticated','remediation_authorized','event_delivery_performed','runtime_persistence_performed'): assert getattr(result,f) is False
    return result


def update(data,**changes):
    raw={**data['records'][0],**changes}; event=E._parse(raw)
    envelope=E.EventEnvelope(event,PAYLOAD,E.event_fingerprint(event,data['expected_inventory_revision']))
    return {**data,'records':(raw,),'envelopes':(envelope,)}


@pytest.mark.parametrize('kind',list(K))
def test_actual_domain_review(kind):
    d,c=setup(kind); b=process(d); assert b.outcome is O.REFERENCE_ACCEPTED and b.evidence_digest_checked
    assert b.events[0] is not d['envelopes'][0].event and PAYLOAD.decode() not in repr(b)
    t=classify(d,c); assert t.outcome is T.NO_RECOGNIZED_INDICATORS and not t.indicators
    assert t.event_sha256==d['envelopes'][0].expected_event_sha256


@pytest.mark.parametrize('count',[1,2,4,256])
def test_duplicate_batch(count):
    d,_=setup(); b=process(d,records=d['records']*count,envelopes=d['envelopes']*count)
    assert b.outcome is O.REFERENCE_ACCEPTED and len(b.events)==1 and b.duplicates==count-1


@pytest.mark.parametrize('key,value', [('issuer_reference','other'),('application_id','other'),('deployment_id','other'),('source_reference','other'),('event_id','other'),('evidence_reference','other'),('subject_reference','other'),('kind',K.APPLICATION_INTEGRITY.value),('origin','REPORTED'),('application_revision',2),('deployment_revision',2),('reported_evidence_sha256','b'*64)])
def test_fingerprint_changes(key,value):
    d,_=setup(); old=d['envelopes'][0].event; new=E._parse({**d['records'][0],key:value})
    assert E.event_fingerprint(old,1)!=E.event_fingerprint(new,1)
    assert E.event_fingerprint(old,1)!=E.event_fingerprint(old,2)


@pytest.mark.parametrize('key,value',[('issuer_reference','/not-id'),('application_id',None),('application_revision',True),('deployment_revision',0),('origin','INVALID'),('kind','INVALID'),('kind',K.REQUEST_POLICY),('subject_reference',''),('event_id',' '),('reported_evidence_sha256','A'*64),('occurred_at','now'),('observed_at',None),('source_reference','a'*129)])
def test_invalid_record(key,value):
    d,_=setup(); b=process(d,records=({**d['records'][0],key:value},))
    assert b.outcome is O.REJECTED and not b.events


@pytest.mark.parametrize('mode',['extra','missing','list','nondict','too-many','bad-availability','unavailable-with-record','unknown-with-record'])
def test_batch_invalid(mode):
    d,_=setup(); raw=d['records'][0]
    changes={'extra':dict(records=({**raw,'raw_body':'not accepted'},)),'missing':dict(records=({k:v for k,v in raw.items() if k!='kind'},)),'list':dict(records=[raw]),'nondict':dict(records=(None,)),'too-many':dict(records=(raw,)*257),'bad-availability':dict(availability='AVAILABLE'),'unavailable-with-record':dict(availability=A.UNAVAILABLE),'unknown-with-record':dict(availability=A.UNKNOWN)}[mode]
    b=process(d,**changes); assert b.outcome is O.REJECTED and not b.events


@pytest.mark.parametrize('availability,expected',[(A.AVAILABLE,O.NO_OBSERVATIONS),(A.UNKNOWN,O.UNKNOWN),(A.UNAVAILABLE,O.UNAVAILABLE)])
def test_empty_availability(availability,expected):
    d,c=setup(); b=process(d,records=(),envelopes=(),availability=availability)
    assert b.outcome is expected and not b.evidence_digest_checked
    assert classify(d,c,records=(),envelopes=(),availability=availability).outcome is (T.UNAVAILABLE if availability is A.UNAVAILABLE else T.UNKNOWN)


@pytest.mark.parametrize('mode',['missing','wrong-bytes','wrong-fingerprint','extra-event','list','wrong-type','extra-on-empty','too-many'])
def test_envelope_failures(mode):
    d,_=setup(); env=d['envelopes'][0]
    changes={'missing':dict(envelopes=()),'wrong-bytes':dict(envelopes=(replace(env,evidence=b'other'),)),'wrong-fingerprint':dict(envelopes=(replace(env,expected_event_sha256='a'*64),)),'extra-event':dict(envelopes=(env,replace(env,event=replace(env.event,subject_reference='other')))),'list':dict(envelopes=[env]),'wrong-type':dict(envelopes=(None,)),'extra-on-empty':dict(records=()),'too-many':dict(envelopes=(env,)*257)}[mode]
    b=process(d,**changes); assert b.outcome is O.REJECTED and not b.events and not b.evidence_digest_checked


@pytest.mark.parametrize('value',[b'',b'x'*(E.MAX_EVIDENCE_BYTES+1),bytearray(b'x'),None])
def test_evidence_limit(value):
    d,_=setup()
    with pytest.raises((TypeError,ValueError)): replace(d['envelopes'][0],evidence=value)


def test_aggregate_evidence_limit():
    d,_=setup(); payload=b'x'*E.MAX_EVIDENCE_BYTES; raw={**d['records'][0],'reported_evidence_sha256':hashlib.sha256(payload).hexdigest()}; e=E._parse(raw); envelope=E.EventEnvelope(e,payload,E.event_fingerprint(e,1))
    assert process(d,records=(raw,)*64,envelopes=(envelope,)*64).outcome is O.REFERENCE_ACCEPTED
    assert process(d,records=(raw,)*65,envelopes=(envelope,)*65).outcome is O.REJECTED


@pytest.mark.parametrize('change',[{'subject_reference':'other'},{'evidence_reference':'other'},{'kind':'APPLICATION_INTEGRITY'},{'origin':'REPORTED'}])
def test_conflicting_identity(change):
    d,_=setup(); b=process(d,records=d['records']+({**d['records'][0],**change},)); assert b.outcome is O.REJECTED and b.reason is R.IDENTITY_CONFLICT


def test_sorted_distinct_events_and_single_classifier():
    d,c=setup(); other=update(d,event_id='event-0'); merged={**d,'records':d['records']+other['records'],'envelopes':d['envelopes']+other['envelopes']}
    b=process(merged); assert [x.observation.event_id for x in b.events]==['event-0','event-1']
    assert classify(merged,c).outcome is T.REJECTED


@pytest.mark.parametrize('mode,expected',[('future',O.REJECTED),('before-deployment',O.REJECTED),('unknown-app',O.UNKNOWN),('unknown-dep',O.UNKNOWN),('revision',O.REJECTED),('inventory-missing',O.UNAVAILABLE),('inventory-invalid',O.REJECTED),('inventory-revision',O.REJECTED),('stale-inventory',O.UNKNOWN)])
def test_inventory_and_time(mode,expected):
    d,_=setup(); now=d['evaluated_at']; inv=d['inventory']
    if mode=='future': d=update(d,observed_at=now+timedelta(seconds=1))
    elif mode=='before-deployment': d=update(d,occurred_at=now-timedelta(seconds=3))
    elif mode=='unknown-app': d=update(d,application_id='other')
    elif mode=='unknown-dep': d=update(d,deployment_id='other')
    elif mode=='revision': d=update(d,deployment_revision=2)
    elif mode=='inventory-missing': d['inventory']=None
    elif mode=='inventory-invalid': d['inventory']=object()
    elif mode=='inventory-revision': d['expected_inventory_revision']=2
    elif mode=='stale-inventory': d['evaluated_at']=now+timedelta(seconds=300)
    b=process(d); assert b.outcome is expected and not b.events


@pytest.mark.parametrize('mode,indicator',[('explicit','EXPLICIT_DENY'),('default','DEFAULT_DENY'),('validation','VALIDATION_FAILED'),('content','CONTENT_CONDITION_FAILED'),('identity','IDENTITY_DENIED')])
def test_actual_policy_indicators(mode,indicator):
    d,c=setup(); fixture=REQUEST['fixture'](); rule=c['policy'].rules[0]
    if mode=='explicit': c['policy']=replace(c['policy'],rules=(replace(rule,effect=P.RuleEffect.DENY,allowed_content=(),max_content_bytes=None),))
    elif mode=='default': c['policy']=replace(c['policy'],rules=())
    elif mode=='identity': c['identity_context']=replace(c['identity_context'],identity=P.IdentityState.REPORTED_DENIED)
    else:
        key,val=('validation','REPORTED_INVALID') if mode=='validation' else ('reported_content_bytes',13)
        fixture['record']={**fixture['record'],key:val}; c['request_record']=fixture['record']; c['identity_context']=REQUEST['identity'](fixture)
    result=classify(d,c); assert result.outcome is T.INDICATORS_PRESENT and result.indicators==('REQUEST_'+indicator,)


@pytest.mark.parametrize('mode,indicator',[('config','CONFIGURATION_DIGEST_MISMATCH'),('version','DEPENDENCY_VERSION_MISMATCH'),('digest','DEPENDENCY_DIGEST_MISMATCH'),('missing','DEPENDENCY_MISSING'),('unexpected','DEPENDENCY_UNEXPECTED'),('vulnerability','VULNERABILITY_REPORTED')])
def test_actual_integrity_indicators(mode,indicator):
    d,c=setup(K.APPLICATION_INTEGRITY); report=c['integrity_report']; dep=report.dependencies[0]
    if mode=='config': report=replace(report,configuration=replace(report.configuration,reported_sha256='c'*64))
    elif mode=='version': report=replace(report,dependencies=(replace(dep,version='2.0'),))
    elif mode=='digest': report=replace(report,dependencies=(replace(dep,reported_sha256='c'*64),))
    elif mode=='missing': report=replace(report,dependencies=())
    elif mode=='unexpected': report=replace(report,dependencies=(dep,replace(dep,dependency_id='package-2')))
    elif mode=='vulnerability': report=replace(report,vulnerabilities=(M.VulnerabilityReference(dep,'vuln-1','source-1',d['evaluated_at']),))
    result=classify(d,c,integrity_report=report); assert result.outcome is T.INDICATORS_PRESENT and result.indicators==('INTEGRITY_'+indicator,)


@pytest.mark.parametrize('mode,expected',[('policy-missing',T.UNKNOWN),('identity-missing',T.UNKNOWN),('identity-unavailable',T.UNAVAILABLE),('invalid-policy',T.REJECTED),('subject-mismatch',T.REJECTED),('time-mismatch',T.REJECTED),('mixed-domain',T.REJECTED),('missing-request',T.UNKNOWN),('evidence-mismatch',T.REJECTED)])
def test_request_unresolved(mode,expected):
    d,c=setup(); now=d['evaluated_at']
    if mode=='policy-missing': c['policy']=None
    elif mode=='identity-missing': c['identity_context']=None
    elif mode=='identity-unavailable': c['identity_context']=replace(c['identity_context'],identity=P.IdentityState.UNAVAILABLE)
    elif mode=='invalid-policy': c['policy']=object()
    elif mode=='subject-mismatch': d=update(d,subject_reference='other')
    elif mode=='time-mismatch': d=update(d,occurred_at=now-timedelta(seconds=1))
    elif mode=='mixed-domain': c['integrity_report']=object()
    elif mode=='missing-request': c['request_record']=None
    elif mode=='evidence-mismatch': d['envelopes']=()
    t=classify(d,c); assert t.outcome is expected and t.event_sha256 is None and not t.indicators


@pytest.mark.parametrize('mode,expected',[('missing-report',T.UNAVAILABLE),('missing-baseline',T.UNKNOWN),('incomplete-report',T.UNKNOWN),('subject-mismatch',T.REJECTED),('time-mismatch',T.REJECTED),('mixed-domain',T.REJECTED),('invalid-report',T.REJECTED)])
def test_integrity_unresolved(mode,expected):
    d,c=setup(K.APPLICATION_INTEGRITY); now=d['evaluated_at']
    if mode=='missing-report': c['integrity_report']=None
    elif mode=='missing-baseline': c['integrity_baseline']=None
    elif mode=='incomplete-report': c['integrity_report']=replace(c['integrity_report'],configuration=None)
    elif mode=='subject-mismatch': d=update(d,subject_reference='other')
    elif mode=='time-mismatch': d=update(d,occurred_at=now-timedelta(seconds=1))
    elif mode=='mixed-domain': c['request_record']={}
    elif mode=='invalid-report': c['integrity_report']=object()
    t=classify(d,c); assert t.outcome is expected and not t.indicators and t.event_sha256 is None


def test_forged_authority_boundary():
    d,_=setup(); event=d['envelopes'][0].event; object.__setattr__(event,'operational_execution_authorized',True)
    assert process(d).outcome is O.REJECTED


def test_raw_normalization_not_evidence_verified():
    d,_=setup(); b=E.normalize_application_telemetry(d['records'],d['inventory'],1,d['evaluated_at'])
    assert b.outcome is O.REFERENCE_ACCEPTED and b.evidence_digest_checked is False
