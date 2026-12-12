"""Synthetic evidence and Layer 6 advisory threat regression."""
from dataclasses import replace, fields
from datetime import timedelta
from hashlib import sha256
import runpy
from pathlib import Path

import pytest

from backend.app.models import layer6_data_models as m
from backend.app.core.layer6_data_events import (
    Availability, EventKind as K, DataEventReference, EventEnvelope, EventBatchResult,
    EventOutcome as E, EventReason as R, ThreatOutcome as O, ThreatReason as Q,
    ThreatIndicator as I, DataThreatAssessment, event_fingerprint, process_data_events,
    classify_data_threat, MAX_EVENTS, MAX_EVIDENCE_BYTES,
)
from backend.app.core.layer6_data_policy import RuleEffect, ContextState

POLICY = runpy.run_path(str(Path(__file__).with_name('test_layer6_data_policy.py')))
PROTECTION = runpy.run_path(str(Path(__file__).with_name('test_layer6_data_protection.py')))
T = POLICY['T']
EVIDENCE = b'synthetic-laboratory-marker'


def envelope(access, kind=K.ACCESS_POLICY, **changes):
    o = m.ObservationReference(access, 'source-a', 'event-a', m.ObservationOrigin.SYNTHETIC_LABORATORY,
        access.occurred_at, access.observed_at, 'evidence-a', sha256(EVIDENCE).hexdigest())
    o = replace(o, **changes)
    e = DataEventReference(o, kind, 1 if access.copy_scope else None)
    return EventEnvelope(e, EVIDENCE, event_fingerprint(e, 1))


def setup(kind=K.ACCESS_POLICY):
    if kind is K.ACCESS_POLICY:
        p = POLICY['setup']()
        e = envelope(p['access'])
        return dict(envelopes=(e,), inventory=p['inventory'], expected_inventory_revision=1, evaluated_at=p['evaluated_at']), dict(policy=p['policy'], context_assessments=p['context_assessments'], retention=p['retention'])
    p = PROTECTION['setup']()
    a = m.AccessReference(p['baseline'].policy, 'request-a', m.DataAction.READ, 'purpose-a', m.DestinationCategory.NOT_APPLICABLE, T, T, copy_scope=p['baseline'].scope)
    e = envelope(a, kind)
    return dict(envelopes=(e,), inventory=p['inventory'], expected_inventory_revision=1, evaluated_at=T), {k:p[k] for k in ('protection','integrity','baseline','expected_baseline_revision')}


def batch(d=None, **changes):
    return process_data_events(**((setup()[0] if d is None else d) | changes))


def classify(kind=K.ACCESS_POLICY, d=None, ctx=None, **changes):
    a, b = setup(kind)
    return classify_data_threat(**((a if d is None else d) | (b if ctx is None else ctx) | changes))


def check(r, outcome, reason):
    assert (r.outcome,r.reason) == (outcome,reason)
    for f in fields(m.ReferenceBoundary):
        assert getattr(r,f.name) is f.default
    if isinstance(r,EventBatchResult) and outcome is not E.REFERENCE_ACCEPTED:
        assert r.events == ()
    if isinstance(r,DataThreatAssessment) and outcome not in (O.INDICATORS_PRESENT,O.NO_RECOGNIZED_INDICATORS):
        assert r.event_sha256 is None and not r.indicators


@pytest.mark.parametrize('kind', list(K))
def test_accept(kind):
    d,_=setup(kind); r=batch(d)
    check(r,E.REFERENCE_ACCEPTED,R.REFERENCES_VALIDATED)
    assert r.events == (d['envelopes'][0].event,) and r.events[0] is not d['envelopes'][0].event
    assert not hasattr(r,'evidence') and EVIDENCE.decode() not in repr(r)
    assert EVIDENCE.decode() not in repr(d['envelopes'][0])


@pytest.mark.parametrize('kind', list(K))
def test_no_indicators(kind):
    d,_=setup(kind); r=classify(kind)
    check(r,O.NO_RECOGNIZED_INDICATORS,Q.REFERENCE_MATCH)
    assert r.event_sha256 == d['envelopes'][0].expected_event_sha256 and not r.indicators


@pytest.mark.parametrize('availability,e,reason,o', [(Availability.UNKNOWN,E.UNKNOWN,R.SOURCE_UNKNOWN,O.UNKNOWN), (Availability.UNAVAILABLE,E.UNAVAILABLE,R.SOURCE_UNAVAILABLE,O.UNAVAILABLE), ('AVAILABLE',E.REJECTED,R.INVALID_REFERENCE,O.REJECTED)])
def test_availability(availability,e,reason,o):
    check(batch(availability=availability),e,reason)
    check(classify(availability=availability),o,Q.EVENT_UNRESOLVED)


def test_empty():
    check(batch(envelopes=()),E.NO_OBSERVATIONS,R.NO_OBSERVATIONS)
    check(classify(envelopes=()),O.UNKNOWN,Q.EVENT_UNRESOLVED)


@pytest.mark.parametrize('value', [None,[],{},('bad',)])
def test_invalid_envelopes(value):
    check(batch(envelopes=value),E.REJECTED,R.INVALID_REFERENCE)


@pytest.mark.parametrize('value', [b'',b'x'*(MAX_EVIDENCE_BYTES+1),bytearray(b'a'),'a'])
def test_evidence_bounds(value):
    e=setup()[0]['envelopes'][0]
    with pytest.raises((TypeError,ValueError)): replace(e,evidence=value)


def test_batch_bounds():
    e=setup()[0]['envelopes'][0]
    check(batch(envelopes=(e,)*(MAX_EVENTS+1)),E.REJECTED,R.INVALID_REFERENCE)
    assert len(batch(envelopes=(e,)*MAX_EVENTS).events)==1


@pytest.mark.parametrize('kind',list(K))
def test_dedup(kind):
    d,_=setup(kind); e=d['envelopes'][0]
    assert len(batch(d,envelopes=(e,e)).events)==1
    check(classify(kind,envelopes=(e,e)),O.NO_RECOGNIZED_INDICATORS,Q.REFERENCE_MATCH)


def test_sort_and_multiple():
    d,_=setup(); e=d['envelopes'][0]; e2=envelope(e.event.observation.access,event_id='event-b')
    assert batch(envelopes=(e2,e)).events == batch(envelopes=(e,e2)).events
    check(classify(envelopes=(e,e2)),O.REJECTED,Q.SINGLE_EVENT_REQUIRED)


def test_conflict():
    e=setup()[0]['envelopes'][0]; e2=envelope(e.event.observation.access,evidence_reference='different')
    check(batch(envelopes=(e,e2)),E.REJECTED,R.IDENTITY_CONFLICT)


@pytest.mark.parametrize('field,value', [('source_reference','other'),('event_id','other'),('evidence_reference','other')])
def test_metadata_tamper(field,value):
    e=setup()[0]['envelopes'][0]; event=replace(e.event,observation=replace(e.event.observation,**{field:value}))
    check(batch(envelopes=(replace(e,event=event),)),E.REJECTED,R.EVENT_FINGERPRINT_MISMATCH)


def test_bytes_tamper():
    e=setup()[0]['envelopes'][0]
    check(batch(envelopes=(replace(e,evidence=b'changed'),)),E.REJECTED,R.EVIDENCE_MISMATCH)


def test_reported_origin():
    e=setup()[0]['envelopes'][0]; e2=envelope(e.event.observation.access,origin=m.ObservationOrigin.REPORTED)
    check(batch(envelopes=(e2,)),E.REJECTED,R.SYNTHETIC_EVIDENCE_REQUIRED)


@pytest.mark.parametrize('target',['envelope','event','observation','access','inventory'])
def test_boundary_tamper(target):
    d,_=setup(); e=d['envelopes'][0]
    obj={'envelope':e,'event':e.event,'observation':e.event.observation,'access':e.event.observation.access,'inventory':d['inventory']}[target]
    object.__setattr__(obj,'operational_execution_authorized',True)
    check(batch(d),E.REJECTED,R.INVALID_REFERENCE)


@pytest.mark.parametrize('age,outcome,reason', [(299,E.REFERENCE_ACCEPTED,R.REFERENCES_VALIDATED),(300,E.UNKNOWN,R.STALE_REFERENCE),(-1,E.REJECTED,R.FUTURE_REFERENCE)])
def test_freshness(age,outcome,reason):
    check(batch(evaluated_at=T+timedelta(seconds=age)),outcome,reason)


def test_revision():
    check(batch(expected_inventory_revision=2),E.REJECTED,R.INVENTORY_UNRESOLVED)
    e=setup()[0]['envelopes'][0]
    assert event_fingerprint(e.event,1)!=event_fingerprint(e.event,2)


@pytest.mark.parametrize('field,value', [('classification_id','wrong'),('classification_revision',2),('asset_version',2)])
def test_scope(field,value):
    d,_=setup(); a=d['envelopes'][0].event.observation.access
    p=replace(a.policy,**{field:value}) if field!='asset_version' else replace(a.policy,scope=replace(a.policy.scope,asset_version=value))
    a=replace(a,policy=p,copy_scope=None)
    check(batch(envelopes=(envelope(a),)),E.UNKNOWN,R.INVENTORY_UNRESOLVED)


def test_storage_revision():
    e=setup()[0]['envelopes'][0]; event=replace(e.event,expected_storage_revision=2)
    check(batch(envelopes=(replace(e,event=event,expected_event_sha256=event_fingerprint(event,1)),)),E.UNKNOWN,R.INVENTORY_UNRESOLVED)


@pytest.mark.parametrize('value',[None,True,0])
def test_storage_scope_contract(value):
    e=setup()[0]['envelopes'][0]
    with pytest.raises((TypeError,ValueError)): replace(e.event,expected_storage_revision=value)


def test_explicit_deny():
    d,c=setup(); p=c['policy']; r=replace(p.rules[0],effect=RuleEffect.DENY,contexts=())
    a=classify(d=d,ctx=c,policy=replace(p,rules=(r,)))
    check(a,O.INDICATORS_PRESENT,Q.ADVISORY_INDICATORS); assert a.indicators==(I.POLICY_DENIAL,)


def test_default_deny():
    d,c=setup(); a=classify(d=d,ctx=c,policy=replace(c['policy'],rules=()))
    assert a.indicators==(I.POLICY_DENIAL,I.PURPOSE_CLASSIFICATION_OR_DESTINATION_RULE_MISMATCH)


def test_context_denied():
    d,c=setup(); assessments=c['context_assessments']; r=classify(d=d,ctx=c,context_assessments=(replace(assessments[0],state=ContextState.DENIED_REPORTED),)+assessments[1:])
    assert r.indicators==(I.POLICY_DENIAL,I.CONTEXT_DENIAL)


def test_byte_limit():
    d,c=setup(); p=c['policy']; r=replace(p.rules[0],maximum_reported_bytes=1)
    assert classify(d=d,ctx=c,policy=replace(p,rules=(r,))).indicators==(I.POLICY_DENIAL,I.REPORTED_BYTE_LIMIT)


@pytest.mark.parametrize('name,value', [('policy',None),('context_assessments',())])
def test_policy_unknown(name,value):
    check(classify(**{name:value}),O.UNKNOWN,Q.CONTEXT_UNRESOLVED)


def test_context_reuse():
    d,c=setup(); a=d['envelopes'][0].event.observation.access
    e=envelope(replace(a,request_id='request-b'))
    check(classify(d=d|{'envelopes':(e,)},ctx=c),O.REJECTED,Q.CONTEXT_UNRESOLVED)


@pytest.mark.parametrize('field,value,indicator', [('protection',m.ReportedState.ABSENT_REPORTED,I.PROTECTION_INCONSISTENCY),('profile_reference','other',I.PROTECTION_INCONSISTENCY)])
def test_protection_indicator(field,value,indicator):
    d,c=setup(K.DATA_PROTECTION); r=classify(K.DATA_PROTECTION,protection=replace(c['protection'],**{field:value}))
    check(r,O.INDICATORS_PRESENT,Q.ADVISORY_INDICATORS); assert r.indicators==(indicator,)


@pytest.mark.parametrize('state',[m.KeyLifecycle.INACTIVE,m.KeyLifecycle.REVOKED,m.KeyLifecycle.RETIRED])
def test_key_indicator(state):
    d,c=setup(K.DATA_PROTECTION); p=c['protection']; r=classify(K.DATA_PROTECTION,protection=replace(p,key=replace(p.key,lifecycle=state)))
    assert r.indicators==(I.KEY_LIFECYCLE_OR_REFERENCE_ISSUE,)


def test_integrity_indicator():
    d,c=setup(K.DATA_PROTECTION); r=classify(K.DATA_PROTECTION,integrity=replace(c['integrity'],reported_sha256='b'*64))
    assert r.indicators==(I.INTEGRITY_DISCREPANCY,)


@pytest.mark.parametrize('name',['protection','integrity','baseline','expected_baseline_revision'])
def test_missing_protection(name):
    check(classify(K.DATA_PROTECTION,**{name:None}),O.UNKNOWN,Q.CONTEXT_UNRESOLVED)


def test_protection_policy_binding():
    d,c=setup(K.DATA_PROTECTION); b=c['baseline']; p=replace(b.policy,policy_revision=2)
    check(classify(K.DATA_PROTECTION,baseline=replace(b,policy=p)),O.REJECTED,Q.CONTEXT_CONFLICT)


def test_protection_future():
    d,c=setup(K.DATA_PROTECTION); p=c['protection']; after=T+timedelta(seconds=1)
    check(classify(K.DATA_PROTECTION,evaluated_at=after,protection=replace(p,observed_at=after)),O.REJECTED,Q.CONTEXT_CONFLICT)


def test_cross_kind():
    check(classify(protection=setup(K.DATA_PROTECTION)[1]['protection']),O.REJECTED,Q.CONTEXT_CONFLICT)
    check(classify(K.DATA_PROTECTION,policy=setup()[1]['policy']),O.REJECTED,Q.CONTEXT_CONFLICT)


@pytest.mark.parametrize('outcome,reason', [(E.NO_OBSERVATIONS,R.SOURCE_UNKNOWN),(E.UNAVAILABLE,R.STALE_REFERENCE),(E.UNKNOWN,R.EVIDENCE_MISMATCH)])
def test_batch_result_consistency(outcome,reason):
    with pytest.raises(ValueError): EventBatchResult(outcome,reason,T,1)


@pytest.mark.parametrize('outcome,reason', [(O.UNKNOWN,Q.ADVISORY_INDICATORS),(O.REJECTED,Q.REFERENCE_MATCH),(O.UNKNOWN,Q.SINGLE_EVENT_REQUIRED)])
def test_threat_result_consistency(outcome,reason):
    with pytest.raises(ValueError): DataThreatAssessment(outcome,reason,T,1)


def test_external_destination_denial():
    p=POLICY['setup'](m.DataAction.TRANSFER,m.DestinationCategory.OTHER_EXTERNAL)
    e=envelope(p['access']); d,c=setup()
    r=classify(d=d|{'envelopes':(e,),'inventory':p['inventory']},ctx=c|{'policy':replace(p['policy'],rules=()),'context_assessments':p['context_assessments'],'retention':p['retention']})
    assert r.indicators==(I.POLICY_DENIAL,I.PURPOSE_CLASSIFICATION_OR_DESTINATION_RULE_MISMATCH,I.EXTERNAL_DESTINATION_DENIAL)


def test_protection_multiple_indicators():
    d,c=setup(K.DATA_PROTECTION); p=c['protection']
    r=classify(K.DATA_PROTECTION,protection=replace(p,protection=m.ReportedState.ABSENT_REPORTED,key=replace(p.key,lifecycle=m.KeyLifecycle.REVOKED)),integrity=replace(c['integrity'],reported_sha256='b'*64))
    assert r.indicators==(I.PROTECTION_INCONSISTENCY,I.KEY_LIFECYCLE_OR_REFERENCE_ISSUE,I.INTEGRITY_DISCREPANCY)
