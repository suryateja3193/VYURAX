from dataclasses import fields, replace, FrozenInstanceError
from datetime import datetime, timedelta, timezone
import pytest
from backend.app.models import layer5_application_models as M
from backend.app.core import layer5_application_inventory as I
from backend.app.core import layer5_request_policy as P

NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)
T0 = NOW-timedelta(seconds=2)
O, R, S = P.RequestOutcome, P.RequestReason, P.IdentityState
C, V, L = M.ContentKind, M.ValidationState, M.ApplicationLifecycle


def fixture():
    app = M.ApplicationReference(M.ApplicationKey('issuer-1','app-1'),M.ApplicationKind.API_SERVICE,L.ACTIVE,1,T0)
    scope = M.DeploymentScope(app.key,1,'deployment-1',1)
    dep = M.DeploymentReference(scope,L.ACTIVE,'v1',T0)
    inventory = I.ApplicationInventory(1,T0,(app,),(dep,))
    route = M.RouteReference(scope,'service-1','route-1',M.RequestMethod.POST,1,T0)
    ref = M.PolicyReference(scope,'policy-1',1,T0)
    record = dict(issuer_reference='issuer-1',application_id='app-1',application_revision=1,
                  deployment_id='deployment-1',deployment_revision=1,service_id='service-1',route_id='route-1',
                  method='POST',route_revision=1,policy_id='policy-1',policy_revision=1,request_id='request-1',
                  content_kind='JSON',reported_content_bytes=12,validation='REPORTED_VALID',occurred_at=NOW,observed_at=NOW)
    rule = P.RequestRule('rule-1',route,P.RuleEffect.REVIEW,(C.JSON,),12)
    policy = P.ApplicationRequestPolicy(ref,(rule,))
    return dict(record=record,route=route,policy_reference=ref,inventory=inventory,expected_inventory_revision=1,evaluated_at=NOW,policy=policy)


def normalized(data):
    return P.normalize_application_request(data['record'],data['route'],data['policy_reference'],data['inventory'],data['expected_inventory_revision'],data['evaluated_at'])


def identity(data, state=S.REPORTED_SATISFIED, authorization=S.REPORTED_SATISFIED):
    result = normalized(data)
    assert result.outcome is O.REFERENCE_NORMALIZED
    return P.RequestIdentityContext(result.request,state,authorization,NOW)


def assess(data, **changes):
    result = P.assess_application_request_policy(**{**data,**changes})
    for f in fields(M.ReferenceBoundary):
        assert getattr(result,f.name) is f.default
    return result


def check(result,outcome,reason,ids=()):
    assert (result.outcome,result.reason,result.matched_rule_ids)==(outcome,reason,ids)


def test_normalization_and_review():
    d=fixture(); n=normalized(d)
    assert n.outcome is O.REFERENCE_NORMALIZED and n.request.route==d['route'] and n.request.route is not d['route']
    assert n.request.reported_content_bytes==12
    d['identity_context']=identity(d)
    check(assess(d),O.REVIEWABLE_REFERENCE,R.REFERENCE_ONLY,('rule-1',))
    with pytest.raises(FrozenInstanceError): n.request.request_id='changed'
    d['record']['request_id']='other'
    check(assess(d),O.REJECTED,R.SCOPE_MISMATCH)


@pytest.mark.parametrize('key', ['issuer_reference','application_id','application_revision','deployment_id','deployment_revision','service_id','route_id','method','route_revision','policy_id','policy_revision'])
def test_binding_mismatch(key):
    d=fixture(); d['record'][key]=2 if type(d['record'][key]) is int else 'other'
    check(assess(d),O.REJECTED,R.SCOPE_MISMATCH)


@pytest.mark.parametrize('key',list(fixture()['record']))
def test_required_fields(key):
    d=fixture(); del d['record'][key]
    check(assess(d),O.REJECTED,R.INVALID_REFERENCE)


@pytest.mark.parametrize('key,value', [('method','post'),('method','%50OST'),('route_id','/path'),('route_id','route%2f1'),('application_revision',True),('deployment_revision',1.0),('route_revision','1'),('policy_revision',False),('content_kind',C.JSON),('content_kind','xml'),('validation',V.REPORTED_VALID),('validation','true'),('request_id','/path'),('request_id','x'*129),('request_id',None),('reported_content_bytes',-1),('reported_content_bytes',True),('reported_content_bytes',2**63),('occurred_at',NOW.replace(tzinfo=None)),('observed_at','2026-12-12'),('observed_at',T0)])
def test_malformed_fields(key,value):
    d=fixture(); d['record'][key]=value
    outcome=assess(d)
    assert outcome.outcome is O.REJECTED and outcome.reason in (R.INVALID_REFERENCE,R.SCOPE_MISMATCH)


@pytest.mark.parametrize('key',['body','authorization','cookie','headers','raw_path','query','token','personal_data'])
def test_extra_fields(key):
    d=fixture(); d['record'][key]='synthetic'
    check(assess(d),O.REJECTED,R.INVALID_REFERENCE)


@pytest.mark.parametrize('mode,expected,reason', [('missing',O.UNAVAILABLE,R.EVIDENCE_UNAVAILABLE),('wrong-rev',O.REJECTED,R.INVENTORY_CONFLICT),('unknown',O.UNKNOWN,R.INVENTORY_UNRESOLVED),('inactive',O.UNKNOWN,R.INVENTORY_UNRESOLVED),('future',O.REJECTED,R.TIME_CONFLICT),('stale',O.REJECTED,R.STALE_REFERENCE)])
def test_inventory(mode,expected,reason):
    d=fixture(); inv=d['inventory']
    if mode=='missing': d['inventory']=None
    if mode=='wrong-rev': d['expected_inventory_revision']=2
    if mode=='unknown': d['inventory']=I.ApplicationInventory(1,T0)
    if mode=='inactive': d['inventory']=replace(inv,deployments=(replace(inv.deployments[0],lifecycle=L.INACTIVE),))
    if mode=='future': d['inventory']=replace(inv,observed_at=NOW+timedelta(seconds=1))
    if mode=='stale': d['evaluated_at']=NOW+timedelta(seconds=300)
    check(assess(d),expected,reason)


@pytest.mark.parametrize('mode', ['future-request','future-route','future-policy','early-policy','early-route','invalid-scope'])
def test_temporal_and_scope_rejection(mode):
    d=fixture()
    if mode=='future-request': d['record']['observed_at']=NOW+timedelta(seconds=1)
    if mode=='future-route': d['route']=replace(d['route'],observed_at=NOW+timedelta(seconds=1))
    if mode=='future-policy': d['policy_reference']=replace(d['policy_reference'],effective_at=NOW+timedelta(seconds=1))
    if mode=='early-policy': d['policy_reference']=replace(d['policy_reference'],effective_at=T0-timedelta(seconds=1))
    if mode=='early-route': d['route']=replace(d['route'],observed_at=T0-timedelta(seconds=1))
    if mode=='invalid-scope': d['policy_reference']=replace(d['policy_reference'],scope=replace(d['route'].scope,deployment_id='other'))
    assert assess(d).outcome is O.REJECTED


@pytest.mark.parametrize('identity_state',list(S))
@pytest.mark.parametrize('authorization',list(S))
def test_independent_identity_states(identity_state,authorization):
    d=fixture(); states=(identity_state,authorization); ctx=identity(d,*states)
    outcome,reason=(O.DENIED_REFERENCE,R.IDENTITY_DENIED) if S.REPORTED_DENIED in states else (O.UNAVAILABLE,R.EVIDENCE_UNAVAILABLE) if S.UNAVAILABLE in states else (O.UNKNOWN,R.EVIDENCE_UNKNOWN) if S.UNKNOWN in states else (O.REVIEWABLE_REFERENCE,R.REFERENCE_ONLY)
    check(assess(d,identity_context=ctx),outcome,reason,('rule-1',))


@pytest.mark.parametrize('key,value,outcome,reason', [('validation','REPORTED_INVALID',O.DENIED_REFERENCE,R.VALIDATION_FAILED),('validation','UNKNOWN',O.UNKNOWN,R.EVIDENCE_UNKNOWN),('content_kind','UNKNOWN',O.UNKNOWN,R.EVIDENCE_UNKNOWN),('content_kind','TEXT',O.DENIED_REFERENCE,R.CONTENT_CONDITION_FAILED),('reported_content_bytes',13,O.DENIED_REFERENCE,R.CONTENT_CONDITION_FAILED),('reported_content_bytes',None,O.UNKNOWN,R.EVIDENCE_UNKNOWN),('reported_content_bytes',0,O.REVIEWABLE_REFERENCE,R.REFERENCE_ONLY)])
def test_reported_conditions(key,value,outcome,reason):
    d=fixture(); d['record'][key]=value
    check(assess(d,identity_context=identity(d)),outcome,reason,('rule-1',))


def test_denial_precedence_and_default():
    d=fixture(); rule=P.RequestRule('deny-1',d['route'],P.RuleEffect.DENY)
    check(assess(d,policy=replace(d['policy'],rules=(rule,*d['policy'].rules))),O.DENIED_REFERENCE,R.EXPLICIT_DENY,('deny-1','rule-1'))
    check(assess(d,policy=replace(d['policy'],rules=())),O.DENIED_REFERENCE,R.DEFAULT_DENY)
    check(assess(d,policy=None),O.UNKNOWN,R.POLICY_MISSING)
    check(assess(d),O.UNKNOWN,R.EVIDENCE_UNKNOWN,('rule-1',))


@pytest.mark.parametrize('field,value',[('service_id','other'),('route_id','other'),('method',M.RequestMethod.GET),('route_revision',2)])
def test_exact_rule_matching(field,value):
    d=fixture(); other=replace(d['route'],**{field:value})
    rule=replace(d['policy'].rules[0],route=other)
    check(assess(d,policy=replace(d['policy'],rules=(rule,))),O.DENIED_REFERENCE,R.DEFAULT_DENY)


def test_review_conditions_conjunctive():
    d=fixture(); a=d['policy'].rules[0]; b=replace(a,rule_id='rule-2',max_content_bytes=11)
    check(assess(d,policy=replace(d['policy'],rules=(a,b)),identity_context=identity(d)),O.DENIED_REFERENCE,R.CONTENT_CONDITION_FAILED,('rule-1','rule-2'))


@pytest.mark.parametrize('mode',['duplicate','wrong-scope','conflicting-revision','future-route','list-rules','over-capacity','no-content','duplicate-content','unknown-content','bad-cap','deny-content','deny-cap'])
def test_invalid_policy(mode,monkeypatch):
    d=fixture(); rule=d['policy'].rules[0]; rules=(rule,)
    with pytest.raises((ValueError,TypeError)):
        if mode=='duplicate': rules=(rule,rule)
        if mode=='wrong-scope': rules=(replace(rule,route=replace(rule.route,scope=replace(rule.route.scope,deployment_id='other'))),)
        if mode=='conflicting-revision': rules=(rule,replace(rule,rule_id='other',route=replace(rule.route,route_revision=2)))
        if mode=='future-route': rules=(replace(rule,route=replace(rule.route,observed_at=NOW)),)
        if mode=='list-rules': rules=list(rules)
        if mode=='over-capacity': monkeypatch.setattr(P,'MAX_RULES',0)
        if mode=='no-content': rules=(replace(rule,allowed_content=()),)
        if mode=='duplicate-content': rules=(replace(rule,allowed_content=(C.JSON,C.JSON)),)
        if mode=='unknown-content': rules=(replace(rule,allowed_content=(C.UNKNOWN,)),)
        if mode=='bad-cap': rules=(replace(rule,max_content_bytes=True),)
        if mode=='deny-content': rules=(replace(rule,effect=P.RuleEffect.DENY,max_content_bytes=None),)
        if mode=='deny-cap': rules=(replace(rule,effect=P.RuleEffect.DENY,allowed_content=()),)
        P.ApplicationRequestPolicy(d['policy_reference'],rules)


@pytest.mark.parametrize('mode',['policy-revision','policy-id','context-request','context-future','context-type','policy-type','forged-context','forged-rule','forged-route','forged-inventory'])
def test_binding_and_authority_rejection(mode):
    d=fixture(); ctx=identity(d); d['identity_context']=ctx
    if mode=='policy-revision': d['policy']=replace(d['policy'],reference=replace(d['policy_reference'],policy_revision=2))
    if mode=='policy-id': d['policy']=replace(d['policy'],reference=replace(d['policy_reference'],policy_id='other'))
    if mode=='context-request': d['identity_context']=replace(ctx,request=replace(ctx.request,request_id='other'))
    if mode=='context-future': d['identity_context']=replace(ctx,observed_at=NOW+timedelta(seconds=1))
    if mode=='context-type': d['identity_context']={}
    if mode=='policy-type': d['policy']={}
    if mode=='forged-context': object.__setattr__(ctx,'application_access_granted',True)
    if mode=='forged-rule': object.__setattr__(d['policy'].rules[0],'operationally_authorized',True)
    if mode=='forged-route': object.__setattr__(d['route'],'application_policy_enforced',True)
    if mode=='forged-inventory': object.__setattr__(d['inventory'],'operationally_authorized',True)
    assert assess(d).outcome is O.REJECTED


def test_boundary_and_time_normalization():
    d=fixture(); d['evaluated_at']=NOW+timedelta(seconds=297,microseconds=999999)
    d['record']['observed_at']=NOW.astimezone(timezone(timedelta(hours=5,minutes=30)))
    check(assess(d,identity_context=identity(d)),O.REVIEWABLE_REFERENCE,R.REFERENCE_ONLY,('rule-1',))
    d['evaluated_at']=NOW+timedelta(seconds=298)
    check(assess(d),O.REJECTED,R.STALE_REFERENCE)


def test_no_retention_and_result_invariants():
    d=fixture(); ctx=identity(d); r=assess(d,identity_context=ctx)
    assert not hasattr(r,'request') and not hasattr(r,'identity_context') and not hasattr(r,'record')
    with pytest.raises(ValueError): P.ApplicationPolicyAssessment(O.REVIEWABLE_REFERENCE,R.REFERENCE_ONLY,1,NOW)
    with pytest.raises(ValueError): P.ApplicationPolicyAssessment(O.UNKNOWN,R.DEFAULT_DENY,1,NOW)
    with pytest.raises(ValueError): P.NormalizedRequest(O.REJECTED,R.INVALID_REFERENCE,1,NOW,ctx.request)
