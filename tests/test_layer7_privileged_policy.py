from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer7_account_references import fixture,T
from backend.app.models.layer7_infrastructure_models import AdministrativeAction, ContextKind
from backend.app.core.layer7_account_references import Availability
from backend.app.core.layer7_privileged_policy import (
    PrivilegedRule, PrivilegedPolicy, PolicyEffect, PolicyOutcome as O,
    ContextAssessment, assess_privileged_policy,
)


def fixture_policy():
    r,a,c,i=fixture()
    rule=PrivilegedRule('allow',PolicyEffect.ALLOW,r.account,r.boundary,r.action,r.purpose_reference,r.identity,r.authorization,r.workload,r.application)
    p=PrivilegedPolicy(r.boundary,'policy',1,T,(rule,))
    contexts=tuple(ContextAssessment(r,getattr(r,k.value.lower()),True,T) for k in ContextKind)
    return dict(request=r,policy=p,expected_policy_id='policy',expected_policy_revision=1,
                contexts=contexts,assets=a,expected_asset_revision=1,accounts=c,
                expected_account_inventory_revision=1,identity=i,evaluated_at=T)


def evaluate(**kw):
    args=fixture_policy(); args.update(kw)
    return assess_privileged_policy(**args)


def test_reviewable_not_authority():
    result=evaluate()
    assert result.outcome is O.REVIEWABLE_REFERENCE
    assert not result.privileged_access_granted and not result.privileged_policy_enforced and result.human_review_required


@pytest.mark.parametrize('order',[False,True])
def test_deny_precedence(order):
    p=fixture_policy()['policy']; allow=p.rules[0]; deny=replace(allow,rule_id='deny',effect=PolicyEffect.DENY)
    assert evaluate(policy=replace(p,rules=(deny,allow) if order else (allow,deny))).outcome is O.DENIED_REFERENCE


def test_default_deny():
    assert evaluate(policy=replace(fixture_policy()['policy'],rules=())).outcome is O.DENIED_REFERENCE


@pytest.mark.parametrize('field,value',[('expected_policy_id','other'),('expected_policy_revision',2),('expected_policy_revision',True),('expected_policy_id','bad ref')])
def test_policy_revision(field,value):
    assert evaluate(**{field:value}).outcome is O.REJECTED


@pytest.mark.parametrize('field,value',[('action',AdministrativeAction.MANAGE_NETWORK),('action',AdministrativeAction.UNKNOWN),('purpose_reference','different')])
def test_rule_mismatch(field,value):
    r=fixture_policy()['request']
    assert evaluate(request=replace(r,**{field:value})).outcome is O.DENIED_REFERENCE


@pytest.mark.parametrize('kind',list(ContextKind))
def test_context_exact_match(kind):
    r=fixture_policy()['request']; name=kind.value.lower()
    changed=replace(r,**{name:replace(getattr(r,name),revision=2)})
    assert evaluate(request=changed).outcome is (O.REJECTED if kind is ContextKind.IDENTITY else O.DENIED_REFERENCE)


@pytest.mark.parametrize('n',range(4))
def test_missing_context(n):
    assert evaluate(contexts=fixture_policy()['contexts'][:n]).outcome is O.UNKNOWN


@pytest.mark.parametrize('n',range(4))
def test_independent_denial(n):
    contexts=list(fixture_policy()['contexts']);contexts[n]=replace(contexts[n],matched_reported=False)
    assert evaluate(contexts=tuple(contexts)).outcome is O.DENIED_REFERENCE


@pytest.mark.parametrize('age,expected',[(0,O.REVIEWABLE_REFERENCE),(299,O.REVIEWABLE_REFERENCE),(300,O.UNKNOWN),(-1,O.REJECTED)])
def test_freshness(age,expected):
    assert evaluate(evaluated_at=T+timedelta(seconds=age)).outcome is expected


@pytest.mark.parametrize('availability,expected',[(Availability.UNKNOWN,O.UNKNOWN),(Availability.UNAVAILABLE,O.UNAVAILABLE),('AVAILABLE',O.REJECTED)])
def test_availability(availability,expected):
    assert evaluate(availability=availability).outcome is expected


def test_context_replay():
    args=fixture_policy(); r=args['request']; c=args['contexts'][0]
    changed=replace(r,purpose_reference='other')
    assert evaluate(contexts=(replace(c,request=changed),)+args['contexts'][1:]).outcome is O.REJECTED


def test_duplicate_context():
    c=fixture_policy()['contexts'];assert evaluate(contexts=(c[0],c[0],c[2],c[3])).outcome is O.REJECTED


def test_future_context():
    c=fixture_policy()['contexts'];assert evaluate(contexts=(replace(c[0],observed_at=T+timedelta(seconds=1)),)+c[1:]).outcome is O.REJECTED


@pytest.mark.parametrize('rules',[[],(None,),fixture_policy()['policy'].rules*2,fixture_policy()['policy'].rules*257])
def test_invalid_rules(rules):
    with pytest.raises(ValueError):
        replace(fixture_policy()['policy'],rules=rules)


def test_tamper():
    p=fixture_policy()['policy'];object.__setattr__(p,'privileged_policy_enforced',True)
    assert evaluate(policy=p).outcome is O.REJECTED
