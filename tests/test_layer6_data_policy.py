"""Layer 6 advisory data access and privacy policy regression."""
from dataclasses import replace, fields
from datetime import datetime, timezone, timedelta

import pytest

from backend.app.models import layer6_data_models as m
from backend.app.core.layer6_data_inventory import DataInventory
from backend.app.core.layer6_data_policy import (
    ContextRequirement, ContextAssessment, ContextState, DataPolicyRule, DataProtectionPolicy,
    DataPolicyAssessment, RuleEffect, PolicyOutcome as O, PolicyReason as R, MAX_RULES,
    evaluate_data_access_reference,
)

T = datetime(2026, 1, 1, tzinfo=timezone.utc)
N = T + timedelta(seconds=1)


def setup(action=m.DataAction.READ, destination=m.DestinationCategory.NOT_APPLICABLE,
          classification=m.DataClassification.CONFIDENTIAL, **rule_options):
    scope = m.DataAssetScope(m.DataAssetKey('issuer-a', 'asset-a'), 1)
    copy = m.DataCopyScope(scope, 'copy-a', 1)
    ref = m.PolicyReference(scope, 'policy-a', 1, 'class-a', 1, T-timedelta(days=10))
    contexts = tuple(m.ContextReference(k, 'context-issuer', 'context-'+k.value.lower(), 1, T)
                     for k in m.ContextKind)
    reqs = tuple(ContextRequirement(c.kind, c.issuer_reference, c.context_id, c.context_revision) for c in contexts)
    access = m.AccessReference(ref, 'request-a', action, 'purpose-a', destination, T, N,
                               **{c.kind.value.lower(): c for c in contexts}, reported_bytes=12, copy_scope=copy)
    assessments = tuple(ContextAssessment(access, c, ContextState.MATCH_REPORTED, T) for c in contexts)
    rule = DataPolicyRule('rule-a', RuleEffect.REVIEW, classification, action, 'purpose-a', destination, reqs, **rule_options)
    policy = DataProtectionPolicy(ref, 'obligation-a', 1, (rule,))
    inventory = DataInventory(1, T, (m.DataAssetReference(scope, m.DataLifecycle.ACTIVE, T),),
        (m.ClassificationReference(scope, 'class-a', 1, classification, T),),
        (m.StorageReference(copy, 'storage-a', 1, m.DataState.AT_REST, T),))
    retention = m.RetentionReference(ref, 'obligation-a', 1, T, m.DisposalState.PENDING_REPORTED, T)
    return dict(access=access, policy=policy, inventory=inventory, expected_inventory_revision=1,
                evaluated_at=N, context_assessments=assessments, retention=retention, expected_storage_revision=1)


def evaluate(data=None, **updates):
    return evaluate_data_access_reference(**((setup() if data is None else data) | updates))


def with_access(data, access):
    return data | dict(access=access, context_assessments=tuple(
        replace(a, access=access) for a in data['context_assessments']))


def assert_reason(result, reason, outcome):
    assert (result.reason, result.outcome) == (reason, outcome)
    for f in fields(m.ReferenceBoundary):
        assert getattr(result, f.name) is f.default


@pytest.mark.parametrize('action,destination', [(m.DataAction.READ,m.DestinationCategory.NOT_APPLICABLE),
    (m.DataAction.WRITE,m.DestinationCategory.NOT_APPLICABLE),(m.DataAction.DELETE,m.DestinationCategory.NOT_APPLICABLE),
    (m.DataAction.TRANSFER,m.DestinationCategory.INTERNAL),(m.DataAction.EXPORT,m.DestinationCategory.APPROVED_EXTERNAL_REPORTED)])
def test_review_only(action,destination):
    assert_reason(evaluate(setup(action,destination)), R.REFERENCE_ONLY, O.REVIEWABLE_REFERENCE)


@pytest.mark.parametrize('cls', [m.DataClassification.PUBLIC,m.DataClassification.INTERNAL,m.DataClassification.RESTRICTED])
def test_classification(cls):
    assert_reason(evaluate(setup(classification=cls)), R.REFERENCE_ONLY,O.REVIEWABLE_REFERENCE)


def test_unknown_inventory_class():
    d = setup(); i = d['inventory']
    assert_reason(evaluate(d,inventory=replace(i,classifications=(replace(i.classifications[0],classification=m.DataClassification.UNKNOWN),))), R.INVENTORY_UNRESOLVED,O.UNKNOWN)


@pytest.mark.parametrize('name', ['access','policy','inventory'])
def test_missing(name):
    assert_reason(evaluate(**{name:None}), R.MISSING_REFERENCE,O.UNKNOWN)


def test_unavailable():
    assert_reason(evaluate(available=False),R.SOURCE_UNAVAILABLE,O.UNAVAILABLE)
    assert_reason(evaluate(available=1),R.INVALID_REFERENCE,O.REJECTED)


@pytest.mark.parametrize('field,value', [('policy_id','different'),('policy_revision',2),('classification_id','other'),('classification_revision',2)])
def test_policy_scope(field,value):
    d=setup(); p=d['policy']
    assert_reason(evaluate(d,policy=replace(p,reference=replace(p.reference,**{field:value}))),R.SCOPE_MISMATCH,O.REJECTED)


@pytest.mark.parametrize('field,value', [('purpose_reference','other'),('action',m.DataAction.WRITE)])
def test_default_deny(field,value):
    d=setup(); assert_reason(evaluate(d,access=replace(d['access'],**{field:value})),R.DEFAULT_DENY,O.DENIED_REFERENCE)


def test_explicit_deny_precedence():
    d=setup(); p=d['policy']; deny=replace(p.rules[0],rule_id='zzz',effect=RuleEffect.DENY,contexts=())
    assert_reason(evaluate(d,policy=replace(p,rules=(p.rules[0],deny)),context_assessments=(),retention=None),R.EXPLICIT_DENY,O.DENIED_REFERENCE)


@pytest.mark.parametrize('action', [m.DataAction.TRANSFER,m.DataAction.EXPORT])
def test_unknown_destination(action):
    d=setup(action,m.DestinationCategory.INTERNAL)
    assert_reason(evaluate(d,access=replace(d['access'],destination=m.DestinationCategory.UNKNOWN)),R.DESTINATION_UNKNOWN,O.UNKNOWN)


def test_other_destination_default_denied():
    d=setup(m.DataAction.EXPORT,m.DestinationCategory.APPROVED_EXTERNAL_REPORTED)
    assert_reason(evaluate(d,access=replace(d['access'],destination=m.DestinationCategory.OTHER_EXTERNAL)),R.DEFAULT_DENY,O.DENIED_REFERENCE)


@pytest.mark.parametrize('seconds,reason,outcome',[(299,R.REFERENCE_ONLY,O.REVIEWABLE_REFERENCE),(300,R.STALE_REFERENCE,O.UNKNOWN),(-1,R.FUTURE_REFERENCE,O.REJECTED)])
def test_freshness(seconds,reason,outcome):
    assert_reason(evaluate(evaluated_at=T+timedelta(seconds=seconds)),reason,outcome)


def test_future_inventory_at_event():
    d=setup(); assert_reason(evaluate(d,inventory=replace(d['inventory'],observed_at=N)),R.FUTURE_REFERENCE,O.REJECTED)


@pytest.mark.parametrize('field,value',[('expected_inventory_revision',2),('expected_storage_revision',2)])
def test_inventory_revision(field,value):
    assert_reason(evaluate(**{field:value}),R.INVENTORY_UNRESOLVED,O.UNKNOWN)


def test_missing_copy_revision():
    assert_reason(evaluate(expected_storage_revision=None),R.MISSING_REFERENCE,O.UNKNOWN)


@pytest.mark.parametrize('action,destination',[(m.DataAction.DELETE,m.DestinationCategory.NOT_APPLICABLE),(m.DataAction.EXPORT,m.DestinationCategory.INTERNAL),(m.DataAction.TRANSFER,m.DestinationCategory.INTERNAL)])
def test_copy_required(action,destination):
    d=setup(action,destination); assert_reason(evaluate(d,access=replace(d['access'],copy_scope=None),expected_storage_revision=None),R.MISSING_REFERENCE,O.UNKNOWN)


def test_asset_only_read():
    d=setup(); assert_reason(evaluate(with_access(d,replace(d['access'],copy_scope=None)),expected_storage_revision=None),R.REFERENCE_ONLY,O.REVIEWABLE_REFERENCE)


@pytest.mark.parametrize('index',range(4))
def test_missing_independent_context(index):
    d=setup(); a=d['context_assessments']; assert_reason(evaluate(d,context_assessments=a[:index]+a[index+1:]),R.CONTEXT_UNKNOWN,O.UNKNOWN)


@pytest.mark.parametrize('index',range(4))
@pytest.mark.parametrize('state,reason,outcome',[(ContextState.UNKNOWN,R.CONTEXT_UNKNOWN,O.UNKNOWN),(ContextState.DENIED_REPORTED,R.CONTEXT_DENIED,O.DENIED_REFERENCE)])
def test_context_state(index,state,reason,outcome):
    d=setup(); a=list(d['context_assessments']); a[index]=replace(a[index],state=state)
    assert_reason(evaluate(d,context_assessments=tuple(a)),reason,outcome)


@pytest.mark.parametrize('field,value',[('request_id','other'),('policy',None),('purpose_reference','other'),('action',m.DataAction.WRITE),('reported_bytes',1)])
def test_assessment_scope(field,value):
    d=setup(); a=d['context_assessments']; value=replace(a[0].access.policy,policy_revision=2) if value is None else value
    assert_reason(evaluate(d,context_assessments=(replace(a[0],access=replace(a[0].access,**{field:value})),)+a[1:]),R.SCOPE_MISMATCH,O.REJECTED)


def test_duplicate_context():
    d=setup(); a=d['context_assessments']; assert_reason(evaluate(d,context_assessments=(a[0],a[0])+a[2:]),R.INVALID_REFERENCE,O.REJECTED)


def test_future_context_assessment():
    d=setup(); a=d['context_assessments']; assert_reason(evaluate(d,context_assessments=(replace(a[0],observed_at=N),)+a[1:]),R.FUTURE_REFERENCE,O.REJECTED)


@pytest.mark.parametrize('field,value',[('issuer_reference','different'),('context_id','other'),('context_revision',2)])
def test_context_requirement_mismatch(field,value):
    d=setup(); p=d['policy']; r=p.rules[0]; c=r.contexts
    assert_reason(evaluate(d,policy=replace(p,rules=(replace(r,contexts=(replace(c[0],**{field:value}),)+c[1:]),))),R.CONTEXT_MISMATCH,O.DENIED_REFERENCE)


@pytest.mark.parametrize('count,reason,outcome',[(None,R.BYTE_COUNT_UNKNOWN,O.UNKNOWN),(11,R.REFERENCE_ONLY,O.REVIEWABLE_REFERENCE),(12,R.REFERENCE_ONLY,O.REVIEWABLE_REFERENCE),(13,R.BYTE_LIMIT,O.DENIED_REFERENCE)])
def test_byte_limit(count,reason,outcome):
    d=setup(maximum_reported_bytes=12); assert_reason(evaluate(with_access(d,replace(d['access'],reported_bytes=count))),reason,outcome)


@pytest.mark.parametrize('field,value',[('obligation_id','different'),('obligation_revision',2)])
def test_retention_binding(field,value):
    d=setup(); assert_reason(evaluate(d,retention=replace(d['retention'],**{field:value})),R.SCOPE_MISMATCH,O.REJECTED)


@pytest.mark.parametrize('state,reason,outcome',[(m.DisposalState.UNKNOWN,R.RETENTION_UNKNOWN,O.UNKNOWN),(m.DisposalState.DISPOSED_REPORTED,R.RETENTION_RESTRICTED,O.DENIED_REFERENCE)])
def test_disposal_state(state,reason,outcome):
    d=setup(); assert_reason(evaluate(d,retention=replace(d['retention'],disposal=state)),reason,outcome)


def test_retention_minimum():
    d=setup(m.DataAction.DELETE); assert_reason(evaluate(d,retention=replace(d['retention'],retain_until=N)),R.RETENTION_RESTRICTED,O.DENIED_REFERENCE)


def test_retention_missing():
    d=setup(); assert_reason(evaluate(d,retention=None),R.RETENTION_UNKNOWN,O.UNKNOWN)
    assert_reason(evaluate(d,retention=replace(d['retention'],retain_until=None)),R.RETENTION_UNKNOWN,O.UNKNOWN)


def test_retention_chronology():
    d=setup(); assert_reason(evaluate(d,retention=replace(d['retention'],observed_at=N)),R.FUTURE_REFERENCE,O.REJECTED)


def test_rule_capacity_and_duplicates():
    p=setup()['policy']; r=p.rules[0]
    with pytest.raises(ValueError): replace(p,rules=(r,)*(MAX_RULES+1))
    with pytest.raises(ValueError): replace(p,rules=(r,r))


@pytest.mark.parametrize('field,value',[('effect','REVIEW'),('classification',m.DataClassification.UNKNOWN),('destination',m.DestinationCategory.UNKNOWN),('contexts',()),('maximum_reported_bytes',True),('maximum_reported_bytes',-1)])
def test_bad_rule(field,value):
    with pytest.raises((TypeError,ValueError)): replace(setup()['policy'].rules[0],**{field:value})


def test_conditional_deny_rejected():
    with pytest.raises(ValueError): replace(setup()['policy'].rules[0],effect=RuleEffect.DENY)


def test_boundary_tampering_rejected():
    d=setup(); object.__setattr__(d['policy'].rules[0],'data_access_granted',True)
    assert_reason(evaluate(d),R.INVALID_REFERENCE,O.REJECTED)


def test_detached_and_canonical():
    p=setup()['policy']; r=p.rules[0]; q=m._copy(p,DataProtectionPolicy)
    assert q==p and q.rules[0] is not r and q.rules[0].contexts[0] is not r.contexts[0]
    assert replace(r,contexts=tuple(reversed(r.contexts)))==r


def test_assessment_constructor_boundary():
    with pytest.raises(ValueError): DataPolicyAssessment(O.REVIEWABLE_REFERENCE,R.EXPLICIT_DENY,N,1)
    with pytest.raises((TypeError,ValueError)): replace(evaluate(),data_access_granted=True)
