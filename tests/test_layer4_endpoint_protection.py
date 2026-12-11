from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from pathlib import Path
import runpy

import pytest

from backend.app.models.layer4_endpoint_models import AssetKey, AssetLifecycle, ProcessState
from backend.app.core.layer4_endpoint_telemetry import TelemetryAvailability as A
from backend.app.core.layer4_workload_isolation import ControlState, IsolationControl
from backend.app.core.layer4_endpoint_protection import (
    ProtectionAction as Act, RuleEffect as Effect, ProtectionOutcome as O,
    ProtectionReason as R, ProtectionRule, EndpointProtectionPolicy, ProtectionRequest,
    EndpointProtectionAssessment, assess_endpoint_protection_reference, MAX_RULES,
)

HERE = Path(__file__).parent
H = runpy.run_path(str(HERE/'test_layer4_endpoint_telemetry.py'))
P = runpy.run_path(str(HERE/'test_layer4_process_monitoring.py'))
F = runpy.run_path(str(HERE/'test_layer4_file_integrity.py'))
W = runpy.run_path(str(HERE/'test_layer4_workload_isolation.py'))
NOW = H['NOW']
KEY = H['KEY']


def fixture(action=Act.PROCESS_EXECUTION_REFERENCE):
    options = {}
    work = None
    if action is Act.PROCESS_EXECUTION_REFERENCE:
        upstream = H['run']()
        entry = P['entry'](upstream.observations[0])
        target = entry.process.execution_instance
    elif action is Act.FILE_INTEGRITY_REFERENCE:
        entry, baseline, upstream = F['fixture']()
        target = entry.file.object_reference
        options['file_baselines'] = (baseline,)
    else:
        isolation, entry, upstream = W['fixture']()
        target = entry.workload.workload_id
        work = entry.workload
        options['isolation_policy'] = isolation
    policy = EndpointProtectionPolicy('policy-1', 1, KEY, 1, NOW-timedelta(days=1),
                                      (ProtectionRule('rule-1', action, target, Effect.REVIEW),), work)
    request = ProtectionRequest('policy-1', 1, KEY, 1, 1, action, target, work)
    return dict(policy=policy, request=request, entry=entry, telemetry=upstream,
                inventory=H['snapshot'](), evaluated_at=NOW, **options)


def run(data, **changes):
    return assess_endpoint_protection_reference(**(data | changes))


def check(result, outcome, reason):
    assert (result.outcome, result.reason) == (outcome, reason)
    assert result.reference_only and result.human_review_required
    for name in ('access_granted','policy_provenance_authenticated','policy_evidence_binding_authenticated',
                 'endpoint_policy_enforced','process_termination_authorized','filesystem_mutation_authorized',
                 'workload_isolation_authorized','host_quarantine_authorized','operationally_authorized',
                 'operational_execution_authorized','operational_evidence_authenticated',
                 'source_provenance_authenticated','live_endpoint_enforcement_verified'):
        assert getattr(result, name) is False


@pytest.mark.parametrize('action', list(Act))
def test_review(action):
    result = run(fixture(action))
    check(result, O.REVIEWABLE_REFERENCE, R.REFERENCE_ONLY)
    assert result.matched_rule_ids == ('rule-1',)


@pytest.mark.parametrize('action', list(Act))
@pytest.mark.parametrize('mode', ['empty','deny','conflict','reverse-conflict'])
def test_default_deny(action, mode):
    data = fixture(action)
    policy = data['policy']
    allow = policy.rules[0]
    deny = replace(allow, rule_id='rule-2', effect=Effect.DENY)
    rules = {'empty':(), 'deny':(deny,), 'conflict':(allow,deny), 'reverse-conflict':(deny,allow)}[mode]
    result = run(data, policy=replace(policy,rules=rules))
    check(result,O.DENIED_REFERENCE,R.DEFAULT_DENY if mode=='empty' else R.EXPLICIT_DENY)
    assert result.matched_rule_ids == tuple(sorted(x.rule_id for x in rules))


@pytest.mark.parametrize('field,value,reason', [
    ('policy_id','other',R.POLICY_BINDING_MISMATCH),('policy_revision',2,R.POLICY_BINDING_MISMATCH),
    ('asset',AssetKey('other','asset-1'),R.SCOPE_MISMATCH),('asset_revision',2,R.SCOPE_MISMATCH),
    ('inventory_revision',2,R.CONTEXT_MISMATCH),
])
def test_request_binding(field,value,reason):
    data=fixture()
    check(run(data,request=replace(data['request'],**{field:value})),O.REJECTED,reason)


def test_unmatched_target():
    data=fixture()
    check(run(data,request=replace(data['request'],target_reference='other')),O.DENIED_REFERENCE,R.DEFAULT_DENY)


@pytest.mark.parametrize('action',list(Act))
@pytest.mark.parametrize('availability,expected,reason', [
    (A.AVAILABLE,O.UNKNOWN,R.EVIDENCE_UNKNOWN),(A.UNKNOWN,O.UNKNOWN,R.EVIDENCE_UNKNOWN),
    (A.UNAVAILABLE,O.UNAVAILABLE,R.EVIDENCE_UNAVAILABLE),
])
def test_missing_evidence(action,availability,expected,reason):
    data=fixture(action)
    check(run(data,entry=None,telemetry=H['run']((),availability=availability)),expected,reason)


@pytest.mark.parametrize('action',list(Act))
def test_future_policy(action):
    data=fixture(action)
    check(run(data,policy=replace(data['policy'],effective_at=NOW+timedelta(seconds=1))),O.REJECTED,R.POLICY_TIME_CONFLICT)


@pytest.mark.parametrize('action',list(Act))
def test_stale_evidence(action):
    data=fixture(action)
    now=NOW+timedelta(seconds=300)
    check(run(data,evaluated_at=now,telemetry=replace(data['telemetry'],evaluated_at=now)),O.REJECTED,R.EVIDENCE_REJECTED)


@pytest.mark.parametrize('action',list(Act))
@pytest.mark.parametrize('lifecycle',[x for x in AssetLifecycle if x is not AssetLifecycle.ACTIVE])
def test_inactive_asset(action,lifecycle):
    data=fixture(action)
    check(run(data,inventory=H['snapshot'](lifecycle=lifecycle)),O.REJECTED,R.EVIDENCE_REJECTED)


@pytest.mark.parametrize('state',list(ProcessState))
def test_process_condition(state):
    data=fixture()
    entry=replace(data['entry'],process=replace(data['entry'].process,state=state))
    expected={ProcessState.RUNNING:(O.REVIEWABLE_REFERENCE,R.REFERENCE_ONLY),
              ProcessState.UNKNOWN:(O.UNKNOWN,R.EVIDENCE_UNKNOWN)}.get(state,(O.DENIED_REFERENCE,R.CONDITION_NOT_MET))
    check(run(data,entry=entry),*expected)


def test_unresolved_parent():
    data=fixture()
    entry=replace(data['entry'],process=replace(data['entry'].process,parent_instance='parent-1'))
    check(run(data,entry=entry),O.UNKNOWN,R.EVIDENCE_UNKNOWN)


@pytest.mark.parametrize('change', ['digest','revision','missing'])
def test_file_condition(change):
    data=fixture(Act.FILE_INTEGRITY_REFERENCE)
    base=data['file_baselines'][0]
    baselines={'digest':(replace(base,reported_sha256='c'*64),),
               'revision':(replace(base,configuration_revision=2),),'missing':()}[change]
    check(run(data,file_baselines=baselines),*( (O.UNKNOWN,R.EVIDENCE_UNKNOWN) if change=='missing' else (O.DENIED_REFERENCE,R.CONDITION_NOT_MET)))


@pytest.mark.parametrize('state', [ControlState.REPORTED_ABSENT,ControlState.UNKNOWN])
def test_isolation_condition(state):
    data=fixture(Act.WORKLOAD_ISOLATION_REFERENCE)
    entry=data['entry']; controls=(replace(entry.controls[0],state=state),*entry.controls[1:])
    check(run(data,entry=replace(entry,controls=controls)),*( (O.UNKNOWN,R.EVIDENCE_UNKNOWN) if state is ControlState.UNKNOWN else (O.DENIED_REFERENCE,R.CONDITION_NOT_MET)))


def test_narrowed_isolation_policy():
    data=fixture(Act.WORKLOAD_ISOLATION_REFERENCE)
    check(run(data,isolation_policy=replace(data['isolation_policy'],required_controls=(IsolationControl.NETWORK_BOUNDARY,))),O.REJECTED,R.EVIDENCE_REJECTED)


def test_isolation_revision_mismatch():
    data=fixture(Act.WORKLOAD_ISOLATION_REFERENCE)
    check(run(data,isolation_policy=replace(data['isolation_policy'],policy_revision=2)),O.REJECTED,R.POLICY_BINDING_MISMATCH)


@pytest.mark.parametrize('field,value',[('deployment_instance','other'),('configuration_revision',2)])
def test_workload_binding(field,value):
    data=fixture(Act.WORKLOAD_ISOLATION_REFERENCE)
    request=data['request']; request=replace(request,workload=replace(request.workload,**{field:value}))
    check(run(data,request=request),O.REJECTED,R.SCOPE_MISMATCH)


@pytest.mark.parametrize('field,value',[('rules',[]),('rules',(object(),)),('policy_revision',True),('policy_revision',0),('policy_id','../bad')])
def test_invalid_policy(field,value):
    with pytest.raises((TypeError,ValueError)):
        replace(fixture()['policy'],**{field:value})


def test_rule_capacity():
    policy=fixture()['policy']; rule=policy.rules[0]
    rules=tuple(replace(rule,rule_id=f'rule-{i}') for i in range(MAX_RULES))
    assert len(replace(policy,rules=rules).rules)==MAX_RULES
    with pytest.raises(ValueError):
        replace(policy,rules=rules+(replace(rule,rule_id='extra'),))


def test_duplicate_rule():
    policy=fixture()['policy']
    with pytest.raises(ValueError):
        replace(policy,rules=policy.rules*2)


@pytest.mark.parametrize('name',['policy','request','entry','telemetry'])
def test_tampered_boundary(name):
    data=fixture()
    object.__setattr__(data[name],'operational_execution_authorized',True)
    check(run(data),O.REJECTED,R.INVALID_REFERENCE)


@pytest.mark.parametrize('action',list(Act))
def test_concurrent(action):
    data=fixture(action)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results=list(pool.map(lambda _:run(data),range(12)))
    assert all(result==results[0] for result in results)
    assert len({id(result) for result in results})==12
    with pytest.raises(FrozenInstanceError):
        results[0].outcome=O.DENIED_REFERENCE


def test_inconsistent_assessment():
    with pytest.raises(ValueError):
        EndpointProtectionAssessment(O.REVIEWABLE_REFERENCE,R.REFERENCE_ONLY,1,NOW)


def test_observation_identity_mismatch():
    data=fixture()
    entry=replace(data['entry'],observation=replace(data['entry'].observation,event_id='different-event'))
    check(run(data,entry=entry),O.REJECTED,R.EVIDENCE_REJECTED)


def test_target_binding_mismatch():
    data=fixture()
    entry=replace(data['entry'],process=replace(data['entry'].process,execution_instance='different-exec'))
    check(run(data,entry=entry),O.REJECTED,R.SCOPE_MISMATCH)


def test_policy_time_after_event():
    data=fixture()
    upstream=H['run']((H['raw'](occurred_at=(NOW-timedelta(seconds=1)).isoformat()),))
    entry=replace(data['entry'],observation=upstream.observations[0])
    check(run(data,entry=entry,telemetry=upstream,policy=replace(data['policy'],effective_at=NOW)),O.REJECTED,R.POLICY_TIME_CONFLICT)
