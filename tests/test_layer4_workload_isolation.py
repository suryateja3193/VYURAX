from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from pathlib import Path
import runpy
import pytest
from backend.app.models.layer4_endpoint_models import AssetKey, AssetLifecycle, WorkloadReference
from backend.app.core.layer4_endpoint_telemetry import TelemetryAvailability as A
from backend.app.core.layer4_workload_isolation import (
    IsolationControl as C, ControlState as S, IsolationOutcome as O, IsolationReason as R,
    IsolationPolicyReference, IsolationControlObservation, WorkloadIsolationObservation,
    WorkloadIsolationAssessment, assess_workload_isolation_reference,
)

H = runpy.run_path(str(Path(__file__).with_name('test_layer4_endpoint_telemetry.py')))
NOW = H['NOW']


def fixture():
    telemetry = H['run']()
    obs, = telemetry.observations
    workload = WorkloadReference(obs.asset, obs.asset_revision, 'workload-1', 'deployment-1', 1, obs.observed_at)
    policy = IsolationPolicyReference('policy-1', 1, workload.asset, workload.asset_revision,
                                      workload.workload_id, workload.deployment_instance,
                                      workload.configuration_revision, NOW-timedelta(days=1), tuple(C))
    report = WorkloadIsolationObservation(workload, obs, policy.policy_id, policy.policy_revision,
                                         tuple(IsolationControlObservation(c, S.REPORTED_PRESENT) for c in C))
    return policy, report, telemetry


def assess(policy, report, telemetry, **changes):
    return assess_workload_isolation_reference(**(dict(policy=policy, report=report, telemetry=telemetry,
                                                      inventory=H['snapshot'](), evaluated_at=NOW) | changes))


def boundaries(result):
    assert result.reference_only and result.human_review_required
    for field in ('workload_isolation_authorized', 'workload_isolation_verified', 'access_granted',
                  'policy_provenance_authenticated', 'isolation_evidence_binding_authenticated',
                  'operational_execution_authorized', 'operationally_authorized',
                  'live_endpoint_enforcement_verified', 'operational_evidence_authenticated'):
        assert getattr(result, field) is False


@pytest.mark.parametrize('control', list(C))
@pytest.mark.parametrize('state', [S.REPORTED_PRESENT, S.REPORTED_ABSENT, S.UNKNOWN, None])
def test_controls(control, state):
    policy, report, upstream = fixture()
    entries = tuple(item if item.control is not control else IsolationControlObservation(control, state)
                    for item in report.controls if item.control is not control or state is not None)
    result = assess(policy, replace(report, controls=entries), upstream)
    expected = {S.REPORTED_PRESENT: O.REVIEWABLE_REFERENCE, S.REPORTED_ABSENT: O.DENIED_REFERENCE,
                S.UNKNOWN: O.UNKNOWN, None: O.UNKNOWN}[state]
    assert result.outcome is expected
    assert result.absent_controls == ((control,) if state is S.REPORTED_ABSENT else ())
    assert result.missing_controls == ((control,) if state in (None, S.UNKNOWN) else ())
    boundaries(result)


@pytest.mark.parametrize('field,value,reason', [
    ('policy_id', 'other', R.POLICY_BINDING_MISMATCH),
    ('policy_revision', 2, R.POLICY_BINDING_MISMATCH),
    ('asset', AssetKey('issuer-2','asset-1'), R.WORKLOAD_BINDING_MISMATCH),
    ('asset_revision', 2, R.WORKLOAD_BINDING_MISMATCH),
    ('workload_id', 'other', R.WORKLOAD_BINDING_MISMATCH),
    ('deployment_instance', 'other', R.WORKLOAD_BINDING_MISMATCH),
    ('configuration_revision', 2, R.WORKLOAD_BINDING_MISMATCH),
    ('effective_at', NOW+timedelta(seconds=1), R.POLICY_TIME_CONFLICT),
])
def test_policy_binding(field, value, reason):
    policy, report, upstream = fixture()
    result = assess(replace(policy, **{field:value}), report, upstream)
    assert (result.outcome, result.reason) == (O.REJECTED, reason)
    boundaries(result)


@pytest.mark.parametrize('availability,expected', [(A.AVAILABLE,O.UNKNOWN),(A.UNKNOWN,O.UNKNOWN),(A.UNAVAILABLE,O.UNAVAILABLE)])
def test_missing_observation(availability, expected):
    policy, report, _ = fixture()
    upstream = H['run']((), availability=availability)
    assert assess(policy, None, upstream).outcome is expected
    assert assess(policy, report, upstream).outcome is O.REJECTED


@pytest.mark.parametrize('age', [0, 299, 300, 86400])
def test_policy_age(age):
    policy, report, upstream = fixture()
    assert assess(replace(policy, effective_at=NOW-timedelta(seconds=age)), report, upstream).outcome is O.REVIEWABLE_REFERENCE


@pytest.mark.parametrize('lifecycle', [item for item in AssetLifecycle if item is not AssetLifecycle.ACTIVE])
def test_inactive(lifecycle):
    policy, report, upstream = fixture()
    result = assess(policy, report, upstream, inventory=H['snapshot'](lifecycle=lifecycle))
    assert (result.outcome, result.reason) == (O.REJECTED, R.TELEMETRY_REVALIDATION_FAILED)


@pytest.mark.parametrize('field,value', [('required_controls',()),('required_controls',('NETWORK_BOUNDARY',)),
    ('required_controls',(C.NETWORK_BOUNDARY,)*2),('required_controls',[C.NETWORK_BOUNDARY]),
    ('policy_revision',True),('policy_revision',0),('policy_id','../unsafe'),('configuration_revision',False)])
def test_invalid_policy(field,value):
    policy, _, _ = fixture()
    with pytest.raises((TypeError, ValueError)):
        replace(policy, **{field:value})


@pytest.mark.parametrize('field,value', [('controls',[]),('controls',(object(),)),('policy_revision',False),('policy_id','')])
def test_invalid_report(field,value):
    _, report, _ = fixture()
    with pytest.raises((TypeError, ValueError)):
        replace(report, **{field:value})


def test_duplicate_control():
    _, report, _ = fixture()
    with pytest.raises(ValueError):
        replace(report, controls=(report.controls[0],report.controls[0]))


def test_conflicting_control():
    _, report, _ = fixture()
    with pytest.raises(ValueError):
        replace(report, controls=(report.controls[0],replace(report.controls[0],state=S.REPORTED_ABSENT)))


def test_multiple_observations():
    policy, report, upstream = fixture()
    result = assess(policy, report, replace(upstream,observations=upstream.observations*2))
    assert result.reason is R.OBSERVATION_BINDING_MISMATCH


def test_binding():
    policy, report, upstream = fixture()
    changed = replace(report, observation=replace(report.observation,event_id='event-2'))
    assert assess(policy, changed, upstream).reason is R.OBSERVATION_BINDING_MISMATCH


def test_policy_time_after_occurrence():
    policy, report, _ = fixture()
    upstream = H['run']((H['raw'](occurred_at=(NOW-timedelta(seconds=1)).isoformat()),))
    report = replace(report, observation=upstream.observations[0])
    assert assess(replace(policy,effective_at=NOW), report, upstream).reason is R.POLICY_TIME_CONFLICT


def test_stale_revalidation():
    policy, report, upstream = fixture()
    now = NOW+timedelta(seconds=300)
    assert assess(policy,report,replace(upstream,evaluated_at=now),evaluated_at=now).reason is R.TELEMETRY_REVALIDATION_FAILED


def test_context():
    policy, report, upstream = fixture()
    assert assess(policy,report,replace(upstream,inventory_revision=2)).reason is R.CONTEXT_MISMATCH


def test_tampered_boundary():
    policy, report, upstream = fixture()
    object.__setattr__(report,'operational_execution_authorized',True)
    assert assess(policy,report,upstream).reason is R.INVALID_REFERENCE


def test_immutable_and_concurrent():
    policy, report, upstream = fixture()
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: assess(policy, report, upstream), range(16)))
    assert all(r==results[0] and r.outcome is O.REVIEWABLE_REFERENCE for r in results)
    assert len({id(r) for r in results})==16
    with pytest.raises(FrozenInstanceError):
        results[0].outcome=O.DENIED_REFERENCE


def test_absent_precedence():
    policy, report, upstream = fixture()
    entry = IsolationControlObservation(C.NETWORK_BOUNDARY,S.REPORTED_ABSENT)
    result = assess(policy,replace(report,controls=(entry,)),upstream)
    assert result.outcome is O.DENIED_REFERENCE and len(result.missing_controls)==5


def test_extra_controls_do_not_authorize():
    policy, report, upstream = fixture()
    result = assess(replace(policy,required_controls=(C.NETWORK_BOUNDARY,)), report, upstream)
    assert result.outcome is O.REVIEWABLE_REFERENCE
    boundaries(result)


def test_invalid_assessment():
    with pytest.raises(ValueError):
        WorkloadIsolationAssessment(O.REVIEWABLE_REFERENCE,R.CONTROL_UNKNOWN,1,NOW)
