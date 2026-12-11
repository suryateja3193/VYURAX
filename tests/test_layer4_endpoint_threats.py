from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace, FrozenInstanceError
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
import runpy

import pytest

from backend.app.models.layer4_endpoint_models import ProcessState
from backend.app.core.layer4_endpoint_events import EvidenceEnvelope, observation_fingerprint
from backend.app.core.layer4_endpoint_telemetry import TelemetryAvailability
from backend.app.core.layer4_endpoint_protection import ProtectionAction as A, RuleEffect
from backend.app.core.layer4_workload_isolation import ControlState, IsolationControl
from backend.app.core.layer4_endpoint_threats import (
    EndpointThreatAssessment, ThreatStatus as S, ThreatReason as R,
    ThreatIndicator as I, classify_endpoint_threats,
)

HERE = Path(__file__).parent
P = runpy.run_path(str(HERE/'test_layer4_endpoint_protection.py'))
E = runpy.run_path(str(HERE/'test_layer4_endpoint_events.py'))
H = P['H']
NOW = H['NOW']
PAYLOAD = b'controlled synthetic reference'


def fixture(action=A.PROCESS_EXECUTION_REFERENCE):
    data = P['fixture'](action)
    obs = replace(data['entry'].observation, reported_evidence_sha256=sha256(PAYLOAD).hexdigest())
    data['entry'] = replace(data['entry'], observation=obs)
    data['telemetry'] = replace(data['telemetry'], observations=(obs,))
    data['envelopes'] = (EvidenceEnvelope(obs, PAYLOAD, observation_fingerprint(obs, 1)),)
    return data


def run(data, **changes):
    result = classify_endpoint_threats(**(data | changes))
    assert result.reference_only and result.human_review_required
    for name in ('compromise_confirmed', 'malicious_intent_established', 'threat_absence_established',
                 'evidence_provenance_authenticated', 'typed_evidence_binding_authenticated',
                 'event_delivery_performed', 'runtime_persistence_performed', 'remediation_authorized',
                 'operationally_authorized', 'operational_execution_authorized', 'source_provenance_authenticated',
                 'operational_evidence_authenticated', 'live_endpoint_enforcement_verified'):
        assert getattr(result, name) is False
    return result


def check(result, status, reason, indicators=()):
    assert (result.status, result.reason, result.indicators) == (status, reason, indicators)
    assert bool(result.observation_sha256) == (status in (S.INDICATORS_PRESENT, S.NO_RECOGNIZED_INDICATORS))


@pytest.mark.parametrize('action', list(A))
def test_no_indicators(action):
    data = fixture(action)
    result = run(data)
    check(result, S.NO_RECOGNIZED_INDICATORS, R.REFERENCE_ONLY)
    assert result.observation_sha256 == data['envelopes'][0].expected_observation_sha256
    assert PAYLOAD.decode() not in repr(result)


@pytest.mark.parametrize('action', list(A))
@pytest.mark.parametrize('mode', ['explicit', 'default', 'conflict'])
def test_policy_denial(action, mode):
    data = fixture(action)
    policy = data['policy']
    denied = replace(policy.rules[0], rule_id='deny-1', effect=RuleEffect.DENY)
    rules = {'explicit': (denied,), 'default': (), 'conflict': (*policy.rules, denied)}[mode]
    result = run(data, policy=replace(policy, rules=rules))
    check(result, S.INDICATORS_PRESENT, R.REFERENCE_ONLY,
          (I.DEFAULT_POLICY_DENIAL if mode == 'default' else I.EXPLICIT_POLICY_DENIAL,))


@pytest.mark.parametrize('state', list(ProcessState))
def test_process_state(state):
    data = fixture()
    entry = replace(data['entry'], process=replace(data['entry'].process, state=state))
    result = run(data, entry=entry)
    if state is ProcessState.RUNNING:
        check(result, S.NO_RECOGNIZED_INDICATORS, R.REFERENCE_ONLY)
    elif state is ProcessState.UNKNOWN:
        check(result, S.UNKNOWN, R.DOMAIN_UNKNOWN)
    else:
        check(result, S.INDICATORS_PRESENT, R.REFERENCE_ONLY, (I.PROCESS_STATE_CONDITION_NOT_MET,))


@pytest.mark.parametrize('mode', ['digest', 'revision', 'missing', 'both'])
def test_file_comparison(mode):
    data = fixture(A.FILE_INTEGRITY_REFERENCE)
    base = data['file_baselines'][0]
    baseline = {'digest': (replace(base, reported_sha256='c'*64),),
                'revision': (replace(base, configuration_revision=2),), 'missing': (),
                'both': (replace(base, configuration_revision=2, reported_sha256='c'*64),)}[mode]
    result = run(data, file_baselines=baseline)
    if mode == 'missing':
        check(result, S.UNKNOWN, R.DOMAIN_UNKNOWN)
    else:
        check(result, S.INDICATORS_PRESENT, R.REFERENCE_ONLY,
              (I.FILE_DIGEST_DISCREPANCY if mode == 'digest' else I.CONFIGURATION_REVISION_DISCREPANCY,))


@pytest.mark.parametrize('index', range(6))
@pytest.mark.parametrize('state', [ControlState.REPORTED_ABSENT, ControlState.UNKNOWN])
def test_isolation_control(index, state):
    data = fixture(A.WORKLOAD_ISOLATION_REFERENCE)
    controls = list(data['entry'].controls)
    controls[index] = replace(controls[index], state=state)
    result = run(data, entry=replace(data['entry'], controls=tuple(controls)))
    if state is ControlState.UNKNOWN:
        check(result, S.UNKNOWN, R.DOMAIN_UNKNOWN)
    else:
        check(result, S.INDICATORS_PRESENT, R.REFERENCE_ONLY, (I.ISOLATION_CONTROL_REPORTED_ABSENT,))


@pytest.mark.parametrize('action', list(A))
@pytest.mark.parametrize('kind', ['bytes', 'metadata', 'stale', 'binding'])
def test_rejected_event(action, kind):
    data = fixture(action)
    envelope = data['envelopes'][0]
    if kind == 'bytes':
        data['envelopes'] = (replace(envelope, evidence=b'tampered'),)
    elif kind == 'metadata':
        data['envelopes'] = (replace(envelope, expected_observation_sha256='b'*64),)
    elif kind == 'stale':
        data['evaluated_at'] = NOW + timedelta(seconds=300)
        data['telemetry'] = replace(data['telemetry'], evaluated_at=data['evaluated_at'])
    else:
        data['envelopes'] = ()
    check(run(data), S.REJECTED, R.EVENT_REJECTED)


@pytest.mark.parametrize('availability,status,reason', [
    (TelemetryAvailability.AVAILABLE, S.UNKNOWN, R.EVENT_UNKNOWN),
    (TelemetryAvailability.UNKNOWN, S.UNKNOWN, R.EVENT_UNKNOWN),
    (TelemetryAvailability.UNAVAILABLE, S.UNAVAILABLE, R.EVENT_UNAVAILABLE),
])
def test_source(availability, status, reason):
    upstream = H['run']((), availability=availability)
    check(run(dict(envelopes=(), telemetry=upstream, inventory=H['snapshot'](), evaluated_at=NOW)), status, reason)


@pytest.mark.parametrize('mode', ['duplicate', 'distinct'])
def test_batch_scope(mode):
    records = (E['record'](), E['record'](event_id='event-2') if mode == 'distinct' else E['record']())
    envelopes, upstream = E['prepared'](records)
    check(run(dict(envelopes=envelopes, telemetry=upstream, inventory=H['snapshot'](), evaluated_at=NOW)),
          S.REJECTED, R.SCOPE_MISMATCH)


@pytest.mark.parametrize('action', list(A))
def test_invalid_event_binding_even_on_deny(action):
    data = fixture(action)
    policy = replace(data['policy'], rules=())
    entry = replace(data['entry'], observation=replace(data['entry'].observation, event_id='other'))
    check(run(data, policy=policy, entry=entry), S.REJECTED, R.SCOPE_MISMATCH)


def test_unresolved_parent_even_on_deny():
    data = fixture()
    entry = replace(data['entry'], process=replace(data['entry'].process, parent_instance='parent-1'))
    check(run(data, policy=replace(data['policy'], rules=()), entry=entry), S.UNKNOWN, R.DOMAIN_UNKNOWN)


def test_multiple_indicators():
    data = fixture()
    entry = replace(data['entry'], process=replace(data['entry'].process, state=ProcessState.EXITED))
    check(run(data, policy=replace(data['policy'], rules=()), entry=entry), S.INDICATORS_PRESENT,
          R.REFERENCE_ONLY, (I.PROCESS_STATE_CONDITION_NOT_MET, I.DEFAULT_POLICY_DENIAL))


@pytest.mark.parametrize('field', ['policy_id', 'policy_revision', 'inventory_revision', 'target_reference'])
def test_request_scope(field):
    data = fixture()
    value = 'other' if field in ('policy_id', 'target_reference') else 2
    check(run(data, request=replace(data['request'], **{field: value})), S.REJECTED, R.SCOPE_MISMATCH)


def test_narrowed_isolation_policy_even_on_deny():
    data = fixture(A.WORKLOAD_ISOLATION_REFERENCE)
    narrow = replace(data['isolation_policy'], required_controls=(IsolationControl.NETWORK_BOUNDARY,))
    check(run(data, policy=replace(data['policy'], rules=()), isolation_policy=narrow), S.REJECTED, R.SCOPE_MISMATCH)


@pytest.mark.parametrize('name', ['entry', 'request', 'policy'])
@pytest.mark.parametrize('flag', ['operational_execution_authorized', 'reference_only'])
def test_forged_boundary(name, flag):
    data = fixture()
    item = data[name]
    object.__setattr__(item, flag, not getattr(item, flag))
    check(run(data), S.REJECTED, R.INVALID_REFERENCE)


@pytest.mark.parametrize('action', list(A))
def test_immutable_concurrent(action):
    data = fixture(action)
    expected = run(data)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: run(data), range(12)))
    assert all(result == expected and result is not expected for result in results)
    with pytest.raises((FrozenInstanceError, AttributeError)):
        expected.status = S.REJECTED


def test_result_contract():
    with pytest.raises(ValueError):
        EndpointThreatAssessment(S.INDICATORS_PRESENT, R.REFERENCE_ONLY, 1, NOW, 'a'*64)
    with pytest.raises(ValueError):
        EndpointThreatAssessment(S.UNKNOWN, R.DOMAIN_UNKNOWN, 1, NOW, 'a'*64)
    with pytest.raises(ValueError):
        EndpointThreatAssessment(S.NO_RECOGNIZED_INDICATORS, R.REFERENCE_ONLY, 1, NOW, 'a'*64,
                                 (I.FILE_DIGEST_DISCREPANCY,))
