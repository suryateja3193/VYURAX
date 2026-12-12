from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer7_privileged_policy import fixture_policy,T
from backend.app.models.layer7_infrastructure_models import SessionReference,SessionState
from backend.app.core.layer7_account_references import Availability
from backend.app.core.layer7_session_references import SessionOutcome as O, assess_administrative_session,validate_session_transition


def fixture_session(state=SessionState.OPEN_REPORTED):
    args=fixture_policy()
    args.update(session=SessionReference(args['request'],'session',1,state,T,T,T+timedelta(seconds=200)),
                expected_session_id='session',expected_session_revision=1)
    return args


def evaluate(**kw):
    args=fixture_session();args.update(kw);return assess_administrative_session(**args)


@pytest.mark.parametrize('state',list(SessionState))
def test_session_state(state):
    result=assess_administrative_session(**fixture_session(state))
    expected=O.REVIEWABLE_REFERENCE if state is SessionState.OPEN_REPORTED else O.UNKNOWN if state is SessionState.UNKNOWN else O.DENIED_REFERENCE
    assert result.outcome is expected and not result.privileged_access_granted and not result.operational_execution_authorized


@pytest.mark.parametrize('age,expected',[(0,O.REVIEWABLE_REFERENCE),(199,O.REVIEWABLE_REFERENCE),(200,O.DENIED_REFERENCE),(201,O.DENIED_REFERENCE),(300,O.UNKNOWN),(-1,O.REJECTED)])
def test_expiry(age,expected):
    assert evaluate(evaluated_at=T+timedelta(seconds=age)).outcome is expected


@pytest.mark.parametrize('field,value',[('expected_session_id','other'),('expected_session_revision',2),('expected_session_revision',True),('expected_session_id','bad ref')])
def test_revision(field,value):
    assert evaluate(**{field:value}).outcome is O.REJECTED


@pytest.mark.parametrize('availability,expected',[(Availability.UNKNOWN,O.UNKNOWN),(Availability.UNAVAILABLE,O.UNAVAILABLE),('AVAILABLE',O.REJECTED)])
def test_availability(availability,expected):
    assert evaluate(availability=availability).outcome is expected


def test_recompute_policy():
    args=fixture_session();p=args['policy']
    assert evaluate(policy=replace(p,rules=())).outcome is O.DENIED_REFERENCE
    assert evaluate(policy=None).outcome is O.UNKNOWN
    assert evaluate(contexts=()).outcome is O.UNKNOWN
    assert evaluate(expected_policy_revision=2).outcome is O.REJECTED


def test_request_binding():
    args=fixture_session();r=args['request']
    assert evaluate(request=replace(r,purpose_reference='different')).outcome is O.REJECTED


@pytest.mark.parametrize('state',list(SessionState))
@pytest.mark.parametrize('target',list(SessionState))
def test_transition_matrix(state,target):
    old=fixture_session(state)['session']; now=T+timedelta(seconds=1)
    new=replace(old,revision=2,state=target,observed_at=now)
    allowed=(state is SessionState.OPEN_REPORTED or state is SessionState.UNKNOWN and target is not SessionState.OPEN_REPORTED or state is target)
    if allowed:
        result=validate_session_transition(old,new,now)
        assert result==new and result is not new
    else:
        with pytest.raises(ValueError):
            validate_session_transition(old,new,now)


@pytest.mark.parametrize('field,value',[('session_id','other'),('revision',3),('expires_at',T+timedelta(seconds=201)),('observed_at',T)])
def test_invalid_transition(field,value):
    old=fixture_session()['session'];now=T+timedelta(seconds=1)
    new=replace(old,revision=2,observed_at=now)
    with pytest.raises(ValueError):
        validate_session_transition(old,replace(new,**{field:value}),now)


def test_no_expiry_extension_or_reopening():
    old=fixture_session()['session'];now=T+timedelta(seconds=200)
    with pytest.raises(ValueError):
        validate_session_transition(old,replace(old,revision=2,observed_at=now),now)


def test_missing_and_tamper():
    assert evaluate(session=None).outcome is O.UNKNOWN
    s=fixture_session()['session'];object.__setattr__(s,'operational_execution_authorized',True)
    assert evaluate(session=s).outcome is O.REJECTED
