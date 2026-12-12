from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer7_session_references import fixture_session, T
from test_layer7_configuration_integrity import fixture_configuration
from test_layer7_operation_events import entry
from backend.app.models.layer7_infrastructure_models import SessionState
from backend.app.core.layer7_account_references import Availability
from backend.app.core.layer7_threat_classification import ThreatOutcome as O, Indicator as I, ThreatAssessment, classify_privileged_threat


def fixture_threat():
    p = fixture_session(); c = fixture_configuration(); r = p['request']; b = r.boundary
    p['expected_inventory_revision'] = p.pop('expected_asset_revision')
    p.update(entries=(entry(),), expected_source_reference='source', boundary=b,
             expected_boundary_id=b.boundary_id, expected_boundary_revision=b.revision,
             boundary_contexts=p['contexts'], current_configuration=c['current'],
             baseline_configuration=c['baseline'], configuration_id=c['configuration_id'],
             expected_current_revision=c['expected_current_revision'], expected_baseline_revision=c['expected_baseline_revision'])
    return p


def evaluate(**kw):
    args = fixture_threat(); args.update(kw); return classify_privileged_threat(**args)


def test_no_indicators_not_safety_or_permission():
    a = evaluate()
    assert a.outcome is O.NO_RECOGNIZED_INDICATORS and a.indicators == ()
    assert a.human_review_required and not a.operational_execution_authorized and not a.privileged_access_granted


def test_policy_recomputed():
    p = fixture_threat()['policy']; a = evaluate(policy=replace(p,rules=()))
    assert a.outcome is O.ADVISORY_INDICATORS and a.indicators == (I.POLICY_DENIAL,I.SESSION_DENIAL)


def test_session_recomputed():
    s = fixture_threat()['session']; a = evaluate(session=replace(s,state=SessionState.REVOKED_REPORTED))
    assert a.outcome is O.ADVISORY_INDICATORS and a.indicators == (I.SESSION_DENIAL,)


def test_boundary_recomputed():
    c = fixture_threat()['boundary_contexts']; a = evaluate(boundary_contexts=(replace(c[0],matched_reported=False),)+c[1:])
    assert a.outcome is O.ADVISORY_INDICATORS and a.indicators == (I.BOUNDARY_DENIAL,)


def test_configuration_recomputed():
    c = fixture_threat()['current_configuration']; a = evaluate(current_configuration=replace(c,reported_sha256='b'*64))
    assert a.outcome is O.ADVISORY_INDICATORS and a.indicators == (I.CONFIGURATION_DRIFT,)


@pytest.mark.parametrize('field',['entries','session','boundary','current_configuration','policy'])
def test_missing(field):
    assert evaluate(**{field:None}).outcome is O.UNKNOWN


@pytest.mark.parametrize('field',['event_availability','policy_availability','session_availability','boundary_availability','configuration_availability'])
def test_unavailable(field):
    assert evaluate(**{field:Availability.UNAVAILABLE}).outcome is O.UNAVAILABLE


@pytest.mark.parametrize('field,value',[('expected_source_reference','other'),('expected_policy_revision',2),('expected_session_revision',2),('expected_boundary_revision',2),('expected_current_revision',3),('event_availability','AVAILABLE')])
def test_rejected(field,value):
    assert evaluate(**{field:value}).outcome is O.REJECTED


def test_digest_recomputed():
    o,e=entry(); assert evaluate(entries=((o,b'tampered'),)).outcome is O.REJECTED


def test_stale():
    assert evaluate(evaluated_at=T+timedelta(seconds=300)).outcome is O.UNKNOWN


def test_incomplete_cannot_be_positive():
    p=fixture_threat()['policy']; a=evaluate(policy=replace(p,rules=()), current_configuration=None)
    assert a.outcome is O.UNKNOWN and a.indicators==()


def test_result_invariants():
    with pytest.raises(ValueError): ThreatAssessment(O.NO_RECOGNIZED_INDICATORS,T,(I.POLICY_DENIAL,))
    with pytest.raises(ValueError): ThreatAssessment(O.ADVISORY_INDICATORS,T,())
    with pytest.raises(ValueError): ThreatAssessment(O.ADVISORY_INDICATORS,T,(I.SESSION_DENIAL,I.POLICY_DENIAL))
