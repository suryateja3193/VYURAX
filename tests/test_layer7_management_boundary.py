from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer7_privileged_policy import fixture_policy, T
from backend.app.core.layer7_account_references import Availability
from backend.app.core.layer7_management_boundary import BoundaryOutcome as O, assess_management_boundary


def fixture_boundary():
    p=fixture_policy(); r=p['request']; b=r.boundary
    return dict(request=r,boundary=b,expected_boundary_id=b.boundary_id,expected_boundary_revision=b.revision,
                contexts=p['contexts'],inventory=p['assets'],expected_inventory_revision=p['expected_asset_revision'],evaluated_at=T)


def evaluate(**kw):
    args=fixture_boundary(); args.update(kw); return assess_management_boundary(**args)


def test_independent_review():
    r=evaluate(); assert r.outcome is O.REVIEWABLE_REFERENCE and not r.privileged_access_granted and not r.operational_execution_authorized


@pytest.mark.parametrize('field,value',[('expected_boundary_id','other'),('expected_boundary_revision',2),('expected_boundary_revision',True),('expected_inventory_revision',2),('availability','AVAILABLE'),('contexts',[])])
def test_invalid(field,value):
    assert evaluate(**{field:value}).outcome is O.REJECTED


@pytest.mark.parametrize('field',['boundary','contexts','inventory'])
def test_missing(field):
    assert evaluate(**{field:None}).outcome is O.UNKNOWN


@pytest.mark.parametrize('age,outcome',[(-1,O.REJECTED),(299,O.REVIEWABLE_REFERENCE),(300,O.UNKNOWN)])
def test_freshness(age,outcome):
    assert evaluate(evaluated_at=T+timedelta(seconds=age)).outcome is outcome


@pytest.mark.parametrize('value,outcome',[(Availability.UNKNOWN,O.UNKNOWN),(Availability.UNAVAILABLE,O.UNAVAILABLE)])
def test_availability(value,outcome):
    assert evaluate(availability=value).outcome is outcome


def test_conflicting_contexts():
    c=fixture_boundary()['contexts']; assert evaluate(contexts=(c[0],c[0])).outcome is O.REJECTED
    assert evaluate(contexts=c[:-1]).outcome is O.UNKNOWN
    assert evaluate(contexts=(replace(c[0],matched_reported=False),)+c[1:]).outcome is O.DENIED_REFERENCE


def test_boundary_mismatch():
    b=fixture_boundary()['boundary']; assert evaluate(boundary=replace(b,boundary_id='other')).outcome is O.REJECTED


def test_tampering():
    b=fixture_boundary()['boundary']; object.__setattr__(b,'privileged_access_granted',True)
    assert evaluate(boundary=b).outcome is O.REJECTED
