from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer7_privileged_policy import fixture_policy, T
from backend.app.models.layer7_infrastructure_models import ConfigurationReference
from backend.app.core.layer7_account_references import Availability
from backend.app.core.layer7_configuration_integrity import ConfigurationOutcome as O, assess_configuration


def fixture_configuration():
    p = fixture_policy()
    scope = p['request'].account.scope
    baseline = ConfigurationReference(scope, 'config', 1, 'a'*64, T-timedelta(days=1))
    return dict(current=replace(baseline, revision=2, observed_at=T), baseline=baseline, scope=scope,
                configuration_id='config', expected_current_revision=2, expected_baseline_revision=1,
                inventory=p['assets'], expected_inventory_revision=p['expected_asset_revision'], evaluated_at=T)


def evaluate(**kw):
    args = fixture_configuration(); args.update(kw); return assess_configuration(**args)


def test_match_not_attestation():
    r = evaluate()
    assert r.outcome is O.MATCH_REPORTED and r.human_review_required and not r.operational_execution_authorized and not r.source_provenance_authenticated


def test_drift():
    assert evaluate(current=replace(fixture_configuration()['current'], reported_sha256='b'*64)).outcome is O.DRIFT_REPORTED


@pytest.mark.parametrize('field,value', [('configuration_id','other'),('expected_current_revision',3),('expected_baseline_revision',2),('expected_inventory_revision',2),('expected_current_revision',True),('availability','AVAILABLE')])
def test_invalid(field,value):
    assert evaluate(**{field:value}).outcome is O.REJECTED


@pytest.mark.parametrize('field', ['current','baseline','inventory'])
def test_missing(field):
    assert evaluate(**{field:None}).outcome is O.UNKNOWN


@pytest.mark.parametrize('age,outcome', [(-1,O.REJECTED),(299,O.MATCH_REPORTED),(300,O.UNKNOWN)])
def test_freshness(age,outcome):
    assert evaluate(evaluated_at=T+timedelta(seconds=age)).outcome is outcome


@pytest.mark.parametrize('value,outcome', [(Availability.UNKNOWN,O.UNKNOWN),(Availability.UNAVAILABLE,O.UNAVAILABLE)])
def test_availability(value,outcome):
    assert evaluate(availability=value).outcome is outcome


def test_same_revision_conflict():
    c=replace(fixture_configuration()['current'],revision=1,reported_sha256='b'*64)
    assert evaluate(current=c,expected_current_revision=1).outcome is O.REJECTED


def test_tampered_reference():
    c=fixture_configuration()['current']; object.__setattr__(c,'operational_execution_authorized',True)
    assert evaluate(current=c).outcome is O.REJECTED
