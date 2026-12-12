from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer8_critical_asset_inventory import NOW, asset
from backend.app.models.layer8_critical_asset_models import RecoveryObjective, AssetScope, AssetKey
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory
from backend.app.core.layer8_continuity import ContinuityEstimate, ContinuityState, assess_continuity


def fixture():
    a = asset()
    return dict(inventory=CriticalAssetInventory((a,)), scope=a.scope,
                objective=RecoveryObjective(a.scope, 60, 120, NOW-timedelta(seconds=10)),
                estimate=ContinuityEstimate(a.scope, 'plan', 1, 60, 120, NOW),
                expected_plan_reference='plan', expected_plan_revision=1, boundaries=(), now=NOW)


@pytest.mark.parametrize('outage,loss,state', [(0,0,ContinuityState.REPORTED_WITHIN_OBJECTIVES),
    (60,120,ContinuityState.REPORTED_WITHIN_OBJECTIVES),(61,120,ContinuityState.REPORTED_EXCEEDS_OBJECTIVES),
    (60,121,ContinuityState.REPORTED_EXCEEDS_OBJECTIVES),(61,121,ContinuityState.REPORTED_EXCEEDS_OBJECTIVES)])
def test_objective_limits(outage,loss,state):
    f=fixture(); f['estimate']=replace(f['estimate'],estimated_outage_seconds=outage,estimated_data_loss_seconds=loss)
    result=assess_continuity(**f); assert result.state is state
    assert result.reference_only and result.human_review_required and not result.recovery_executed
    assert not result.operational_execution_authorized and not result.source_provenance_authenticated


@pytest.mark.parametrize('field,value', [('estimated_outage_seconds',True),('estimated_data_loss_seconds',-1),
    ('estimated_outage_seconds',31536001),('plan_revision',0),('plan_reference','bad plan')])
def test_invalid_estimate(field,value):
    with pytest.raises(ValueError): replace(fixture()['estimate'],**{field:value})


@pytest.mark.parametrize('name,value,state', [('objective',None,ContinuityState.UNKNOWN),
    ('estimate',None,ContinuityState.UNKNOWN),('expected_plan_reference','other',ContinuityState.REJECTED),
    ('expected_plan_revision',2,ContinuityState.REJECTED),('expected_plan_revision',True,ContinuityState.REJECTED),
    ('inventory',CriticalAssetInventory(()),ContinuityState.UNKNOWN),('boundaries',[],ContinuityState.REJECTED)])
def test_input_state(name,value,state):
    f=fixture(); f[name]=value; assert assess_continuity(**f).state is state


@pytest.mark.parametrize('age,state', [(300,ContinuityState.REPORTED_WITHIN_OBJECTIVES),
    (301,ContinuityState.UNKNOWN),(-1,ContinuityState.REJECTED)])
def test_objective_freshness(age,state):
    f=fixture(); f['objective']=replace(f['objective'],observed_at=NOW-timedelta(seconds=age))
    assert assess_continuity(**f).state is state


def test_wrong_scope():
    f=fixture(); f['estimate']=replace(f['estimate'],scope=AssetScope(f['scope'].asset,2))
    assert assess_continuity(**f).state is ContinuityState.REJECTED


def test_unknown_dependency():
    f=fixture(); a=asset(dependency_references=(AssetKey('issuer','missing'),))
    f['inventory']=CriticalAssetInventory((a,)); assert assess_continuity(**f).state is ContinuityState.UNKNOWN


def test_tampered_boundary():
    f=fixture(); object.__setattr__(f['estimate'],'operational_execution_authorized',True)
    assert assess_continuity(**f).state is ContinuityState.REJECTED
