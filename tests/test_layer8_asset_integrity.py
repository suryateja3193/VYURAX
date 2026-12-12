from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer8_critical_asset_inventory import NOW, asset
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory
from backend.app.models.layer8_critical_asset_models import IntegrityReference, AssetScope, AssetKey
from backend.app.core.layer8_asset_integrity import ConfigurationReference, IntegrityState, assess_asset_integrity


def integrity_fixture(drift=False):
    item = asset(); old = 'a'*64; new = 'b'*64 if drift else old
    return dict(inventory=CriticalAssetInventory((item,)), scope=item.scope,
        integrity=IntegrityReference(item.scope, old, new, NOW),
        baseline=ConfigurationReference(item.scope, 'config', 1, old, NOW-timedelta(days=1)),
        current=ConfigurationReference(item.scope, 'config', 2, new, NOW),
        expected_configuration_reference='config', expected_baseline_revision=1,
        expected_current_revision=2, now=NOW)


@pytest.mark.parametrize('drift,state', [(False,IntegrityState.REPORTED_MATCH),(True,IntegrityState.REPORTED_DRIFT)])
def test_reported_integrity(drift,state):
    result=assess_asset_integrity(**integrity_fixture(drift))
    assert result.state is state and not result.live_asset_protection_verified
    assert not result.source_provenance_authenticated and result.human_review_required


@pytest.mark.parametrize('field,value,state', [
    ('integrity',None,IntegrityState.UNKNOWN),('baseline',None,IntegrityState.UNKNOWN),('current',None,IntegrityState.UNKNOWN),
    ('expected_configuration_reference','other',IntegrityState.REJECTED),('expected_baseline_revision',2,IntegrityState.REJECTED),
    ('expected_current_revision',1,IntegrityState.REJECTED),('expected_current_revision',True,IntegrityState.REJECTED),
    ('inventory',CriticalAssetInventory(()),IntegrityState.UNKNOWN),('scope',AssetScope(AssetKey('other','asset'),1),IntegrityState.REJECTED),
])
def test_integrity_bindings(field,value,state):
    kw=integrity_fixture(); kw[field]=value
    assert assess_asset_integrity(**kw).state is state


@pytest.mark.parametrize('age,state', [(300,IntegrityState.REPORTED_MATCH),(301,IntegrityState.UNKNOWN),(-1,IntegrityState.REJECTED)])
def test_integrity_freshness(age,state):
    kw=integrity_fixture(); t=NOW-timedelta(seconds=age)
    for field in ('current','integrity'): kw[field]=replace(kw[field],observed_at=t)
    assert assess_asset_integrity(**kw).state is state


@pytest.mark.parametrize('field,change', [('integrity',{'baseline_digest':'c'*64}),('integrity',{'observed_digest':'c'*64}),
    ('baseline',{'configuration_reference':'other'}),('current',{'configuration_reference':'other'}),
    ('integrity',{'observed_at':NOW-timedelta(seconds=1)}),('baseline',{'observed_at':NOW+timedelta(seconds=1)})])
def test_integrity_conflicts(field,change):
    kw=integrity_fixture(); kw[field]=replace(kw[field],**change)
    assert assess_asset_integrity(**kw).state is IntegrityState.REJECTED


def test_same_revision_drift_rejected():
    kw=integrity_fixture(True); kw['current']=replace(kw['current'],configuration_revision=1); kw['expected_current_revision']=1
    assert assess_asset_integrity(**kw).state is IntegrityState.REJECTED


def test_integrity_forged_reference_rejected():
    kw=integrity_fixture(); object.__setattr__(kw['integrity'],'source_provenance_authenticated',True)
    assert assess_asset_integrity(**kw).state is IntegrityState.REJECTED


@pytest.mark.parametrize('digest', ['A'*64,'a'*63,None])
def test_configuration_digest_validation(digest):
    with pytest.raises(ValueError):
        replace(integrity_fixture()['current'],digest=digest)
