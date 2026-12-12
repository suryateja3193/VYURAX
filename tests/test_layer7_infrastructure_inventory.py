from dataclasses import replace
from datetime import datetime, timedelta, timezone
import pytest
from backend.app.models.layer7_infrastructure_models import (
    AssetKey, AssetScope, InfrastructureAsset, AssetKind, Criticality, Lifecycle,
)
from backend.app.core.layer7_infrastructure_inventory import (
    InfrastructureInventory, InventoryResolution, InventoryOutcome as O,
    resolve_infrastructure_asset, apply_inventory_transition, MAX_ASSETS,
)

T = datetime(2026, 1, 1, tzinfo=timezone.utc)
N = T + timedelta(seconds=1)


def asset(issuer='issuer-a', name='asset-a', rev=1, lifecycle=Lifecycle.ACTIVE, at=T):
    return InfrastructureAsset(AssetScope(AssetKey(issuer,name),rev),AssetKind.MANAGEMENT_PLANE,Criticality.CRITICAL,lifecycle,at)


def inv(*assets, rev=1, at=T):
    return InfrastructureInventory(rev,at,assets)


def test_issuer_scoped_and_sorted():
    a,b = asset(),asset(issuer='issuer-b')
    inventory = inv(b,a)
    assert inventory.assets == (a,b) and inventory.assets[0] is not a
    assert resolve_infrastructure_asset(inventory,b.scope,1,T).asset == b


@pytest.mark.parametrize('items', [[], [asset()], (None,), (asset(),asset()), (asset(),asset(rev=2))])
def test_invalid_collection(items):
    with pytest.raises(ValueError):
        InfrastructureInventory(1,T,items)


def test_capacity_bound():
    with pytest.raises(ValueError):
        InfrastructureInventory(1,T,(asset(),)*(MAX_ASSETS+1))


def test_future_observation_rejected():
    with pytest.raises(ValueError):
        inv(asset(at=N))


@pytest.mark.parametrize('age,expected', [(0,O.REFERENCE_FOUND),(299,O.REFERENCE_FOUND),(300,O.STALE_REFERENCE),(301,O.STALE_REFERENCE),(-1,O.FUTURE_REFERENCE)])
def test_freshness(age,expected):
    a = asset()
    result = resolve_infrastructure_asset(inv(a),a.scope,1,T+timedelta(seconds=age))
    assert result.outcome is expected
    assert (result.asset is not None) == (expected is O.REFERENCE_FOUND)
    assert not result.privileged_access_granted and not result.operational_execution_authorized


def test_stale_asset_in_fresh_snapshot():
    a = asset()
    now = T+timedelta(seconds=300)
    assert resolve_infrastructure_asset(inv(a,at=now),a.scope,1,now).outcome is O.STALE_REFERENCE


@pytest.mark.parametrize('state', list(Lifecycle))
def test_lifecycle_resolution(state):
    a=asset(lifecycle=state)
    expected=O.REFERENCE_FOUND if state is Lifecycle.ACTIVE else O.LIFECYCLE_UNKNOWN if state is Lifecycle.UNKNOWN else O.NOT_ACTIVE
    assert resolve_infrastructure_asset(inv(a),a.scope,1,T).outcome is expected


@pytest.mark.parametrize('field,value', [('kind',AssetKind.UNKNOWN),('criticality',Criticality.UNKNOWN)])
def test_unknown_classification(field,value):
    a=replace(asset(),**{field:value})
    assert resolve_infrastructure_asset(inv(a),a.scope,1,T).outcome is O.CLASSIFICATION_UNKNOWN


def test_missing_and_revision_mismatch():
    a=asset()
    assert resolve_infrastructure_asset(inv(),a.scope,1,T).outcome is O.UNKNOWN_ASSET
    assert resolve_infrastructure_asset(inv(a),replace(a.scope,revision=2),1,T).outcome is O.REVISION_MISMATCH
    assert resolve_infrastructure_asset(inv(a),a.scope,2,T).outcome is O.REVISION_MISMATCH


@pytest.mark.parametrize('state',list(Lifecycle))
@pytest.mark.parametrize('target',list(Lifecycle))
def test_transition_matrix(state,target):
    old = inv(asset(lifecycle=state))
    new = inv(asset(rev=2,lifecycle=target,at=N),rev=2,at=N)
    allowed = (state is Lifecycle.RETIRED and target is Lifecycle.RETIRED) or (state is Lifecycle.DISCOVERED) or (state not in (Lifecycle.RETIRED,Lifecycle.DISCOVERED) and target is not Lifecycle.DISCOVERED)
    if allowed:
        result=apply_inventory_transition(old,new,N)
        assert result==new and result is not new
    else:
        with pytest.raises(ValueError):
            apply_inventory_transition(old,new,N)


@pytest.mark.parametrize('candidate', [inv(rev=2,at=N),inv(asset(rev=3,at=N),rev=2,at=N),inv(asset(at=N),rev=2,at=N),inv(asset(),rev=3,at=N),inv(asset(),rev=2,at=T+timedelta(seconds=2))])
def test_invalid_transition(candidate):
    with pytest.raises(ValueError):
        apply_inventory_transition(inv(asset()),candidate,N)


@pytest.mark.parametrize('state',list(Lifecycle))
def test_new_identity(state):
    new=inv(asset(lifecycle=state,at=N),rev=2,at=N)
    if state in (Lifecycle.DISCOVERED,Lifecycle.UNKNOWN):
        assert apply_inventory_transition(inv(),new,N)==new
    else:
        with pytest.raises(ValueError):
            apply_inventory_transition(inv(),new,N)


def test_retired_classification_immutable():
    a=asset(lifecycle=Lifecycle.RETIRED)
    changed=replace(a,scope=replace(a.scope,revision=2),criticality=Criticality.HIGH,observed_at=N)
    with pytest.raises(ValueError):
        apply_inventory_transition(inv(a),inv(changed,rev=2,at=N),N)


def test_same_asset_snapshot_refresh_does_not_refresh_asset():
    a=asset()
    now=T+timedelta(seconds=300)
    new=apply_inventory_transition(inv(a),inv(a,rev=2,at=now),now)
    assert resolve_infrastructure_asset(new,a.scope,2,now).outcome is O.STALE_REFERENCE


def test_reject_forged_resolution():
    with pytest.raises(ValueError):
        InventoryResolution(O.UNKNOWN_ASSET,asset())
    with pytest.raises(ValueError):
        InventoryResolution(O.REFERENCE_FOUND,asset(lifecycle=Lifecycle.RETIRED))


def test_tampering_rejected():
    a=asset()
    inventory=inv(a)
    object.__setattr__(inventory.assets[0],'reference_only',False)
    with pytest.raises(ValueError):
        resolve_infrastructure_asset(inventory,a.scope,1,T)
