from datetime import datetime, timedelta, timezone
from dataclasses import replace
import pytest
from backend.app.models.layer8_critical_asset_models import (
    AssetKey, AssetScope, CriticalAsset, AssetKind, Criticality, Lifecycle,
)
from backend.app.core.layer8_critical_asset_inventory import (
    CriticalAssetInventory, InventoryResolution, InventoryState,
)

NOW = datetime(2026,1,1,tzinfo=timezone.utc)
KEY = AssetKey('issuer','asset')


def asset(rev=1, age=0, **changes):
    values = dict(scope=AssetScope(KEY,rev), kind=AssetKind.ESSENTIAL_SERVICE,
        criticality=Criticality.CRITICAL, lifecycle=Lifecycle.ACTIVE,
        observed_at=NOW-timedelta(seconds=age))
    values.update(changes)
    return CriticalAsset(**values)


def resolve(*items):
    return CriticalAssetInventory(items).resolve(KEY,NOW)


@pytest.mark.parametrize('age,state', [(0,InventoryState.CURRENT),(300,InventoryState.CURRENT),
    (301,InventoryState.STALE),(-1,InventoryState.FUTURE)])
def test_inventory_freshness(age,state):
    result=resolve(asset(age=age))
    assert result.state is state
    assert (result.asset is not None) is (state is InventoryState.CURRENT)
    assert result.reference_only and not result.operational_execution_authorized


@pytest.mark.parametrize('lifecycle,state', [(Lifecycle.ACTIVE,InventoryState.CURRENT),
    (Lifecycle.DISCOVERED,InventoryState.INACTIVE),(Lifecycle.INACTIVE,InventoryState.INACTIVE),
    (Lifecycle.RETIRED,InventoryState.INACTIVE),(Lifecycle.UNKNOWN,InventoryState.UNKNOWN)])
def test_lifecycle(lifecycle,state):
    assert resolve(asset(lifecycle=lifecycle)).state is state


def test_missing_and_issuer_mismatch():
    assert resolve().state is InventoryState.UNKNOWN
    assert resolve(asset(scope=AssetScope(AssetKey('other','asset'),1))).state is InventoryState.UNKNOWN


def test_highest_revision_wins_regardless_of_order():
    first=asset(1,10); latest=asset(2,0)
    for entries in ((first,latest),(latest,first)):
        result=resolve(*entries)
        assert result.state is InventoryState.CURRENT and result.asset == latest
        assert result.asset is not latest


def test_stale_or_future_revision_never_falls_back():
    assert resolve(asset(1,301),asset(2,301)).state is InventoryState.STALE
    assert resolve(asset(1),asset(2,-1)).state is InventoryState.FUTURE


def test_duplicate_identical_reports():
    assert resolve(asset(),asset()).state is InventoryState.CURRENT


def test_conflicting_same_revision():
    assert resolve(asset(),asset(kind=AssetKind.TRUST_ANCHOR)).state is InventoryState.CONFLICT


def test_timestamp_regression():
    assert resolve(asset(1,0),asset(2,10)).state is InventoryState.CONFLICT


def test_retired_identity_not_reactivated():
    assert resolve(asset(1,10,lifecycle=Lifecycle.RETIRED),asset(2)).state is InventoryState.CONFLICT


@pytest.mark.parametrize('changes', [dict(kind=AssetKind.UNKNOWN),dict(criticality=Criticality.UNKNOWN)])
def test_unknown_metadata(changes):
    assert resolve(asset(**changes)).state is InventoryState.UNKNOWN


@pytest.mark.parametrize('items', [[], ('asset',), (None,), (asset(),)*1025])
def test_invalid_inventory(items):
    with pytest.raises(ValueError):
        CriticalAssetInventory(items)


def test_tampered_input_rejected():
    item=asset(); object.__setattr__(item,'operational_execution_authorized',True)
    with pytest.raises(ValueError):
        CriticalAssetInventory((item,))


def test_resolution_contract():
    with pytest.raises(ValueError):
        InventoryResolution(InventoryState.UNKNOWN,asset())
    with pytest.raises(ValueError):
        InventoryResolution(InventoryState.CURRENT)
