from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models.layer4_endpoint_models import (
    AssetKey, AssetKind as K, AssetLifecycle as L, AssetReference,
    MAX_REVISION,
)
from backend.app.core.layer4_asset_inventory import (
    AssetInventory, AssetResolution, InventoryOutcome as O, MAX_ASSETS,
    apply_asset_reference, resolve_asset_reference,
)

NOW = datetime(2026, 12, 11, tzinfo=timezone.utc)
NEXT = NOW + timedelta(seconds=1)
KEY = AssetKey("issuer-1", "asset-1")


def asset(state=L.ACTIVE, rev=1, at=NOW, key=KEY, kind=K.PHYSICAL_ENDPOINT):
    return AssetReference(key, kind, state, rev, at)


def snapshot(*items, rev=1, at=NOW):
    return AssetInventory(rev, at, items)


def assert_boundary(value):
    assert value.reference_only is True
    assert value.human_review_required is True
    assert value.source_provenance_authenticated is False
    assert value.operational_evidence_authenticated is False
    assert value.operationally_authorized is False
    assert value.operational_execution_authorized is False
    assert value.live_endpoint_enforcement_verified is False


@pytest.mark.parametrize("kind", list(K))
@pytest.mark.parametrize("state", list(L))
def test_inventory_accepts_historical_references(kind, state):
    value = snapshot(asset(state, kind=kind))
    assert value.assets[0].kind is kind
    assert value.assets[0].lifecycle is state
    assert_boundary(value)


def test_inventory_sorting_and_issuer_scoping():
    a = asset(key=AssetKey("a", "same"))
    b = asset(key=AssetKey("b", "same"))
    assert snapshot(b, a).assets == (a, b)
    assert snapshot(a, b) == snapshot(b, a)
    assert resolve_asset_reference(snapshot(a, b), b.key, 1, NOW).asset == b


@pytest.mark.parametrize("revision", [None, True, 0, -1, 1.0, MAX_REVISION+1])
def test_invalid_snapshot_revision(revision):
    with pytest.raises(ValueError):
        snapshot(rev=revision)


@pytest.mark.parametrize("items", [[], {}, None, (None,), ("asset",)])
def test_invalid_inventory(items):
    with pytest.raises((ValueError, TypeError)):
        AssetInventory(1, NOW, items)


def test_duplicate_key_and_future_observation():
    with pytest.raises(ValueError, match="Duplicate"):
        snapshot(asset(), asset(L.INACTIVE))
    with pytest.raises(ValueError, match="follows"):
        snapshot(asset(at=NEXT))


def test_immutable_detached_snapshot():
    item = asset()
    value = snapshot(item)
    assert value.assets[0] is not item
    assert value.assets[0].key is not item.key
    with pytest.raises(FrozenInstanceError):
        value.revision = 3
    with pytest.raises(FrozenInstanceError):
        value.assets[0].revision = 4


@pytest.mark.parametrize("state", list(L))
def test_registration_only_discovered(state):
    before = snapshot()
    result = apply_asset_reference(before, asset(state, at=NEXT), 1, NEXT)
    assert result.outcome is (O.REFERENCE_UPDATED if state is L.DISCOVERED else O.INVALID_TRANSITION)
    assert result.inventory.revision == (2 if state is L.DISCOVERED else 1)
    assert before.assets == ()
    assert_boundary(result)


ALLOWED = {
    L.DISCOVERED: {L.DISCOVERED, L.ACTIVE, L.INACTIVE, L.RETIRED, L.UNKNOWN},
    L.ACTIVE: {L.ACTIVE, L.INACTIVE, L.RETIRED, L.UNKNOWN},
    L.INACTIVE: {L.INACTIVE, L.ACTIVE, L.RETIRED, L.UNKNOWN},
    L.UNKNOWN: {L.UNKNOWN, L.DISCOVERED, L.RETIRED},
    L.RETIRED: set(),
}


@pytest.mark.parametrize("old", list(L))
@pytest.mark.parametrize("new", list(L))
def test_lifecycle_matrix(old, new):
    before = snapshot(asset(old))
    result = apply_asset_reference(before, asset(new, 2, NEXT), 1, NEXT)
    if new in ALLOWED[old]:
        assert result.outcome is O.REFERENCE_UPDATED
        assert result.inventory.revision == 2
        assert result.inventory.assets == (asset(new, 2, NEXT),)
    else:
        assert result.outcome is O.INVALID_TRANSITION
        assert result.inventory == before
    assert before.assets == (asset(old),)
    assert_boundary(result.inventory)


@pytest.mark.parametrize("revision", [1, 3, MAX_REVISION])
def test_asset_revision_requires_exact_increment(revision):
    before = snapshot(asset())
    result = apply_asset_reference(before, asset(rev=revision, at=NEXT), 1, NEXT)
    assert result.outcome is O.REVISION_MISMATCH and result.inventory == before


def test_inventory_revision_conflict_and_new_asset_revision():
    before = snapshot()
    assert apply_asset_reference(before, asset(L.DISCOVERED), 2, NOW).outcome is O.REVISION_MISMATCH
    assert apply_asset_reference(before, asset(L.DISCOVERED, 2), 1, NOW).outcome is O.REVISION_MISMATCH


@pytest.mark.parametrize("offset,expected", [(-300, O.STALE_REFERENCE), (-301, O.STALE_REFERENCE),
                                               (1, O.FUTURE_REFERENCE), (-299, O.REFERENCE_UPDATED),
                                               (0, O.REFERENCE_UPDATED)])
def test_update_freshness(offset, expected):
    before = snapshot()
    item = asset(L.DISCOVERED, at=NOW+timedelta(seconds=offset))
    assert apply_asset_reference(before, item, 1, NOW).outcome is expected


def test_kind_and_time_regression():
    before = snapshot(asset())
    assert apply_asset_reference(before, asset(rev=2, at=NEXT, kind=K.CONTAINER), 1, NEXT).outcome is O.KIND_MISMATCH
    assert apply_asset_reference(before, asset(rev=2), 1, NEXT).outcome is O.TIME_REGRESSION
    assert apply_asset_reference(before, asset(rev=2, at=NEXT), 1, NOW-timedelta(seconds=1)).outcome is O.TIME_REGRESSION


def test_revision_exhaustion():
    assert apply_asset_reference(snapshot(rev=MAX_REVISION), asset(L.DISCOVERED), MAX_REVISION, NOW).outcome is O.REVISION_EXHAUSTED
    assert apply_asset_reference(snapshot(asset(rev=MAX_REVISION)), asset(rev=1, at=NEXT), 1, NEXT).outcome is O.REVISION_EXHAUSTED


def test_capacity():
    items = tuple(asset(key=AssetKey("issuer", f"asset-{i}")) for i in range(MAX_ASSETS))
    before = snapshot(*items)
    assert apply_asset_reference(before, asset(L.DISCOVERED), 1, NOW).outcome is O.CAPACITY_EXHAUSTED
    with pytest.raises(ValueError):
        snapshot(*items, asset())


@pytest.mark.parametrize("state", list(L))
def test_resolution_state(state):
    item = asset(state)
    result = resolve_asset_reference(snapshot(item), KEY, 1, NOW)
    assert result.outcome is (O.REFERENCE_FOUND if state is L.ACTIVE else O.NOT_ACTIVE)
    assert result.asset == item
    assert_boundary(result)


@pytest.mark.parametrize("seconds,expected", [(299, O.REFERENCE_FOUND), (300, O.STALE_REFERENCE),
                                              (301, O.STALE_REFERENCE), (-1, O.FUTURE_REFERENCE)])
def test_resolution_freshness(seconds, expected):
    result = resolve_asset_reference(snapshot(asset()), KEY, 1, NOW+timedelta(seconds=seconds))
    assert result.outcome is expected
    assert (result.asset is not None) == (expected is O.REFERENCE_FOUND)


def test_resolution_missing_and_mismatched():
    before = snapshot(asset())
    assert resolve_asset_reference(before, AssetKey("other", KEY.asset_id), 1, NOW).outcome is O.UNKNOWN_ASSET
    assert resolve_asset_reference(before, KEY, 2, NOW).outcome is O.REVISION_MISMATCH


@pytest.mark.parametrize("field,value", [("reference_only", False), ("human_review_required", False),
    ("source_provenance_authenticated", True), ("operational_evidence_authenticated", True),
    ("operationally_authorized", True), ("operational_execution_authorized", True),
    ("live_endpoint_enforcement_verified", True)])
def test_tampered_boundary_rejected(field, value):
    item = asset()
    object.__setattr__(item, field, value)
    with pytest.raises(ValueError, match="boundary"):
        snapshot(item)
    before = snapshot(asset())
    object.__setattr__(before, field, value)
    with pytest.raises(ValueError, match="boundary"):
        resolve_asset_reference(before, KEY, 1, NOW)


@pytest.mark.parametrize("revision", [True, 0, -1, "1", None])
def test_invalid_expected_revisions(revision):
    before = snapshot(asset())
    with pytest.raises(ValueError):
        apply_asset_reference(before, asset(rev=2, at=NEXT), revision, NEXT)
    with pytest.raises(ValueError):
        resolve_asset_reference(before, KEY, revision, NOW)


def test_timezone_and_naive_rejection():
    offset = timezone(timedelta(hours=5, minutes=30))
    assert snapshot(at=NOW.astimezone(offset)).observed_at == NOW
    with pytest.raises(ValueError):
        snapshot(at=NOW.replace(tzinfo=None))
    with pytest.raises(ValueError):
        resolve_asset_reference(snapshot(asset()), KEY, 1, NOW.replace(tzinfo=None))


def test_detached_parallel_evaluation():
    before = snapshot(asset(L.DISCOVERED))
    proposed = asset(L.ACTIVE, 2, NEXT)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: apply_asset_reference(before, proposed, 1, NEXT), range(16)))
    assert all(item == results[0] for item in results)
    assert results[0].outcome is O.REFERENCE_UPDATED
    assert before.revision == 1 and before.assets[0].lifecycle is L.DISCOVERED
