"""Permanent Layer 6 versioned inventory regression."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models.layer6_data_models import (
    DataAssetKey, DataAssetScope, DataAssetReference, ClassificationReference,
    DataCopyScope, StorageReference, DataLifecycle, DataClassification, DataState,
)
from backend.app.core.layer6_data_inventory import (
    DataInventory, InventoryResolution, InventoryOutcome as O,
    resolve_data_asset_reference, resolve_data_copy_reference, apply_inventory_transition,
    MAX_ASSETS, MAX_COPIES,
)

T = datetime(2026, 1, 1, tzinfo=timezone.utc)
N = T + timedelta(seconds=1)


def records(issuer='issuer-a', name='asset-a', version=1, lifecycle=DataLifecycle.ACTIVE,
            classification=DataClassification.CONFIDENTIAL, at=T, class_revision=1,
            copy_revision=1, storage_revision=1, state=DataState.AT_REST):
    scope = DataAssetScope(DataAssetKey(issuer, name), version)
    return (DataAssetReference(scope, lifecycle, at),
            ClassificationReference(scope, 'class-a', class_revision, classification, at),
            StorageReference(DataCopyScope(scope, 'copy-a', copy_revision), 'store-a', storage_revision, state, at))


def inv(*groups, revision=1, at=T):
    return DataInventory(revision, at, tuple(g[0] for g in groups), tuple(g[1] for g in groups),
                         tuple(g[2] for g in groups))


def asset_result(i, scope=None, cid='class-a', cr=1, rev=1, at=T):
    return resolve_data_asset_reference(i, scope or records()[0].scope, cid, cr, rev, at)


def copy_result(i, scope=None, cid='class-a', cr=1, sr=1, rev=1, at=T):
    return resolve_data_copy_reference(i, scope or records()[2].scope, cid, cr, sr, rev, at)


def transition(old, new, rev=1, at=N):
    return apply_inventory_transition(old, new, rev, at)


def test_canonical_order_and_detachment():
    a, b = records(), records(issuer='issuer-b')
    i = inv(b, a)
    assert i == inv(a, b)
    assert i.assets[0] is not a[0] and i.assets[0].scope is not a[0].scope
    assert i.classifications[0] is not a[1] and i.storage[0] is not a[2]
    assert i.reference_only and not i.data_access_granted


def test_empty_inventory():
    assert asset_result(inv()).outcome is O.UNKNOWN_ASSET


@pytest.mark.parametrize('field,limit,value', [('assets', MAX_ASSETS, records()[0]),
                                                ('classifications', MAX_ASSETS, records()[1]),
                                                ('storage', MAX_COPIES, records()[2])])
def test_capacity(field, limit, value):
    with pytest.raises(ValueError, match='capacity'):
        DataInventory(1, T, **{field: (value,) * (limit+1)})


@pytest.mark.parametrize('field', ['assets', 'classifications', 'storage'])
def test_duplicates(field):
    i = inv(records())
    with pytest.raises(ValueError, match='Duplicate'):
        replace(i, **{field: getattr(i, field)*2})


@pytest.mark.parametrize('field', ['assets', 'classifications', 'storage'])
def test_collection_types(field):
    with pytest.raises(TypeError):
        replace(inv(records()), **{field: []})


@pytest.mark.parametrize('field', ['assets', 'classifications', 'storage'])
def test_future_member(field):
    i = inv(records())
    with pytest.raises(ValueError, match='future member'):
        replace(i, **{field: (replace(getattr(i, field)[0], observed_at=N),)})


@pytest.mark.parametrize('field', ['classifications', 'assets'])
def test_missing_parent_or_classification(field):
    with pytest.raises(ValueError):
        replace(inv(records()), **{field: ()})


@pytest.mark.parametrize('field', ['classifications', 'storage'])
def test_scope_and_chronology(field):
    i = inv(records(), at=N)
    a, c, s = records(version=2)
    with pytest.raises(ValueError, match='scope'):
        replace(i, **{field: (c if field == 'classifications' else s,)})
    with pytest.raises(ValueError, match='chronology'):
        replace(i, assets=(replace(i.assets[0], observed_at=N),))


def test_orphan_copy():
    with pytest.raises(ValueError, match='Storage scope'):
        replace(inv(records()), storage=(records(name='other')[2],))


def test_asset_only_inventory():
    i = replace(inv(records()), storage=())
    assert asset_result(i).outcome is O.REFERENCE_FOUND
    assert copy_result(i).outcome is O.UNKNOWN_COPY


def test_same_asset_id_distinct_issuers():
    i = inv(records(), records(issuer='issuer-b'))
    assert len(i.assets) == 2
    assert asset_result(i, records(issuer='issuer-b')[0].scope).asset.scope.asset.issuer_reference == 'issuer-b'


@pytest.mark.parametrize('lifecycle,outcome', [(DataLifecycle.ACTIVE, O.REFERENCE_FOUND),
    (DataLifecycle.DISCOVERED, O.NOT_ACTIVE), (DataLifecycle.INACTIVE, O.NOT_ACTIVE),
    (DataLifecycle.RETIRED, O.NOT_ACTIVE), (DataLifecycle.UNKNOWN, O.LIFECYCLE_UNKNOWN)])
def test_lifecycle(lifecycle, outcome):
    r = copy_result(inv(records(lifecycle=lifecycle)))
    assert r.outcome is outcome and not r.operational_execution_authorized
    assert (r.asset is not None) == (outcome is O.REFERENCE_FOUND)


@pytest.mark.parametrize('classification', list(DataClassification))
def test_classification(classification):
    r = asset_result(inv(records(classification=classification)))
    assert r.outcome is (O.CLASSIFICATION_UNKNOWN if classification is DataClassification.UNKNOWN else O.REFERENCE_FOUND)
    assert not r.data_access_granted


@pytest.mark.parametrize('state', list(DataState))
def test_storage_state(state):
    r = copy_result(inv(records(state=state)))
    assert r.outcome is (O.STORAGE_STATE_UNKNOWN if state is DataState.UNKNOWN else O.REFERENCE_FOUND)


@pytest.mark.parametrize('delta,outcome', [(-1,O.FUTURE_REFERENCE),(0,O.REFERENCE_FOUND),
    (299,O.REFERENCE_FOUND),(300,O.STALE_REFERENCE),(301,O.STALE_REFERENCE)])
def test_freshness(delta, outcome):
    assert copy_result(inv(records()), at=T+timedelta(seconds=delta)).outcome is outcome


def test_snapshot_refresh_does_not_refresh_members():
    later = T+timedelta(seconds=300)
    assert asset_result(inv(records(), at=later), at=later).outcome is O.STALE_REFERENCE


@pytest.mark.parametrize('kwargs,outcome', [({'rev':2},O.REVISION_MISMATCH),({'cr':2},O.REVISION_MISMATCH),
    ({'cid':'other'},O.REVISION_MISMATCH),({'scope':records(version=2)[0].scope},O.REVISION_MISMATCH),
    ({'scope':records(issuer='other')[0].scope},O.UNKNOWN_ASSET)])
def test_asset_resolution(kwargs,outcome):
    assert asset_result(inv(records()), **kwargs).outcome is outcome


@pytest.mark.parametrize('kwargs,outcome', [({'sr':2},O.REVISION_MISMATCH),
    ({'scope':records(copy_revision=2)[2].scope},O.REVISION_MISMATCH),
    ({'scope':replace(records()[2].scope,copy_id='other')},O.UNKNOWN_COPY)])
def test_copy_resolution(kwargs,outcome):
    assert copy_result(inv(records()), **kwargs).outcome is outcome


@pytest.mark.parametrize('kwargs', [{'rev':True},{'cr':0},{'cid':'bad/path'},{'at':T.replace(tzinfo=None)}])
def test_invalid_lookup(kwargs):
    with pytest.raises((TypeError, ValueError)):
        asset_result(inv(records()), **kwargs)


def test_resolution_detachment_and_invalid_construction():
    i = inv(records())
    r = copy_result(i)
    assert r.asset is not i.assets[0] and r.storage is not i.storage[0]
    with pytest.raises(ValueError):
        InventoryResolution(O.UNKNOWN_ASSET, i.assets[0])
    with pytest.raises(ValueError):
        InventoryResolution(O.REFERENCE_FOUND, i.assets[0], records(classification=DataClassification.UNKNOWN)[1])


@pytest.mark.parametrize('target', ['inventory','member'])
def test_tampered_authority(target):
    i = inv(records())
    object.__setattr__(i if target=='inventory' else i.assets[0], 'operational_execution_authorized', True)
    with pytest.raises(ValueError, match='boundary'):
        asset_result(i)


def test_transition_new_discovered():
    new = inv(records(lifecycle=DataLifecycle.DISCOVERED,at=N),revision=2,at=N)
    assert transition(inv(),new)==new and transition(inv(),new) is not new


@pytest.mark.parametrize('lifecycle', [DataLifecycle.ACTIVE,DataLifecycle.INACTIVE,DataLifecycle.RETIRED,DataLifecycle.UNKNOWN])
def test_new_asset_lifecycle_rejected(lifecycle):
    with pytest.raises(ValueError):
        transition(inv(),inv(records(lifecycle=lifecycle,at=N),revision=2,at=N))


@pytest.mark.parametrize('field', ['version','class_revision','copy_revision','storage_revision'])
def test_new_reference_must_start_at_one(field):
    with pytest.raises(ValueError):
        transition(inv(),inv(records(lifecycle=DataLifecycle.DISCOVERED,at=N,**{field:2}),revision=2,at=N))


def test_version_lifecycle_transition():
    old=inv(records(lifecycle=DataLifecycle.DISCOVERED))
    new=inv(records(version=2,class_revision=2,copy_revision=2,storage_revision=2,at=N),revision=2,at=N)
    result=transition(old,new)
    assert copy_result(result,scope=new.storage[0].scope,cr=2,sr=2,rev=2,at=N).outcome is O.REFERENCE_FOUND
    assert asset_result(result,rev=2,at=N).outcome is O.REVISION_MISMATCH


@pytest.mark.parametrize('version,cr,copy,sr', [(3,2,2,2),(2,1,2,2),(2,2,1,2),(2,2,2,1),(1,2,2,2)])
def test_invalid_version_rebind(version,cr,copy,sr):
    old=inv(records(lifecycle=DataLifecycle.DISCOVERED))
    new=inv(records(version=version,class_revision=cr,copy_revision=copy,storage_revision=sr,at=N),revision=2,at=N)
    with pytest.raises(ValueError):
        transition(old,new)


@pytest.mark.parametrize('classification', [DataClassification.PUBLIC,DataClassification.RESTRICTED,DataClassification.UNKNOWN])
def test_classification_revision_transition(classification):
    old=inv(records())
    updated=replace(old.classifications[0],classification=classification,classification_revision=2,observed_at=N)
    new=replace(old,revision=2,observed_at=N,classifications=(updated,))
    assert transition(old,new)==new
    assert asset_result(new,rev=2,cr=1,at=N).outcome is O.REVISION_MISMATCH


@pytest.mark.parametrize('changes', [{'classification':DataClassification.PUBLIC},
    {'classification':DataClassification.PUBLIC,'classification_revision':3},
    {'classification_id':'other','classification_revision':2}, {'classification_revision':2}])
def test_invalid_classification_transition(changes):
    old=inv(records()); updated=replace(old.classifications[0],observed_at=N,**changes)
    with pytest.raises(ValueError):
        transition(old,replace(old,revision=2,observed_at=N,classifications=(updated,)))


def test_storage_revision_transition():
    old=inv(records()); updated=replace(old.storage[0],state=DataState.IN_TRANSIT,storage_revision=2,observed_at=N)
    new=replace(old,revision=2,observed_at=N,storage=(updated,))
    assert transition(old,new)==new
    assert copy_result(new,rev=2,sr=1,at=N).outcome is O.REVISION_MISMATCH


@pytest.mark.parametrize('changes', [{'state':DataState.IN_TRANSIT},{'storage_reference':'other'},
    {'storage_revision':3,'state':DataState.IN_USE}])
def test_invalid_storage_transition(changes):
    old=inv(records()); updated=replace(old.storage[0],observed_at=N,**changes)
    with pytest.raises(ValueError):
        transition(old,replace(old,revision=2,observed_at=N,storage=(updated,)))


@pytest.mark.parametrize('field', ['assets','storage'])
def test_identity_removal_rejected(field):
    old=inv(records()); new=inv(revision=2,at=N) if field=='assets' else replace(old,revision=2,observed_at=N,storage=())
    with pytest.raises(ValueError,match='disappear'):
        transition(old,new)


def test_retired_terminal():
    old=inv(records(lifecycle=DataLifecycle.RETIRED))
    new=inv(records(version=2,class_revision=2,copy_revision=2,storage_revision=2,at=N),revision=2,at=N)
    with pytest.raises(ValueError):
        transition(old,new)


def test_retired_classification_cannot_change():
    old=inv(records(lifecycle=DataLifecycle.RETIRED)); c=replace(old.classifications[0],classification=DataClassification.PUBLIC,classification_revision=2,observed_at=N)
    with pytest.raises(ValueError):
        transition(old,replace(old,revision=2,observed_at=N,classifications=(c,)))


def test_retired_storage_cannot_change():
    old=inv(records(lifecycle=DataLifecycle.RETIRED)); s=replace(old.storage[0],state=DataState.IN_USE,storage_revision=2,observed_at=N)
    with pytest.raises(ValueError):
        transition(old,replace(old,revision=2,observed_at=N,storage=(s,)))


def test_retire_and_rebind():
    old=inv(records())
    new=inv(records(version=2,lifecycle=DataLifecycle.RETIRED,class_revision=2,copy_revision=2,storage_revision=2,at=N),revision=2,at=N)
    assert transition(old,new)==new
    assert copy_result(new,scope=new.storage[0].scope,cr=2,sr=2,rev=2,at=N).outcome is O.NOT_ACTIVE


@pytest.mark.parametrize('rev,at,expected', [(3,N,1),(2,T,1),(2,N,2),(2,N,1)])
def test_empty_or_bad_transition(rev,at,expected):
    old=inv(records())
    with pytest.raises(ValueError):
        transition(old,replace(old,revision=rev,observed_at=at),rev=expected)


def test_timestamp_only_refresh_preserves_revisions():
    old=inv(records()); new=inv(records(at=N),revision=2,at=N)
    assert transition(old,new)==new
    assert copy_result(new,rev=2,at=N).outcome is O.REFERENCE_FOUND


def test_stale_transition():
    old=inv(records()); new=inv(records(at=N),revision=2,at=N)
    with pytest.raises(ValueError):
        transition(old,new,at=N+timedelta(seconds=300))
