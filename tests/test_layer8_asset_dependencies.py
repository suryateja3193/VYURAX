from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer8_critical_asset_inventory import NOW, asset
from backend.app.models.layer8_critical_asset_models import AssetKey, AssetScope, Lifecycle
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory
from backend.app.core.layer8_asset_dependencies import (
    BoundaryReference, BoundaryDisposition, DependencyState, assess_asset_dependencies, MAX_NODES,
)


def node(name, deps=(), rev=1, age=0):
    return asset(scope=AssetScope(AssetKey('issuer',name),rev),age=age,
                 dependency_references=tuple(AssetKey('issuer',x) for x in deps))


def edge(a,b,disp=BoundaryDisposition.SAME_DECLARED_BOUNDARY,**kw):
    values=dict(source=a.scope,target=b.scope,source_boundary='zone',target_boundary='zone',disposition=disp,observed_at=NOW)
    values.update(kw)
    return BoundaryReference(**values)


def assess(nodes,refs,root=None):
    return assess_asset_dependencies(CriticalAssetInventory(tuple(nodes)),root or nodes[0].scope,refs,NOW)


@pytest.mark.parametrize('disp,state', [(BoundaryDisposition.SAME_DECLARED_BOUNDARY,DependencyState.REFERENCE_CONSISTENT),
    (BoundaryDisposition.REVIEWED_CROSS_BOUNDARY,DependencyState.REFERENCE_CONSISTENT),
    (BoundaryDisposition.DENIED,DependencyState.DENIED),(BoundaryDisposition.UNKNOWN,DependencyState.UNKNOWN)])
def test_boundary_disposition(disp,state):
    a,b=node('a',('b',)),node('b')
    ref=edge(a,b,disp,target_boundary='other' if disp is BoundaryDisposition.REVIEWED_CROSS_BOUNDARY else 'zone')
    result=assess((a,b),(ref,)); assert result.state is state
    assert result.reference_only and not result.live_asset_protection_verified and not result.source_provenance_authenticated


@pytest.mark.parametrize('age,state', [(300,DependencyState.REFERENCE_CONSISTENT),(301,DependencyState.UNKNOWN),(-1,DependencyState.REJECTED)])
def test_boundary_freshness(age,state):
    a,b=node('a',('b',)),node('b')
    assert assess((a,b),(edge(a,b,observed_at=NOW-timedelta(seconds=age)),)).state is state


def test_missing_target():
    a=node('a',('b',)); assert assess((a,),()).state is DependencyState.UNKNOWN


def test_missing_boundary():
    a,b=node('a',('b',)),node('b'); assert assess((a,b),()).state is DependencyState.UNKNOWN


def test_stale_target():
    a,b=node('a',('b',)),node('b',age=301); assert assess((a,b),(edge(a,b),)).state is DependencyState.UNKNOWN


def test_duplicate_edges():
    a,b=node('a',('b',)),node('b'); e=edge(a,b)
    assert assess((a,b),(e,e)).state is DependencyState.REFERENCE_CONSISTENT


def test_conflicting_edges():
    a,b=node('a',('b',)),node('b'); e=edge(a,b)
    assert assess((a,b),(e,replace(e,disposition=BoundaryDisposition.DENIED))).state is DependencyState.REJECTED


def test_cycle():
    a,b=node('a',('b',)),node('b',('a',))
    assert assess((a,b),(edge(a,b),edge(b,a))).state is DependencyState.CYCLE


def test_diamond_not_cycle():
    a,b,c,d=node('a',('b','c')),node('b',('d',)),node('c',('d',)),node('d')
    assert assess((a,b,c,d),(edge(a,b),edge(a,c),edge(b,d),edge(c,d))).state is DependencyState.REFERENCE_CONSISTENT


def test_transitive_missing():
    a,b=node('a',('b',)),node('b',('c',))
    assert assess((a,b),(edge(a,b),)).state is DependencyState.UNKNOWN


def test_scope_revision_mismatch():
    a,b=node('a',('b',)),node('b',rev=2)
    assert assess((a,b),(edge(a,node('b')),)).state is DependencyState.REJECTED


def test_inconsistent_boundary_declarations():
    a,b,c=node('a',('b',)),node('b',('c',)),node('c')
    assert assess((a,b,c),(edge(a,b),edge(b,c,source_boundary='other',target_boundary='other'))).state is DependencyState.REJECTED


def test_root_revision_mismatch():
    a=node('a',rev=2); assert assess((a,),(),node('a').scope).state is DependencyState.REJECTED


def test_no_dependencies():
    assert assess((node('a'),),()).state is DependencyState.REFERENCE_CONSISTENT


def test_graph_node_bound():
    nodes=tuple(node(str(i),(str(i+1),) if i<MAX_NODES else ()) for i in range(MAX_NODES+1))
    refs=tuple(edge(a,b) for a,b in zip(nodes,nodes[1:]))
    assert assess(nodes,refs).state is DependencyState.REJECTED


@pytest.mark.parametrize('refs',[[],(None,)])
def test_invalid_boundary_inventory(refs):
    assert assess((node('a'),),refs).state is DependencyState.REJECTED


def test_tampered_boundary():
    a,b=node('a',('b',)),node('b'); e=edge(a,b); object.__setattr__(e,'source_provenance_authenticated',True)
    assert assess((a,b),(e,)).state is DependencyState.REJECTED


@pytest.mark.parametrize('disp,label',[(BoundaryDisposition.SAME_DECLARED_BOUNDARY,'other'),(BoundaryDisposition.REVIEWED_CROSS_BOUNDARY,'zone')])
def test_inconsistent_disposition(disp,label):
    a,b=node('a',('b',)),node('b')
    with pytest.raises(ValueError):
        edge(a,b,disp,target_boundary=label)
