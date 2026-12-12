from dataclasses import FrozenInstanceError, replace, fields
from datetime import datetime, timedelta, timezone

import pytest
from backend.app.models import layer5_application_models as M
from backend.app.core import layer5_application_inventory as I

NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)
T0 = NOW - timedelta(seconds=1)
L = M.ApplicationLifecycle
O = I.InventoryOutcome


def app(issuer='issuer-1', ident='app-1', rev=1, state=L.ACTIVE, at=T0):
    return M.ApplicationReference(M.ApplicationKey(issuer, ident), M.ApplicationKind.API_SERVICE, state, rev, at)


def dep(a=None, ident='deployment-1', rev=1, state=L.ACTIVE, at=None):
    a = a or app()
    return M.DeploymentReference(M.DeploymentScope(a.key,a.revision,ident,rev),state,'v1',at or a.observed_at)


def snapshot(a=None, d=None, rev=1, at=T0):
    a = a or app()
    return I.ApplicationInventory(rev,at,(a,), (d or dep(a),))


def test_resolution_and_detachment():
    a = app(); d = dep(a); s = snapshot(a,d)
    r = I.resolve_deployment_reference(s,d.scope,1,NOW)
    assert r.outcome is O.REFERENCE_FOUND and r.application == a and r.deployment == d
    assert r.application is not a and r.deployment is not d
    object.__setattr__(a.key,'application_id','changed')
    object.__setattr__(d.scope,'deployment_id','changed')
    assert r.application.key.application_id == 'app-1' and r.deployment.scope.deployment_id == 'deployment-1'
    assert I.resolve_application_reference(s,s.applications[0].key,1,1,NOW).outcome is O.REFERENCE_FOUND
    for f in fields(M.ReferenceBoundary):
        assert getattr(r,f.name) is f.default
    with pytest.raises(FrozenInstanceError):
        s.revision=2


@pytest.mark.parametrize('mode', ['duplicate-app','duplicate-dep','orphan','wrong-rev','future-app','future-dep','early-dep','inactive-parent','retired-parent','list-app','list-dep','wrong-type-app','wrong-type-dep','capacity-app','capacity-dep'])
def test_invalid_snapshot(mode,monkeypatch):
    a=app(); d=dep(a); aa=(a,); dd=(d,)
    if mode=='duplicate-app': aa=(a,a)
    if mode=='duplicate-dep': dd=(d,d)
    if mode=='orphan': aa=()
    if mode=='wrong-rev': dd=(replace(d,scope=replace(d.scope,application_revision=2)),)
    if mode=='future-app': aa=(replace(a,observed_at=NOW),)
    if mode=='future-dep': dd=(replace(d,observed_at=NOW),)
    if mode=='early-dep': dd=(replace(d,observed_at=T0-timedelta(seconds=1)),)
    if mode=='inactive-parent': aa=(replace(a,lifecycle=L.INACTIVE),)
    if mode=='retired-parent': aa=(replace(a,lifecycle=L.RETIRED),)
    if mode=='list-app': aa=list(aa)
    if mode=='list-dep': dd=list(dd)
    if mode=='wrong-type-app': aa=(d,)
    if mode=='wrong-type-dep': dd=(a,)
    if mode=='capacity-app': monkeypatch.setattr(I,'MAX_APPLICATIONS',0)
    if mode=='capacity-dep': monkeypatch.setattr(I,'MAX_DEPLOYMENTS',0)
    with pytest.raises((ValueError,TypeError)):
        I.ApplicationInventory(1,T0,aa,dd)


@pytest.mark.parametrize('flag', [f.name for f in fields(M.ReferenceBoundary)])
def test_forged_authority(flag):
    a=app(); object.__setattr__(a,flag,not getattr(a,flag))
    with pytest.raises(ValueError):
        I.ApplicationInventory(1,T0,(a,),())
    s=snapshot(); object.__setattr__(s,flag,not getattr(s,flag))
    with pytest.raises(ValueError):
        I.resolve_application_reference(s,app().key,1,1,NOW)


def test_sorted_issuer_scope():
    a,b=app('issuer-2'),app('issuer-1'); da,db=dep(a),dep(b)
    s=I.ApplicationInventory(1,T0,(a,b),(da,db))
    assert s.applications == (b,a) and s.deployments == (db,da)
    assert I.resolve_deployment_reference(s,da.scope,1,NOW).deployment == da


@pytest.mark.parametrize('mode,outcome', [('inventory-rev',O.REVISION_MISMATCH),('app-rev',O.REVISION_MISMATCH),('dep-rev',O.REVISION_MISMATCH),('unknown-app',O.UNKNOWN_APPLICATION),('unknown-dep',O.UNKNOWN_DEPLOYMENT),('future',O.FUTURE_REFERENCE),('stale-snapshot',O.STALE_REFERENCE),('stale-app',O.STALE_REFERENCE),('stale-both',O.STALE_REFERENCE),('inactive-app',O.NOT_ACTIVE),('unknown-app-state',O.LIFECYCLE_UNKNOWN),('inactive-dep',O.NOT_ACTIVE),('unknown-dep-state',O.LIFECYCLE_UNKNOWN)])
def test_resolution_rejection(mode,outcome):
    a=app(); d=dep(a); s=snapshot(a,d); scope=d.scope; rev=1; now=NOW
    if mode=='inventory-rev': rev=2
    if mode=='app-rev': scope=replace(scope,application_revision=2)
    if mode=='dep-rev': scope=replace(scope,deployment_revision=2)
    if mode=='unknown-app': scope=replace(scope,application=M.ApplicationKey('other','app-1'))
    if mode=='unknown-dep': scope=replace(scope,deployment_id='other')
    if mode=='future': now=T0-timedelta(seconds=1)
    if mode in ('stale-snapshot','stale-app','stale-both'):
        at=NOW-timedelta(seconds=300); a=app(at=at); d=dep(a,at=NOW if mode=='stale-app' else at)
        s=snapshot(a,d,at=at if mode=='stale-snapshot' else NOW)
    if mode in ('inactive-app','unknown-app-state'):
        a=app(state=L.INACTIVE if mode=='inactive-app' else L.UNKNOWN); d=dep(a,state=L.INACTIVE); s=snapshot(a,d)
    if mode in ('inactive-dep','unknown-dep-state'):
        d=dep(a,state=L.INACTIVE if mode=='inactive-dep' else L.UNKNOWN); s=snapshot(a,d)
    result=I.resolve_deployment_reference(s,scope,rev,now)
    assert result.outcome is outcome and result.application is None and result.deployment is None


def test_freshness_boundary():
    at=NOW-timedelta(seconds=299,microseconds=999999)
    a=app(at=at); s=snapshot(a,at=at)
    assert I.resolve_application_reference(s,a.key,1,1,NOW).outcome is O.REFERENCE_FOUND


@pytest.mark.parametrize('before,after,allowed', [(x,y,y in {L.DISCOVERED:(L.DISCOVERED,L.ACTIVE,L.INACTIVE,L.RETIRED,L.UNKNOWN),L.ACTIVE:(L.ACTIVE,L.INACTIVE,L.RETIRED,L.UNKNOWN),L.INACTIVE:(L.INACTIVE,L.ACTIVE,L.RETIRED,L.UNKNOWN),L.UNKNOWN:(L.UNKNOWN,L.DISCOVERED,L.RETIRED),L.RETIRED:()}[x]) for x in L for y in L])
def test_application_transition_matrix(before,after,allowed):
    a=app(state=before); b=replace(a,lifecycle=after,revision=2,observed_at=NOW)
    old=I.ApplicationInventory(1,T0,(a,)); new=I.ApplicationInventory(2,NOW,(b,))
    if allowed:
        got=I.apply_inventory_transition(old,new,1,NOW)
        assert got==new and got is not new and old.applications==(a,)
    else:
        with pytest.raises(ValueError): I.apply_inventory_transition(old,new,1,NOW)


def test_atomic_parent_and_deployment_update():
    a=app(); d=dep(a); old=snapshot(a,d)
    b=replace(a,revision=2,observed_at=NOW,lifecycle=L.INACTIVE)
    e=dep(b,rev=2,state=L.INACTIVE)
    new=snapshot(b,e,rev=2,at=NOW)
    assert I.apply_inventory_transition(old,new,1,NOW)==new
    assert old.deployments[0].scope.application_revision==1
    with pytest.raises(ValueError): snapshot(b,d,rev=2,at=NOW)


@pytest.mark.parametrize('mode', ['wrong-expected','same-revision','jump-revision','time-regression','future','stale','remove-app','remove-dep','new-active','new-rev','kind-change','member-jump','member-time','no-change','max-rev','deployment-revival','retired-release-change','retired-no-rebind','dep-new-active','dep-new-rev'])
def test_invalid_transition(mode):
    a=app(); d=dep(a); old=snapshot(a,d); b=replace(a,revision=2,observed_at=NOW); e=dep(b,rev=2)
    aa=(b,); dd=(e,); rev=2; at=NOW; expected=1; now=NOW
    if mode=='wrong-expected': expected=2
    if mode=='same-revision': rev=1
    if mode=='jump-revision': rev=3
    if mode=='time-regression': aa=(a,); dd=(d,); at=T0
    if mode=='future': now=T0
    if mode=='stale': now=NOW+timedelta(seconds=300)
    if mode=='remove-app': aa=(); dd=()
    if mode=='remove-dep': dd=()
    if mode=='new-active': aa+=(app(ident='app-2',at=NOW),)
    if mode=='new-rev': aa+=(app(ident='app-2',rev=2,state=L.DISCOVERED,at=NOW),)
    if mode=='kind-change': aa=(replace(b,kind=M.ApplicationKind.WORKER),)
    if mode=='member-jump': aa=(replace(b,revision=3),); dd=(dep(aa[0],rev=2),)
    if mode=='member-time': aa=(replace(b,observed_at=T0),)
    if mode=='no-change': aa=(a,); dd=(d,)
    if mode=='max-rev': old=replace(old,revision=M.MAX_REVISION); expected=M.MAX_REVISION
    if mode.startswith('retired-') or mode=='deployment-revival':
        old=snapshot(a,replace(d,lifecycle=L.RETIRED))
        if mode=='retired-release-change': dd=(replace(e,lifecycle=L.RETIRED,release_version='v2'),)
        if mode=='retired-no-rebind': aa=(a,); dd=(dep(a,rev=2,state=L.RETIRED,at=NOW),)
    if mode=='dep-new-active': dd+=(dep(b,ident='new'),)
    if mode=='dep-new-rev': dd+=(dep(b,ident='new',rev=2,state=L.DISCOVERED),)
    new=I.ApplicationInventory(rev,at,aa,dd)
    with pytest.raises(ValueError): I.apply_inventory_transition(old,new,expected,now)


def test_new_discovered_and_retired_rebinding():
    a=app(); d=dep(a,state=L.RETIRED); old=snapshot(a,d)
    b=replace(a,revision=2,observed_at=NOW); e=dep(b,rev=2,state=L.RETIRED)
    c=app(ident='app-2',state=L.DISCOVERED,at=NOW)
    new=I.ApplicationInventory(2,NOW,(b,c),(e,dep(c,state=L.DISCOVERED)))
    assert I.apply_inventory_transition(old,new,1,NOW)==new


@pytest.mark.parametrize('bad',[True,0,-1,1.0,'1',None,M.MAX_REVISION+1])
def test_revision_types(bad):
    with pytest.raises(ValueError): I.ApplicationInventory(bad,T0)
    with pytest.raises(ValueError): I.resolve_application_reference(snapshot(),app().key,1,bad,NOW)


def test_resolution_constructor_rejects_invalid_outcome_data():
    with pytest.raises(ValueError): I.InventoryResolution(O.UNKNOWN_APPLICATION,app())
    with pytest.raises(ValueError): I.InventoryResolution(O.REFERENCE_FOUND,app(state=L.UNKNOWN))
    with pytest.raises(ValueError): I.InventoryResolution(O.REFERENCE_FOUND,app(),dep(app(ident='other')))


@pytest.mark.parametrize('before,after,allowed', [(x,y,y in {L.DISCOVERED:(L.DISCOVERED,L.ACTIVE,L.INACTIVE,L.RETIRED,L.UNKNOWN),L.ACTIVE:(L.ACTIVE,L.INACTIVE,L.RETIRED,L.UNKNOWN),L.INACTIVE:(L.INACTIVE,L.ACTIVE,L.RETIRED,L.UNKNOWN),L.UNKNOWN:(L.UNKNOWN,L.DISCOVERED,L.RETIRED),L.RETIRED:()}[x]) for x in L for y in L])
def test_deployment_transition_matrix(before,after,allowed):
    a=app(); d=dep(a,state=before); e=dep(a,state=after,rev=2,at=NOW)
    old=snapshot(a,d); new=snapshot(a,e,rev=2,at=NOW)
    if allowed:
        assert I.apply_inventory_transition(old,new,1,NOW)==new
    else:
        with pytest.raises(ValueError): I.apply_inventory_transition(old,new,1,NOW)


def test_historical_predecessor_refresh():
    at=NOW-timedelta(days=1); a=app(at=at); d=dep(a); old=snapshot(a,d,at=at)
    b=replace(a,revision=2,observed_at=NOW); e=dep(b,rev=2)
    new=snapshot(b,e,rev=2,at=NOW)
    assert I.apply_inventory_transition(old,new,1,NOW)==new
    assert I.resolve_deployment_reference(new,e.scope,2,NOW).outcome is O.REFERENCE_FOUND


def test_empty_inventory_discovery():
    old=I.ApplicationInventory(1,T0); a=app(state=L.DISCOVERED,at=NOW)
    new=I.ApplicationInventory(2,NOW,(a,),())
    assert I.apply_inventory_transition(old,new,1,NOW)==new
    assert I.resolve_application_reference(new,a.key,1,2,NOW).outcome is O.NOT_ACTIVE
