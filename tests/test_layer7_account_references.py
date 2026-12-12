from dataclasses import replace
from datetime import datetime, timedelta, timezone
import pytest
from backend.app.models.layer7_infrastructure_models import (
    AssetKey, AssetScope, InfrastructureAsset, AssetKind, Criticality, Lifecycle,
    AccountReference, ManagementBoundary, AdministrativeRequest, AdministrativeAction,
    ContextReference, ContextKind,
)
from backend.app.core.layer7_infrastructure_inventory import InfrastructureInventory
from backend.app.core.layer7_account_references import (
    AccountInventory, IdentityLifecycleReference, AccountOutcome as O, Availability,
    assess_account_reference,
)

T = datetime(2026, 1, 1, tzinfo=timezone.utc)


def fixture(state=Lifecycle.ACTIVE, identity_state=Lifecycle.ACTIVE):
    scope = AssetScope(AssetKey('asset-issuer','asset'),1)
    asset = InfrastructureAsset(scope,AssetKind.MANAGEMENT_PLANE,Criticality.CRITICAL,Lifecycle.ACTIVE,T)
    account = AccountReference(scope,'account-issuer','account',1,state,T)
    boundary = ManagementBoundary(scope,'boundary',1,T)
    contexts = tuple(ContextReference(k,'context-issuer',k.value,1,T) for k in ContextKind)
    request = AdministrativeRequest(account,boundary,AdministrativeAction.READ_CONFIGURATION,'review',T,*contexts)
    identity = IdentityLifecycleReference(account,request.identity,identity_state,T)
    return request,InfrastructureInventory(1,T,(asset,)),AccountInventory(1,T,(account,)),identity


def evaluate(f=None, **changes):
    r,a,c,i = f or fixture()
    kw = dict(request=r,assets=a,expected_asset_revision=1,accounts=c,
              expected_account_inventory_revision=1,identity=i,evaluated_at=T)
    kw.update(changes)
    return assess_account_reference(**kw)


@pytest.mark.parametrize('state',list(Lifecycle))
@pytest.mark.parametrize('identity_state',list(Lifecycle))
def test_lifecycle_matrix(state,identity_state):
    result = evaluate(fixture(state,identity_state))
    if any(s in (Lifecycle.DISCOVERED,Lifecycle.INACTIVE,Lifecycle.RETIRED) for s in (state,identity_state)):
        expected = O.DENIED_REFERENCE
    elif Lifecycle.UNKNOWN in (state,identity_state):
        expected = O.UNKNOWN
    else:
        expected = O.REVIEWABLE_REFERENCE
    assert result.outcome is expected
    assert (result.request is not None) == (expected is O.REVIEWABLE_REFERENCE)
    assert not result.privileged_access_granted and not result.operational_execution_authorized


@pytest.mark.parametrize('age,expected',[(0,O.REVIEWABLE_REFERENCE),(299,O.REVIEWABLE_REFERENCE),(300,O.UNKNOWN),(301,O.UNKNOWN),(-1,O.REJECTED)])
def test_freshness(age,expected):
    assert evaluate(evaluated_at=T+timedelta(seconds=age)).outcome is expected


@pytest.mark.parametrize('field', ['assets','accounts','identity'])
def test_missing(field):
    assert evaluate(**{field:None}).outcome is O.UNKNOWN


@pytest.mark.parametrize('availability,expected',[(Availability.UNKNOWN,O.UNKNOWN),(Availability.UNAVAILABLE,O.UNAVAILABLE),('AVAILABLE',O.REJECTED)])
def test_availability(availability,expected):
    assert evaluate(availability=availability).outcome is expected


@pytest.mark.parametrize('field,value',[('expected_asset_revision',2),('expected_account_inventory_revision',2),('expected_asset_revision',True),('expected_account_inventory_revision',0)])
def test_revision(field,value):
    assert evaluate(**{field:value}).outcome is O.REJECTED


def test_conflicting_identity_and_inventory():
    r,a,c,i=fixture()
    assert evaluate(identity=replace(i,identity=replace(i.identity,revision=2))).outcome is O.REJECTED
    assert evaluate(accounts=replace(c,accounts=(replace(r.account,revision=2),))).outcome is O.REJECTED
    assert evaluate(accounts=replace(c,accounts=())).outcome is O.UNKNOWN


@pytest.mark.parametrize('field', ['account_issuer','account_id'])
def test_distinct_account_identity(field):
    r,a,c,i=fixture()
    other=replace(r.account,**{field:'other'})
    assert evaluate(accounts=replace(c,accounts=(other,r.account))).outcome is O.REVIEWABLE_REFERENCE
    assert evaluate(accounts=replace(c,accounts=(other,))).outcome is O.UNKNOWN


@pytest.mark.parametrize('accounts', [[],(None,), (fixture()[0].account,)*2,(fixture()[0].account,)*4097])
def test_inventory_invalid(accounts):
    with pytest.raises(ValueError):
        AccountInventory(1,T,accounts)


def test_detachment_and_tampering():
    r,a,c,i=fixture()
    assert c.accounts[0] == r.account and c.accounts[0] is not r.account
    object.__setattr__(i,'privileged_access_granted',True)
    assert evaluate(identity=i).outcome is O.REJECTED


def test_future_lifecycle_report():
    r,a,c,i=fixture()
    assert evaluate(identity=replace(i,observed_at=T+timedelta(seconds=1)),evaluated_at=T+timedelta(seconds=2)).outcome is O.REJECTED
