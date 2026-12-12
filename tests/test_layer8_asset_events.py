from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer8_critical_asset_inventory import NOW, asset
from backend.app.models.layer8_critical_asset_models import AssetScope
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory
from backend.app.core.layer8_asset_events import (
    AssetEvent, EventKind, EventState, Availability, EventBatch, normalize_asset_events, MAX_EVENTS,
)


def event(seq=1,age=0,**kw):
    values=dict(scope=asset().scope,source_reference='source',event_reference=f'event-{seq}',sequence=seq,
                kind=EventKind.ACCESS_REVIEW,evidence_digest='a'*64,observed_at=NOW-timedelta(seconds=age))
    values.update(kw); return AssetEvent(**values)


def normalize(entries,**kw):
    f=dict(inventory=CriticalAssetInventory((asset(),)),scope=asset().scope,entries=entries,
           expected_source_reference='source',now=NOW); f.update(kw)
    return normalize_asset_events(**f)


@pytest.mark.parametrize('kind',list(EventKind))
def test_event_kind(kind):
    result=normalize((event(kind=kind),))
    assert result.state is (EventState.UNKNOWN if kind is EventKind.UNKNOWN else EventState.NORMALIZED_REFERENCE)
    assert result.reference_only and not result.operational_execution_authorized and not result.source_provenance_authenticated


@pytest.mark.parametrize('age,state', [(0,EventState.NORMALIZED_REFERENCE),(300,EventState.NORMALIZED_REFERENCE),
    (301,EventState.UNKNOWN),(-1,EventState.REJECTED)])
def test_freshness(age,state):
    assert normalize((event(age=age),)).state is state


@pytest.mark.parametrize('availability,state', [(Availability.AVAILABLE,EventState.NORMALIZED_REFERENCE),
    (Availability.UNAVAILABLE,EventState.UNAVAILABLE),(Availability.UNKNOWN,EventState.UNKNOWN),('AVAILABLE',EventState.REJECTED)])
def test_availability(availability,state):
    assert normalize((event(),),availability=availability).state is state


def test_order_dedup():
    a,b=event(age=1),event(2); assert normalize((b,a,a)).events==(a,b)


def test_conflicting_event_id():
    a=event(); assert normalize((a,event(2,event_reference=a.event_reference))).state is EventState.REJECTED


def test_conflicting_sequence():
    assert normalize((event(),event(event_reference='different'))).state is EventState.REJECTED


def test_sequence_gap():
    assert normalize((event(),event(3))).state is EventState.UNKNOWN


def test_timestamp_regression():
    assert normalize((event(),event(2,age=1))).state is EventState.REJECTED


@pytest.mark.parametrize('entries,state', [((),EventState.UNKNOWN),([],EventState.REJECTED),
    ((object(),),EventState.REJECTED),((event(),)*(MAX_EVENTS+1),EventState.REJECTED)])
def test_batch_input(entries,state):
    assert normalize(entries).state is state


def test_scope_mismatch():
    assert normalize((event(scope=AssetScope(asset().scope.asset,2)),)).state is EventState.REJECTED


def test_source_mismatch():
    assert normalize((event(source_reference='other'),)).state is EventState.REJECTED


def test_missing_inventory():
    assert normalize((event(),),inventory=CriticalAssetInventory(())).state is EventState.UNKNOWN


def test_stale_inventory():
    assert normalize((event(),),inventory=CriticalAssetInventory((asset(age=301),))).state is EventState.UNKNOWN


def test_tamper():
    e=event(); object.__setattr__(e,'operational_execution_authorized',True)
    assert normalize((e,)).state is EventState.REJECTED


def test_rejected_batch_cannot_expose_events():
    with pytest.raises(ValueError): EventBatch(EventState.REJECTED,(event(),))


def test_invalid_digest():
    with pytest.raises(ValueError): event(evidence_digest='not-digest')
