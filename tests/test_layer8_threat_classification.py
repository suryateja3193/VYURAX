from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer8_asset_policy import policy_fixture
from test_layer8_asset_integrity import integrity_fixture
from test_layer8_backup_readiness import backup_fixture, NOW
from test_layer8_asset_events import event
from backend.app.core.layer8_asset_events import EventKind, Availability
from backend.app.core.layer8_threat_classification import classify_asset_threat, ThreatOutcome as O, Indicator
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory


def fixture_threat():
    data = backup_fixture()
    data.update(integrity_fixture())
    p = policy_fixture(); data['access_context'] = p.pop('request'); data.update(p)
    data.update(entries=tuple(event(i, kind=k) for i,k in enumerate(list(EventKind)[:-1],1)),
                expected_source_reference='source')
    return data


def test_clean():
    r = classify_asset_threat(**fixture_threat())
    assert r.outcome is O.NO_RECOGNIZED_INDICATORS and not r.indicators
    assert r.reference_only and r.human_review_required and not r.operational_execution_authorized


@pytest.mark.parametrize('field,change,indicator', [
    ('policy', {'rules': ()}, Indicator.POLICY_DENIAL),
    ('estimate', {'estimated_outage_seconds': 61}, Indicator.OBJECTIVES_EXCEEDED),
    ('backup', {'isolated_copy_reported': False}, Indicator.BACKUP_NOT_READY),
])
def test_indicators(field,change,indicator):
    d=fixture_threat(); d[field]=replace(d[field],**change)
    r=classify_asset_threat(**d)
    assert r.outcome is O.ADVISORY_INDICATORS and indicator in r.indicators


def test_drift():
    d=fixture_threat(); d.update(integrity_fixture(True))
    assert Indicator.INTEGRITY_DRIFT in classify_asset_threat(**d).indicators


@pytest.mark.parametrize('field,value,outcome', [
    ('policy',None,O.UNKNOWN),('backup',None,O.UNKNOWN),('exercise',None,O.UNKNOWN),
    ('integrity',None,O.UNKNOWN),('current',None,O.UNKNOWN),('objective',None,O.UNKNOWN),
    ('estimate',None,O.UNKNOWN),('entries',(),O.UNKNOWN),('entries',None,O.REJECTED),
    ('expected_source_reference','wrong',O.REJECTED),('expected_policy_revision',2,O.REJECTED),
    ('expected_current_revision',3,O.REJECTED),('expected_backup_revision',2,O.REJECTED),
    ('inventory',CriticalAssetInventory(()),O.UNKNOWN),
    ('event_availability',Availability.UNAVAILABLE,O.UNAVAILABLE),
    ('event_availability',Availability.UNKNOWN,O.UNKNOWN),
])
def test_incomplete_or_invalid(field,value,outcome):
    d=fixture_threat(); d[field]=value
    assert classify_asset_threat(**d).outcome is outcome


@pytest.mark.parametrize('mode', ['stale','future','unknown','missing','conflict','duplicate'])
def test_events(mode):
    d=fixture_threat(); entries=d['entries']; e=entries[0]
    if mode=='stale': entries=(replace(e,observed_at=NOW-timedelta(seconds=301)),)+entries[1:]
    elif mode=='future': entries=(replace(e,observed_at=NOW+timedelta(seconds=1)),)+entries[1:]
    elif mode=='unknown': entries=(replace(e,kind=EventKind.UNKNOWN),)+entries[1:]
    elif mode=='missing': entries=entries[1:]
    elif mode=='conflict': entries=entries+(replace(e,evidence_digest='b'*64),)
    else: entries=entries+(e,)
    d['entries']=entries
    assert classify_asset_threat(**d).outcome is {'stale':O.UNKNOWN,'future':O.REJECTED,'unknown':O.UNKNOWN,'missing':O.UNKNOWN,'conflict':O.REJECTED,'duplicate':O.NO_RECOGNIZED_INDICATORS}[mode]


def test_reject_priority():
    d=fixture_threat(); d.update(event_availability=Availability.UNAVAILABLE,expected_policy_revision=2)
    assert classify_asset_threat(**d).outcome is O.REJECTED
