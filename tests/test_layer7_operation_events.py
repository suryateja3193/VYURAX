from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer7_privileged_policy import fixture_policy,T
from backend.app.models.layer7_infrastructure_models import OperationObservation
from backend.app.core.layer7_account_references import Availability
from backend.app.core.layer7_operation_events import EventOutcome as O, operation_digest, normalize_operation_events


def entry(event='event',evidence=b'synthetic',source='source'):
    r=fixture_policy()['request']; d=operation_digest(r,event,source,T,T,evidence)
    return OperationObservation(r,event,source,T,T,d),evidence


def evaluate(entries,**kw):
    args=dict(entries=entries,request=fixture_policy()['request'],expected_source_reference='source',evaluated_at=T)
    args.update(kw);return normalize_operation_events(**args)


def test_dedup_order_and_boundary():
    a=entry('a'); b=entry('b'); out=evaluate((b,a,a))
    assert out.outcome is O.NORMALIZED_REFERENCE and out.duplicates==1 and out.observations==(a[0],b[0])
    assert out.observations[0] is not a[0] and not out.operational_execution_authorized and not out.operational_evidence_authenticated


@pytest.mark.parametrize('entries',[None,()])
def test_missing(entries):
    assert evaluate(entries).outcome is O.UNKNOWN


@pytest.mark.parametrize('value,outcome',[(Availability.UNKNOWN,O.UNKNOWN),(Availability.UNAVAILABLE,O.UNAVAILABLE),('AVAILABLE',O.REJECTED)])
def test_availability(value,outcome):
    assert evaluate((entry(),),availability=value).outcome is outcome


@pytest.mark.parametrize('age,outcome',[(-1,O.REJECTED),(299,O.NORMALIZED_REFERENCE),(300,O.UNKNOWN)])
def test_freshness(age,outcome):
    assert evaluate((entry(),),evaluated_at=T+timedelta(seconds=age)).outcome is outcome


def test_conflict():
    assert evaluate((entry(),entry(evidence=b'other'))).outcome is O.REJECTED


def test_tampered_digest():
    o,e=entry(); assert evaluate(((replace(o,reported_evidence_sha256='0'*64),e),)).outcome is O.REJECTED
    assert evaluate(((o,b'other'),)).outcome is O.REJECTED


def test_scope_and_source():
    assert evaluate((entry(source='other'),)).outcome is O.REJECTED
    r=replace(fixture_policy()['request'],purpose_reference='other')
    assert evaluate((entry(),),request=r).outcome is O.REJECTED


@pytest.mark.parametrize('bad',[b'',b'x'*4097,'synthetic',bytearray(b'x')])
def test_invalid_bytes(bad):
    o,e=entry(); assert evaluate(((o,bad),)).outcome is O.REJECTED


def test_limits():
    assert evaluate((entry(),)*257).outcome is O.REJECTED
    a=entry(evidence=b'x'*4096)
    assert evaluate((a,)*65).outcome is O.REJECTED
    assert evaluate((a,)*64).outcome is O.NORMALIZED_REFERENCE


def test_malformed():
    a=entry(); assert evaluate([a]).outcome is O.REJECTED
    assert evaluate((a[0],)).outcome is O.REJECTED


def test_tamper_boundary():
    o,e=entry(); object.__setattr__(o,'operational_execution_authorized',True)
    assert evaluate(((o,e),)).outcome is O.REJECTED
