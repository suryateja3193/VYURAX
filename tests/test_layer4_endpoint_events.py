from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace, FrozenInstanceError
from datetime import timedelta, timezone
from hashlib import sha256
from pathlib import Path
import runpy

import pytest

from backend.app.core.layer4_endpoint_events import (
    EvidenceEnvelope, AcceptedEndpointEvent, EndpointEventResult,
    EventOutcome as O, EventReason as R, observation_fingerprint,
    process_endpoint_events, MAX_EVIDENCE_BYTES, MAX_BATCH_EVIDENCE_BYTES,
)
from backend.app.core.layer4_endpoint_telemetry import TelemetryAvailability as A

H = runpy.run_path(str(Path(__file__).with_name('test_layer4_endpoint_telemetry.py')))
NOW = H['NOW']
PAYLOAD = b'bounded synthetic observation'


def record(payload=PAYLOAD, **changes):
    return H['raw'](reported_evidence_sha256=sha256(payload).hexdigest(), **changes)


def prepared(records=None, payloads=None):
    upstream = H['run']((record(),) if records is None else records)
    payloads = (PAYLOAD,) * len(upstream.observations) if payloads is None else payloads
    entries = tuple(EvidenceEnvelope(x, b, observation_fingerprint(x, 1))
                    for x, b in zip(upstream.observations, payloads))
    return entries, upstream


def assess(entries, upstream, **changes):
    return process_endpoint_events(**(dict(envelopes=entries, telemetry=upstream,
        inventory=H['snapshot'](), evaluated_at=NOW) | changes))


def reject(value, reason):
    assert value.outcome is O.REJECTED and value.reason is reason
    assert not value.events and value.duplicates == 0
    assert value.operational_execution_authorized is False


def test_acceptance():
    entries, upstream = prepared()
    value = assess(entries, upstream)
    assert value.outcome is O.REFERENCE_ACCEPTED and value.reason is R.REFERENCE_ONLY
    assert len(value.events) == 1 and value.duplicates == 0
    item = value.events[0]
    assert item.observation == entries[0].observation
    assert item.observation is not entries[0].observation
    assert item.observation_sha256 == entries[0].expected_observation_sha256
    assert not hasattr(item, 'evidence') and PAYLOAD.decode() not in repr(entries[0])
    assert not value.evidence_provenance_authenticated
    assert not value.event_delivery_performed and not value.runtime_persistence_performed
    assert not value.durable_deduplication_established and value.human_review_required
    assert not value.operationally_authorized


@pytest.mark.parametrize('count', [2, 3, 16, 64, 256])
def test_duplicates(count):
    entries, upstream = prepared((record(),) * count)
    result = assess(entries, upstream)
    assert result.outcome is O.REFERENCE_ACCEPTED
    assert len(result.events) == 1 and result.duplicates == count - 1


@pytest.mark.parametrize('field,change', [('evidence_reference','other'),
    ('observed_at',(NOW-timedelta(seconds=1)).isoformat()),
    ('occurred_at',(NOW-timedelta(seconds=1)).isoformat())])
def test_conflicting_metadata(field, change):
    first = record(occurred_at=(NOW-timedelta(seconds=2)).isoformat())
    second = first | {field:change}
    entries, upstream = prepared((first, second))
    reject(assess(entries, upstream), R.CONFLICTING_EVENT_ID)


def test_conflicting_event_content():
    entries, upstream = prepared((record(), record(b'other')), (PAYLOAD,b'other'))
    reject(assess(entries, upstream), R.CONFLICTING_EVENT_ID)


def test_conflicting_evidence_alias():
    entries, upstream = prepared((record(), record(b'other',event_id='event-2')), (PAYLOAD,b'other'))
    reject(assess(entries, upstream), R.CONFLICTING_EVIDENCE_REFERENCE)


def test_distinct_events_same_evidence():
    entries, upstream = prepared((record(),record(event_id='event-2')))
    value = assess(entries, upstream)
    assert value.outcome is O.REFERENCE_ACCEPTED and len(value.events) == 2
    assert [x.observation.event_id for x in value.events] == ['event-1','event-2']


@pytest.mark.parametrize('bad', [b'wrong',b'x',b'0'*MAX_EVIDENCE_BYTES])
def test_evidence_tampering(bad):
    entries, upstream = prepared()
    reject(assess((replace(entries[0], evidence=bad),), upstream), R.EVIDENCE_DIGEST_MISMATCH)


def test_metadata_tampering():
    entries, upstream = prepared()
    reject(assess((replace(entries[0], expected_observation_sha256='0'*64),), upstream), R.METADATA_DIGEST_MISMATCH)


def test_all_or_nothing():
    entries, upstream = prepared((record(),record(event_id='event-2')))
    reject(assess((entries[0],replace(entries[1],evidence=b'bad')),upstream), R.EVIDENCE_DIGEST_MISMATCH)


@pytest.mark.parametrize('bad', [None, bytearray(b'a'), memoryview(b'a'), b'', b'a'*(MAX_EVIDENCE_BYTES+1), 'a', 1])
def test_envelope_bounds(bad):
    entries, _ = prepared()
    with pytest.raises(ValueError):
        replace(entries[0], evidence=bad)


@pytest.mark.parametrize('bad', ['A'*64,'a'*63,'a'*65,'z'*64,None,True])
def test_hash_format(bad):
    entries,_ = prepared()
    with pytest.raises(ValueError):
        replace(entries[0], expected_observation_sha256=bad)


@pytest.mark.parametrize('bad', [None, [], (), 'x', (None,)])
def test_invalid_entries(bad):
    _, upstream = prepared()
    value = assess(bad,upstream)
    assert value.outcome is O.REJECTED and not value.events


def test_order_binding():
    entries,upstream = prepared((record(),record(event_id='event-2')))
    reject(assess(entries[::-1],upstream), R.OBSERVATION_BINDING_MISMATCH)


@pytest.mark.parametrize('availability,outcome,reason', [
    (A.AVAILABLE,O.UNKNOWN,R.NO_OBSERVATIONS), (A.UNKNOWN,O.UNKNOWN,R.SOURCE_UNKNOWN),
    (A.UNAVAILABLE,O.UNAVAILABLE,R.SOURCE_UNAVAILABLE)])
def test_source_states(availability,outcome,reason):
    value = assess((),H['run']((),availability=availability))
    assert (value.outcome,value.reason)==(outcome,reason) and not value.events


def test_rejected_upstream():
    reject(assess((),H['run'](({},))),R.UPSTREAM_REJECTED)


def test_context_mismatch():
    entries,upstream=prepared()
    reject(assess(entries,upstream,evaluated_at=NOW+timedelta(seconds=1)),R.CONTEXT_MISMATCH)


def test_forged_stale_telemetry():
    entries,upstream=prepared()
    future=NOW+timedelta(seconds=300)
    altered=replace(upstream,evaluated_at=future)
    reject(assess(entries,altered,evaluated_at=future),R.TELEMETRY_REVALIDATION_FAILED)


@pytest.mark.parametrize('field', ['operational_execution_authorized','source_provenance_authenticated',
    'operationally_authorized','operational_evidence_authenticated','live_endpoint_enforcement_verified'])
@pytest.mark.parametrize('target', ['upstream','envelope','observation'])
def test_forged_boundary(field,target):
    entries,upstream=prepared()
    value={'upstream':upstream,'envelope':entries[0],'observation':entries[0].observation}[target]
    object.__setattr__(value,field,True)
    reject(assess(entries,upstream),R.INVALID_REFERENCE)


def test_batch_budget():
    payload=b'a'*MAX_EVIDENCE_BYTES
    count=MAX_BATCH_EVIDENCE_BYTES//MAX_EVIDENCE_BYTES
    entries,upstream=prepared((record(payload),)*count,(payload,)*count)
    assert assess(entries,upstream).outcome is O.REFERENCE_ACCEPTED
    entries,upstream=prepared((record(payload),)*(count+1),(payload,)*(count+1))
    reject(assess(entries,upstream),R.CAPACITY_EXCEEDED)


def test_too_many_envelopes():
    entries,upstream=prepared()
    reject(assess(entries*257,upstream),R.CAPACITY_EXCEEDED)


def test_canonical_offset():
    entries,_=prepared()
    obs=entries[0].observation
    offset=timezone(timedelta(hours=5,minutes=30))
    equivalent=replace(obs,occurred_at=obs.occurred_at.astimezone(offset),
                       observed_at=obs.observed_at.astimezone(offset))
    assert observation_fingerprint(obs,1)==observation_fingerprint(equivalent,1)
    assert observation_fingerprint(obs,1)!=observation_fingerprint(obs,2)


def test_immutable_and_concurrent():
    entries,upstream=prepared()
    with ThreadPoolExecutor(max_workers=4) as pool:
        results=list(pool.map(lambda _:assess(entries,upstream),range(24)))
    assert all(x==results[0] and x.duplicates==0 for x in results)
    with pytest.raises(FrozenInstanceError):
        results[0].duplicates=1


def test_no_cross_batch_deduplication():
    entries,upstream=prepared()
    assert assess(entries,upstream).duplicates==assess(entries,upstream).duplicates==0
