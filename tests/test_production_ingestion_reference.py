from dataclasses import replace
import pytest
from backend.app.core.production_ingestion_reference import ReferenceEvent, ReferenceIngress, event_tag

KEY=b'a'*32
E=ReferenceEvent('source','event',1000,'0'*64)

def test_valid_record():
    assert ReferenceIngress({'source':KEY}).ingest(E,event_tag(E,KEY),1000)=='RECORDED_REFERENCE'

def test_duplicate():
    r=ReferenceIngress({'source':KEY})
    assert r.ingest(E,event_tag(E,KEY),1000)=='RECORDED_REFERENCE'
    assert r.ingest(E,event_tag(E,KEY),1001)=='DUPLICATE'

def test_conflict():
    r=ReferenceIngress({'source':KEY})
    r.ingest(E,event_tag(E,KEY),1000)
    e=replace(E,payload_sha256='1'*64)
    assert r.ingest(e,event_tag(e,KEY),1000)=='CONFLICT'

def test_wrong_tag():
    assert ReferenceIngress({'source':KEY}).ingest(E,'0'*64,1000)=='REJECTED'

def test_unknown_source():
    assert ReferenceIngress({'other':KEY}).ingest(E,event_tag(E,KEY),1000)=='REJECTED'

def test_stale_and_future():
    r=ReferenceIngress({'source':KEY})
    assert r.ingest(E,event_tag(E,KEY),1301)=='REJECTED'
    assert r.ingest(E,event_tag(E,KEY),999)=='REJECTED'

def test_capacity_no_eviction():
    r=ReferenceIngress({'source':KEY},1)
    r.ingest(E,event_tag(E,KEY),1000)
    e=replace(E,event_id='other')
    assert r.ingest(e,event_tag(e,KEY),1000)=='CAPACITY_EXHAUSTED'
    assert r.ingest(E,event_tag(E,KEY),1000)=='DUPLICATE'

def test_reused_source_key_rejected():
    with pytest.raises(ValueError): ReferenceIngress({'source':KEY,'other':KEY})

def test_invalid_event_rejected():
    r=ReferenceIngress({'source':KEY})
    assert r.ingest(replace(E,observed_epoch=True),'0'*64,1000)=='REJECTED'
    assert r.ingest(E,'x'*64,1000)=='REJECTED'

def test_tag_binds_identity_and_digest():
    r=ReferenceIngress({'source':KEY})
    assert r.ingest(replace(E,event_id='different'),event_tag(E,KEY),1000)=='REJECTED'
    assert r.ingest(replace(E,payload_sha256='1'*64),event_tag(E,KEY),1000)=='REJECTED'
