"""Bounded, authenticated reference ingestion; no live event source or action."""
import json
import hmac
import hashlib
import re
from dataclasses import dataclass
from threading import Lock

@dataclass(frozen=True)
class ReferenceEvent:
    source: str
    event_id: str
    observed_epoch: int
    payload_sha256: str

def _valid(event):
    return (type(event) is ReferenceEvent and type(event.source) is str and type(event.event_id) is str
            and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', event.source) is not None
            and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', event.event_id) is not None
            and type(event.observed_epoch) is int and 0 <= event.observed_epoch <= 2**63-1
            and type(event.payload_sha256) is str and re.fullmatch(r'[0-9a-f]{64}', event.payload_sha256) is not None)

def event_tag(event, key):
    if not _valid(event) or type(key) is not bytes or len(key) != 32:
        raise ValueError('invalid reference event or key')
    body=json.dumps(['vyurax-reference-ingestion-v1',event.source,event.event_id,event.observed_epoch,event.payload_sha256],separators=(',',':')).encode()
    return hmac.new(key,body,hashlib.sha256).hexdigest()

class ReferenceIngress:
    def __init__(self, trusted_keys, maximum=1024):
        if type(trusted_keys) is not dict or not trusted_keys or type(maximum) is not int or not 1 <= maximum <= 65536:
            raise ValueError('invalid reference configuration')
        if any(type(s) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',s) or type(k) is not bytes or len(k)!=32 for s,k in trusted_keys.items()) or len(set(trusted_keys.values()))!=len(trusted_keys):
            raise ValueError('invalid source keys')
        self._keys=dict(trusted_keys)
        self._seen={}
        self._maximum=maximum
        self._lock=Lock()

    def ingest(self,event,tag,now_epoch):
        if not _valid(event) or type(now_epoch) is not int or not 0 <= now_epoch <= 2**63-1 or not 0 <= now_epoch-event.observed_epoch <= 300:
            return 'REJECTED'
        key=self._keys.get(event.source)
        if key is None or type(tag) is not str or not re.fullmatch(r'[0-9a-f]{64}',tag) or not hmac.compare_digest(tag,event_tag(event,key)):
            return 'REJECTED'
        identity=(event.source,event.event_id)
        with self._lock:
            if identity in self._seen:
                return 'DUPLICATE' if self._seen[identity]==event else 'CONFLICT'
            if len(self._seen)>=self._maximum:
                return 'CAPACITY_EXHAUSTED'
            self._seen[identity]=event
            return 'RECORDED_REFERENCE'
