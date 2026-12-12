"""Bounded synthetic event normalization, not live telemetry or durable deduplication."""
from dataclasses import dataclass, fields
from datetime import datetime
from enum import Enum
import hashlib
import json
from backend.app.models.layer7_infrastructure_models import (
    AdministrativeRequest, OperationObservation, ReferenceBoundary, detached, exact, identifier, utc,
)
from backend.app.core.layer7_account_references import Availability, fresh

MAX_EVENTS = 256
MAX_EVIDENCE_BYTES = 4096
MAX_BATCH_BYTES = 262144


def _canonical(value):
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if type(value) in (str, int, bool):
        return value
    return {f.name: _canonical(getattr(value,f.name)) for f in fields(value) if f.init}


def operation_digest(request, event_id, source_reference, occurred_at, observed_at, evidence):
    request = detached(request, AdministrativeRequest)
    identifier(event_id); identifier(source_reference)
    utc(occurred_at); utc(observed_at)
    if not request.observed_at <= occurred_at <= observed_at or type(evidence) is not bytes or not 1 <= len(evidence) <= MAX_EVIDENCE_BYTES:
        raise ValueError('Invalid synthetic evidence or chronology')
    body = dict(request=_canonical(request), event_id=event_id, source_reference=source_reference,
                occurred_at=occurred_at.isoformat(), observed_at=observed_at.isoformat(), evidence=evidence.hex())
    return hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()


class EventOutcome(str, Enum):
    NORMALIZED_REFERENCE = 'NORMALIZED_REFERENCE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


@dataclass(frozen=True, slots=True)
class EventBatchAssessment(ReferenceBoundary):
    outcome: EventOutcome
    evaluated_at: datetime
    observations: tuple[OperationObservation, ...] = ()
    duplicates: int = 0

    def __post_init__(self):
        exact(self.outcome,EventOutcome); utc(self.evaluated_at)
        if type(self.observations) is not tuple or type(self.duplicates) is not int or not 0 <= self.duplicates <= MAX_EVENTS or len(self.observations)+self.duplicates > MAX_EVENTS:
            raise ValueError('Invalid event result')
        if self.outcome is not EventOutcome.NORMALIZED_REFERENCE and (self.observations or self.duplicates):
            raise ValueError('Non-normalized result cannot expose observations')
        obs = tuple(detached(o,OperationObservation) for o in self.observations)
        if len({(o.source_reference,o.event_id) for o in obs}) != len(obs):
            raise ValueError('Duplicate normalized identity')
        object.__setattr__(self,'observations',obs)


def normalize_operation_events(entries, request, expected_source_reference, evaluated_at, *, availability=Availability.AVAILABLE):
    """Entries are pairs of supplied observations and synthetic evidence bytes."""
    utc(evaluated_at)
    O = EventOutcome
    def result(outcome):
        return EventBatchAssessment(outcome,evaluated_at)
    try:
        request = detached(request,AdministrativeRequest)
        identifier(expected_source_reference); exact(availability,Availability)
        if availability is Availability.UNAVAILABLE:
            return result(O.UNAVAILABLE)
        if availability is Availability.UNKNOWN or entries is None:
            return result(O.UNKNOWN)
        if type(entries) is not tuple or len(entries)>MAX_EVENTS or request.observed_at>evaluated_at:
            return result(O.REJECTED)
        if not entries:
            return result(O.UNKNOWN)
        seen = {}; total = duplicates = 0; stale = False
        for entry in entries:
            if type(entry) is not tuple or len(entry)!=2:
                return result(O.REJECTED)
            obs, evidence = entry
            obs = detached(obs,OperationObservation)
            if type(evidence) is not bytes or not 1<=len(evidence)<=MAX_EVIDENCE_BYTES:
                return result(O.REJECTED)
            total += len(evidence)
            if total>MAX_BATCH_BYTES or obs.request!=request or obs.source_reference!=expected_source_reference or obs.observed_at>evaluated_at:
                return result(O.REJECTED)
            if operation_digest(obs.request,obs.event_id,obs.source_reference,obs.occurred_at,obs.observed_at,evidence)!=obs.reported_evidence_sha256:
                return result(O.REJECTED)
            key=(obs.source_reference,obs.event_id)
            if key in seen:
                if seen[key]!=(obs,evidence):
                    return result(O.REJECTED)
                duplicates += 1
            else:
                seen[key]=(obs,evidence)
            stale |= not all(fresh(t,evaluated_at) for t in (request.observed_at,obs.occurred_at,obs.observed_at))
        if stale:
            return result(O.UNKNOWN)
        return EventBatchAssessment(O.NORMALIZED_REFERENCE,evaluated_at,tuple(seen[k][0] for k in sorted(seen)),duplicates)
    except (ValueError,TypeError,AttributeError):
        return result(O.REJECTED)
