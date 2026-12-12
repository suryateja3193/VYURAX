"""Bounded detached telemetry, event integrity and advisory classification.

No collectors, raw request capture, durable delivery or enforcement. Evidence
bytes are supplied by the caller, checked in memory, and never returned.
"""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import hashlib
import json
from backend.app.models.layer5_application_models import (
    ReferenceBoundary, ApplicationKey, DeploymentScope, ObservationReference,
    ObservationOrigin, _copy, _exact, _integer, _utc, _digest, _identifier,
)
from backend.app.core.layer5_application_inventory import (
    _inventory, resolve_deployment_reference, InventoryOutcome, MAX_REFERENCE_AGE,
)
from backend.app.core.layer5_request_policy import (
    normalize_application_request, assess_application_request_policy, RequestOutcome, RequestIdentityContext,
)
from backend.app.core.layer5_application_integrity import (
    _snapshot, assess_application_integrity, IntegrityOutcome, IntegrityIndicator,
)

MAX_EVENTS = 256
MAX_EVIDENCE_BYTES = 65536
MAX_BATCH_EVIDENCE_BYTES = 4 * 1024 * 1024


class Availability(str, Enum):
    AVAILABLE = 'AVAILABLE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'


class EventKind(str, Enum):
    REQUEST_POLICY = 'REQUEST_POLICY'
    APPLICATION_INTEGRITY = 'APPLICATION_INTEGRITY'


class EventOutcome(str, Enum):
    REFERENCE_ACCEPTED = 'REFERENCE_ACCEPTED'
    NO_OBSERVATIONS = 'NO_OBSERVATIONS'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class EventReason(str, Enum):
    REFERENCE_ONLY = 'REFERENCE_ONLY'
    SOURCE_UNKNOWN = 'SOURCE_UNKNOWN'
    SOURCE_UNAVAILABLE = 'SOURCE_UNAVAILABLE'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    INVENTORY_CONFLICT = 'INVENTORY_CONFLICT'
    INVENTORY_UNKNOWN = 'INVENTORY_UNKNOWN'
    TIME_CONFLICT = 'TIME_CONFLICT'
    STALE_REFERENCE = 'STALE_REFERENCE'
    IDENTITY_CONFLICT = 'IDENTITY_CONFLICT'
    EVIDENCE_MISMATCH = 'EVIDENCE_MISMATCH'


@dataclass(frozen=True, slots=True)
class ApplicationEventReference(ReferenceBoundary):
    observation: ObservationReference
    kind: EventKind
    subject_reference: str

    def __post_init__(self):
        object.__setattr__(self, 'observation', _copy(self.observation, ObservationReference))
        _exact(self.kind, EventKind)
        _identifier(self.subject_reference)


def _identity(event):
    o = event.observation
    return (o.scope.application.issuer_reference, o.scope.application.application_id,
            o.scope.deployment_id, o.source_reference, o.event_id)


def _raw(event):
    o = event.observation
    s = o.scope
    return dict(issuer_reference=s.application.issuer_reference, application_id=s.application.application_id,
                application_revision=s.application_revision, deployment_id=s.deployment_id,
                deployment_revision=s.deployment_revision, source_reference=o.source_reference,
                event_id=o.event_id, origin=o.origin.value, kind=event.kind.value, subject_reference=event.subject_reference,
                occurred_at=o.occurred_at, observed_at=o.observed_at,
                evidence_reference=o.evidence_reference, reported_evidence_sha256=o.reported_evidence_sha256)


_KEYS = frozenset(('issuer_reference','application_id','application_revision','deployment_id',
                   'deployment_revision','source_reference','event_id','origin','kind','subject_reference','occurred_at',
                   'observed_at','evidence_reference','reported_evidence_sha256'))


def _parse(record):
    if type(record) is not dict or len(record) != len(_KEYS) or any(type(k) is not str for k in record) or set(record) != _KEYS:
        raise ValueError('Invalid event record')
    if type(record['origin']) is not str or type(record['kind']) is not str:
        raise ValueError('Invalid event enum')
    scope = DeploymentScope(ApplicationKey(record['issuer_reference'],record['application_id']),
                            record['application_revision'],record['deployment_id'],record['deployment_revision'])
    observation = ObservationReference(scope,record['source_reference'],record['event_id'],
                                       ObservationOrigin(record['origin']),record['occurred_at'],record['observed_at'],
                                       record['evidence_reference'],record['reported_evidence_sha256'])
    return ApplicationEventReference(observation,EventKind(record['kind']),record['subject_reference'])


def event_fingerprint(event, inventory_revision):
    event = _copy(event, ApplicationEventReference)
    _integer(inventory_revision)
    data = _raw(event)
    for name in ('occurred_at','observed_at'):
        data[name] = data[name].isoformat()
    data['inventory_revision'] = inventory_revision
    data['schema_version'] = 1
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()


@dataclass(frozen=True, slots=True)
class EventEnvelope(ReferenceBoundary):
    event: ApplicationEventReference
    evidence: bytes = field(repr=False)
    expected_event_sha256: str

    def __post_init__(self):
        object.__setattr__(self,'event',_copy(self.event,ApplicationEventReference))
        if type(self.evidence) is not bytes or not 1 <= len(self.evidence) <= MAX_EVIDENCE_BYTES:
            raise ValueError('Invalid bounded evidence bytes')
        _digest(self.expected_event_sha256)


@dataclass(frozen=True, slots=True)
class EventBatchResult(ReferenceBoundary):
    outcome: EventOutcome
    reason: EventReason
    inventory_revision: int
    evaluated_at: datetime
    events: tuple[ApplicationEventReference, ...] = ()
    duplicates: int = 0
    evidence_digest_checked: bool = False
    durable_deduplication_established: bool = field(default=False,init=False)
    runtime_persistence_performed: bool = field(default=False,init=False)
    event_delivery_performed: bool = field(default=False,init=False)
    evidence_provenance_authenticated: bool = field(default=False,init=False)
    typed_evidence_binding_authenticated: bool = field(default=False,init=False)

    def __post_init__(self):
        _exact(self.outcome,EventOutcome); _exact(self.reason,EventReason)
        _integer(self.inventory_revision); _integer(self.duplicates,MAX_EVENTS,minimum=0)
        object.__setattr__(self,'evaluated_at',_utc(self.evaluated_at))
        O,R = EventOutcome,EventReason
        allowed={O.REFERENCE_ACCEPTED:(R.REFERENCE_ONLY,), O.NO_OBSERVATIONS:(R.REFERENCE_ONLY,),
                 O.UNKNOWN:(R.SOURCE_UNKNOWN,R.INVENTORY_UNKNOWN,R.STALE_REFERENCE),
                 O.UNAVAILABLE:(R.SOURCE_UNAVAILABLE,), O.REJECTED:(R.INVALID_REFERENCE,R.INVENTORY_CONFLICT,R.TIME_CONFLICT,R.IDENTITY_CONFLICT,R.EVIDENCE_MISMATCH)}
        if self.reason not in allowed[self.outcome] or type(self.evidence_digest_checked) is not bool:
            raise ValueError('Invalid result state')
        if type(self.events) is not tuple or len(self.events)+self.duplicates > MAX_EVENTS:
            raise ValueError('Invalid event batch')
        events=tuple(_copy(x,ApplicationEventReference) for x in self.events)
        if len({_identity(x) for x in events})!=len(events) or bool(events)!=(self.outcome is O.REFERENCE_ACCEPTED):
            raise ValueError('Inconsistent events')
        if not events and (self.duplicates or self.evidence_digest_checked):
            raise ValueError('Unresolved result carries evidence state')
        object.__setattr__(self,'events',tuple(sorted(events,key=_identity)))


def normalize_application_telemetry(records, inventory, expected_inventory_revision, evaluated_at, *, availability=Availability.AVAILABLE):
    _integer(expected_inventory_revision); now=_utc(evaluated_at)
    O,R=EventOutcome,EventReason
    def result(outcome,reason,events=(),duplicates=0):
        return EventBatchResult(outcome,reason,expected_inventory_revision,now,events,duplicates)
    try:
        _exact(availability,Availability)
        if type(records) is not tuple or len(records)>MAX_EVENTS or (availability is not Availability.AVAILABLE and records):
            return result(O.REJECTED,R.INVALID_REFERENCE)
        if availability is Availability.UNKNOWN: return result(O.UNKNOWN,R.SOURCE_UNKNOWN)
        if availability is Availability.UNAVAILABLE or inventory is None: return result(O.UNAVAILABLE,R.SOURCE_UNAVAILABLE)
        snapshot=_inventory(inventory)
        if snapshot.revision!=expected_inventory_revision: return result(O.REJECTED,R.INVENTORY_CONFLICT)
        if snapshot.observed_at>now: return result(O.REJECTED,R.TIME_CONFLICT)
        if now-snapshot.observed_at>=MAX_REFERENCE_AGE: return result(O.UNKNOWN,R.STALE_REFERENCE)
        events={}; duplicates=0; unresolved=None
        for record in records:
            event=_parse(record); o=event.observation
            if o.observed_at>now: return result(O.REJECTED,R.TIME_CONFLICT)
            resolved=resolve_deployment_reference(snapshot,o.scope,expected_inventory_revision,now)
            state=resolved.outcome
            if state is InventoryOutcome.FUTURE_REFERENCE: return result(O.REJECTED,R.TIME_CONFLICT)
            if state in (InventoryOutcome.UNKNOWN_APPLICATION,InventoryOutcome.UNKNOWN_DEPLOYMENT,InventoryOutcome.LIFECYCLE_UNKNOWN,InventoryOutcome.NOT_ACTIVE):
                unresolved=R.INVENTORY_UNKNOWN
            elif state is InventoryOutcome.STALE_REFERENCE:
                unresolved=unresolved or R.STALE_REFERENCE
            elif state is not InventoryOutcome.REFERENCE_FOUND: return result(O.REJECTED,R.INVENTORY_CONFLICT)
            elif now-o.occurred_at>=MAX_REFERENCE_AGE: unresolved=unresolved or R.STALE_REFERENCE
            if state is InventoryOutcome.REFERENCE_FOUND and o.occurred_at<resolved.deployment.observed_at:
                return result(O.REJECTED,R.TIME_CONFLICT)
            key=_identity(event)
            if key in events:
                if events[key]!=event: return result(O.REJECTED,R.IDENTITY_CONFLICT)
                duplicates+=1
            else: events[key]=event
        if unresolved: return result(O.UNKNOWN,unresolved)
        return result(O.REFERENCE_ACCEPTED,R.REFERENCE_ONLY,tuple(events.values()),duplicates) if events else result(O.NO_OBSERVATIONS,R.REFERENCE_ONLY)
    except (TypeError,ValueError,AttributeError,OverflowError):
        return result(O.REJECTED,R.INVALID_REFERENCE)


def process_application_events(records, envelopes, inventory, expected_inventory_revision, evaluated_at, *, availability=Availability.AVAILABLE):
    normalized=normalize_application_telemetry(records,inventory,expected_inventory_revision,evaluated_at,availability=availability)
    O,R=EventOutcome,EventReason
    def rejected(reason):
        return EventBatchResult(O.REJECTED,reason,normalized.inventory_revision,normalized.evaluated_at)
    try:
        if type(envelopes) is not tuple or len(envelopes)>MAX_EVENTS: return rejected(R.INVALID_REFERENCE)
        if normalized.outcome is not O.REFERENCE_ACCEPTED:
            if envelopes and (not records or normalized.outcome is O.NO_OBSERVATIONS): return rejected(R.EVIDENCE_MISMATCH)
            if sum(len(_copy(x,EventEnvelope).evidence) for x in envelopes)>MAX_BATCH_EVIDENCE_BYTES: return rejected(R.INVALID_REFERENCE)
            return normalized
        expected={_identity(e):e for e in normalized.events}; seen={}; total=0
        for item in envelopes:
            envelope=_copy(item,EventEnvelope); event=envelope.event; key=_identity(event)
            total+=len(envelope.evidence)
            if total>MAX_BATCH_EVIDENCE_BYTES: return rejected(R.INVALID_REFERENCE)
            if expected.get(key)!=event or event_fingerprint(event,expected_inventory_revision)!=envelope.expected_event_sha256 or hashlib.sha256(envelope.evidence).hexdigest()!=event.observation.reported_evidence_sha256:
                return rejected(R.EVIDENCE_MISMATCH)
            if key in seen and seen[key]!=envelope: return rejected(R.IDENTITY_CONFLICT)
            seen[key]=envelope
        if seen.keys()!=expected.keys(): return rejected(R.EVIDENCE_MISMATCH)
        return EventBatchResult(O.REFERENCE_ACCEPTED,R.REFERENCE_ONLY,normalized.inventory_revision,normalized.evaluated_at,normalized.events,normalized.duplicates,True)
    except (TypeError,ValueError,AttributeError,OverflowError):
        return rejected(R.INVALID_REFERENCE)


class ThreatOutcome(str, Enum):
    INDICATORS_PRESENT = 'INDICATORS_PRESENT'
    NO_RECOGNIZED_INDICATORS = 'NO_RECOGNIZED_INDICATORS'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class ThreatReason(str, Enum):
    REFERENCE_ONLY = 'REFERENCE_ONLY'
    EVENT_UNRESOLVED = 'EVENT_UNRESOLVED'
    DOMAIN_UNRESOLVED = 'DOMAIN_UNRESOLVED'
    INVALID_CONTEXT = 'INVALID_CONTEXT'
    CONTEXT_MISMATCH = 'CONTEXT_MISMATCH'


@dataclass(frozen=True, slots=True)
class ApplicationThreatAssessment(ReferenceBoundary):
    outcome: ThreatOutcome
    reason: ThreatReason
    inventory_revision: int
    evaluated_at: datetime
    event_sha256: str | None = None
    indicators: tuple[str, ...] = ()
    compromise_confirmed: bool = field(default=False,init=False)
    exploitability_established: bool = field(default=False,init=False)
    threat_absence_established: bool = field(default=False,init=False)
    evidence_provenance_authenticated: bool = field(default=False,init=False)
    typed_evidence_binding_authenticated: bool = field(default=False,init=False)
    remediation_authorized: bool = field(default=False,init=False)
    event_delivery_performed: bool = field(default=False,init=False)
    runtime_persistence_performed: bool = field(default=False,init=False)

    def __post_init__(self):
        _exact(self.outcome,ThreatOutcome); _exact(self.reason,ThreatReason)
        _integer(self.inventory_revision); object.__setattr__(self,'evaluated_at',_utc(self.evaluated_at))
        O,R=ThreatOutcome,ThreatReason
        resolved=self.outcome in (O.INDICATORS_PRESENT,O.NO_RECOGNIZED_INDICATORS)
        if resolved != (self.reason is R.REFERENCE_ONLY) or resolved != (self.event_sha256 is not None): raise ValueError('Inconsistent threat reference')
        if resolved: _digest(self.event_sha256)
        if type(self.indicators) is not tuple or len(self.indicators)>10 or any(type(x) is not str or x not in _INDICATORS for x in self.indicators): raise ValueError('Invalid indicators')
        if len(set(self.indicators))!=len(self.indicators) or bool(self.indicators)!=(self.outcome is O.INDICATORS_PRESENT): raise ValueError('Inconsistent indicators')
        object.__setattr__(self,'indicators',tuple(sorted(self.indicators)))


_DENIALS=frozenset(('EXPLICIT_DENY','DEFAULT_DENY','VALIDATION_FAILED','CONTENT_CONDITION_FAILED','IDENTITY_DENIED'))
_INDICATORS=frozenset('REQUEST_'+x for x in _DENIALS)|frozenset('INTEGRITY_'+x.value for x in IntegrityIndicator)


def classify_application_threats(records, envelopes, inventory, expected_inventory_revision, evaluated_at, *, availability=Availability.AVAILABLE, request_record=None, route=None, policy_reference=None, policy=None, identity_context=None, integrity_report=None, integrity_baseline=None):
    """Recompute one event's domain assessment; never trust a supplied decision."""
    batch=process_application_events(records,envelopes,inventory,expected_inventory_revision,evaluated_at,availability=availability)
    O,R=ThreatOutcome,ThreatReason
    def result(outcome,reason,fp=None,indicators=()):
        return ApplicationThreatAssessment(outcome,reason,batch.inventory_revision,batch.evaluated_at,fp,indicators)
    if batch.outcome is not EventOutcome.REFERENCE_ACCEPTED:
        outcome={EventOutcome.REJECTED:O.REJECTED,EventOutcome.UNAVAILABLE:O.UNAVAILABLE}.get(batch.outcome,O.UNKNOWN)
        return result(outcome,R.EVENT_UNRESOLVED)
    if len(batch.events)!=1: return result(O.REJECTED,R.INVALID_CONTEXT)
    event=batch.events[0]; obs=event.observation; now=batch.evaluated_at
    try:
        if event.kind is EventKind.REQUEST_POLICY:
            if integrity_report is not None or integrity_baseline is not None: return result(O.REJECTED,R.INVALID_CONTEXT)
            if request_record is None or route is None or policy_reference is None: return result(O.UNKNOWN,R.DOMAIN_UNRESOLVED)
            norm=normalize_application_request(request_record,route,policy_reference,inventory,expected_inventory_revision,now)
            if norm.outcome is not RequestOutcome.REFERENCE_NORMALIZED:
                state={RequestOutcome.REJECTED:O.REJECTED,RequestOutcome.UNAVAILABLE:O.UNAVAILABLE}.get(norm.outcome,O.UNKNOWN)
                return result(state,R.DOMAIN_UNRESOLVED)
            req=norm.request
            if req.route.scope!=obs.scope or req.request_id!=event.subject_reference or req.occurred_at!=obs.occurred_at or req.observed_at>obs.observed_at: return result(O.REJECTED,R.CONTEXT_MISMATCH)
            if identity_context is not None:
                identity_context=_copy(identity_context,RequestIdentityContext)
                if identity_context.observed_at>obs.observed_at: return result(O.REJECTED,R.CONTEXT_MISMATCH)
            assessed=assess_application_request_policy(request_record,route,policy_reference,inventory,expected_inventory_revision,now,policy=policy,identity_context=identity_context)
            if assessed.outcome is RequestOutcome.DENIED_REFERENCE:
                if assessed.reason.value not in _DENIALS: return result(O.REJECTED,R.INVALID_CONTEXT)
                indicators=('REQUEST_'+assessed.reason.value,)
            elif assessed.outcome is RequestOutcome.REVIEWABLE_REFERENCE: indicators=()
            else: return result({RequestOutcome.REJECTED:O.REJECTED,RequestOutcome.UNAVAILABLE:O.UNAVAILABLE}.get(assessed.outcome,O.UNKNOWN),R.DOMAIN_UNRESOLVED)
        else:
            if any(x is not None for x in (request_record,route,policy_reference,policy,identity_context)): return result(O.REJECTED,R.INVALID_CONTEXT)
            if integrity_report is None: return result(O.UNAVAILABLE,R.DOMAIN_UNRESOLVED)
            report=_snapshot(integrity_report)
            if report.scope!=obs.scope or report.dependency_manifest_id!=event.subject_reference or report.observed_at!=obs.occurred_at: return result(O.REJECTED,R.CONTEXT_MISMATCH)
            assessed=assess_application_integrity(report,integrity_baseline,inventory,expected_inventory_revision,now)
            if assessed.outcome is IntegrityOutcome.INDICATORS_PRESENT: indicators=tuple('INTEGRITY_'+x.indicator.value for x in assessed.findings)
            elif assessed.outcome is IntegrityOutcome.MATCH_REPORTED: indicators=()
            else: return result({IntegrityOutcome.REJECTED:O.REJECTED,IntegrityOutcome.UNAVAILABLE:O.UNAVAILABLE}.get(assessed.outcome,O.UNKNOWN),R.DOMAIN_UNRESOLVED)
        return result(O.INDICATORS_PRESENT if indicators else O.NO_RECOGNIZED_INDICATORS,R.REFERENCE_ONLY,event_fingerprint(event,expected_inventory_revision),indicators)
    except (TypeError,ValueError,AttributeError,OverflowError):
        return result(O.REJECTED,R.INVALID_CONTEXT)
