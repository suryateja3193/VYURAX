"""Bounded Layer 6 synthetic evidence processing and advisory threat classification."""
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from enum import Enum
from hashlib import sha256
import json

from backend.app.models.layer6_data_models import (
    ReferenceBoundary, ObservationReference, ObservationOrigin, DestinationCategory,
    ProtectionReference, IntegrityReference, _copy, _set, _exact, _integer, _utc, _digest,
)
from backend.app.core.layer6_data_inventory import (
    _inventory, InventoryOutcome, resolve_data_asset_reference, resolve_data_copy_reference,
)
from backend.app.core.layer6_data_policy import (
    PolicyOutcome, PolicyReason, evaluate_data_access_reference,
)
from backend.app.core.layer6_data_protection import (
    ProtectionBaseline, ProtectionOutcome, ProtectionFinding, assess_data_protection_reference,
)

MAX_EVENTS = 256
MAX_EVIDENCE_BYTES = 16384
MAX_REFERENCE_AGE = timedelta(seconds=300)


class Availability(str, Enum):
    AVAILABLE = 'AVAILABLE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'


class EventKind(str, Enum):
    ACCESS_POLICY = 'ACCESS_POLICY'
    DATA_PROTECTION = 'DATA_PROTECTION'


@dataclass(frozen=True, slots=True)
class DataEventReference(ReferenceBoundary):
    observation: ObservationReference
    kind: EventKind
    expected_storage_revision: int | None = None

    def __post_init__(self):
        _set(self, 'observation', _copy(self.observation, ObservationReference))
        _exact(self.kind, EventKind)
        has_copy = self.observation.access.copy_scope is not None
        if has_copy != (self.expected_storage_revision is not None):
            raise ValueError('Storage revision and copy scope must be paired')
        if has_copy:
            _integer(self.expected_storage_revision)
        if self.kind is EventKind.DATA_PROTECTION and not has_copy:
            raise ValueError('Protection event requires copy scope')


def event_fingerprint(event, inventory_revision):
    event = _copy(event, DataEventReference)
    _integer(inventory_revision)
    def encode(value):
        if type(value) is datetime:
            return _utc(value).isoformat()
        raise TypeError('Unsupported metadata')
    payload = json.dumps(dict(schema=1, inventory_revision=inventory_revision, event=asdict(event)),
                         sort_keys=True, separators=(',', ':'), default=encode, allow_nan=False)
    return sha256(payload.encode('utf-8')).hexdigest()


@dataclass(frozen=True, slots=True)
class EventEnvelope(ReferenceBoundary):
    event: DataEventReference
    evidence: bytes = field(repr=False)
    expected_event_sha256: str

    def __post_init__(self):
        _set(self, 'event', _copy(self.event, DataEventReference))
        _exact(self.evidence, bytes)
        if not 1 <= len(self.evidence) <= MAX_EVIDENCE_BYTES:
            raise ValueError('Evidence outside synthetic size bounds')
        _digest(self.expected_event_sha256)


class EventOutcome(str, Enum):
    REFERENCE_ACCEPTED = 'REFERENCE_ACCEPTED'
    NO_OBSERVATIONS = 'NO_OBSERVATIONS'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class EventReason(str, Enum):
    REFERENCES_VALIDATED = 'REFERENCES_VALIDATED'
    NO_OBSERVATIONS = 'NO_OBSERVATIONS'
    SOURCE_UNKNOWN = 'SOURCE_UNKNOWN'
    SOURCE_UNAVAILABLE = 'SOURCE_UNAVAILABLE'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    SYNTHETIC_EVIDENCE_REQUIRED = 'SYNTHETIC_EVIDENCE_REQUIRED'
    INVENTORY_UNRESOLVED = 'INVENTORY_UNRESOLVED'
    FUTURE_REFERENCE = 'FUTURE_REFERENCE'
    STALE_REFERENCE = 'STALE_REFERENCE'
    EVIDENCE_MISMATCH = 'EVIDENCE_MISMATCH'
    EVENT_FINGERPRINT_MISMATCH = 'EVENT_FINGERPRINT_MISMATCH'
    IDENTITY_CONFLICT = 'IDENTITY_CONFLICT'


def _identity(event):
    o = event.observation
    return (o.access.policy.scope.asset.issuer_reference, o.source_reference, o.event_id)


@dataclass(frozen=True, slots=True)
class EventBatchResult(ReferenceBoundary):
    outcome: EventOutcome
    reason: EventReason
    evaluated_at: datetime
    inventory_revision: int
    events: tuple[DataEventReference, ...] = ()

    def __post_init__(self):
        _exact(self.outcome, EventOutcome)
        _exact(self.reason, EventReason)
        expected = {EventReason.REFERENCES_VALIDATED: EventOutcome.REFERENCE_ACCEPTED,
            EventReason.NO_OBSERVATIONS: EventOutcome.NO_OBSERVATIONS,
            EventReason.SOURCE_UNKNOWN: EventOutcome.UNKNOWN,
            EventReason.SOURCE_UNAVAILABLE: EventOutcome.UNAVAILABLE,
            EventReason.STALE_REFERENCE: EventOutcome.UNKNOWN}
        if self.reason is EventReason.INVENTORY_UNRESOLVED:
            if self.outcome not in (EventOutcome.UNKNOWN, EventOutcome.REJECTED):
                raise ValueError('Inventory outcome conflict')
        elif self.outcome is not expected.get(self.reason, EventOutcome.REJECTED):
            raise ValueError('Event outcome conflict')
        _set(self, 'evaluated_at', _utc(self.evaluated_at))
        _integer(self.inventory_revision)
        _exact(self.events, tuple)
        if len(self.events) > MAX_EVENTS:
            raise ValueError('Event count exceeded')
        events = tuple(_copy(e, DataEventReference) for e in self.events)
        if len({_identity(e) for e in events}) != len(events):
            raise ValueError('Duplicate output identity')
        if self.outcome is EventOutcome.REFERENCE_ACCEPTED:
            if not events or self.reason is not EventReason.REFERENCES_VALIDATED:
                raise ValueError('Invalid accepted batch')
        elif events or self.reason is EventReason.REFERENCES_VALIDATED:
            raise ValueError('Nonaccepted batch cannot contain events')
        _set(self, 'events', events)


def process_data_events(envelopes, inventory, expected_inventory_revision, evaluated_at,
                        *, availability=Availability.AVAILABLE):
    """Validate detached typed telemetry and synthetic non-sensitive evidence, not live data."""
    evaluated_at = _utc(evaluated_at)
    _integer(expected_inventory_revision)
    O, R = EventOutcome, EventReason
    def result(outcome, reason, events=()):
        return EventBatchResult(outcome, reason, evaluated_at, expected_inventory_revision, events)
    try:
        _exact(availability, Availability)
        if availability is Availability.UNKNOWN:
            return result(O.UNKNOWN, R.SOURCE_UNKNOWN)
        if availability is Availability.UNAVAILABLE:
            return result(O.UNAVAILABLE, R.SOURCE_UNAVAILABLE)
        _exact(envelopes, tuple)
        if len(envelopes) > MAX_EVENTS:
            return result(O.REJECTED, R.INVALID_REFERENCE)
        if inventory is None:
            return result(O.UNKNOWN, R.INVENTORY_UNRESOLVED)
        inventory = _inventory(inventory)
        if inventory.revision != expected_inventory_revision:
            return result(O.REJECTED, R.INVENTORY_UNRESOLVED)
        if inventory.observed_at > evaluated_at:
            return result(O.REJECTED, R.FUTURE_REFERENCE)
        if evaluated_at - inventory.observed_at >= MAX_REFERENCE_AGE:
            return result(O.UNKNOWN, R.STALE_REFERENCE)
        seen = {}
        for raw in envelopes:
            envelope = _copy(raw, EventEnvelope)
            event = envelope.event
            o, a = event.observation, event.observation.access
            if o.origin is not ObservationOrigin.SYNTHETIC_LABORATORY:
                return result(O.REJECTED, R.SYNTHETIC_EVIDENCE_REQUIRED)
            if o.observed_at > evaluated_at or inventory.observed_at > o.occurred_at:
                return result(O.REJECTED, R.FUTURE_REFERENCE)
            if evaluated_at - o.occurred_at >= MAX_REFERENCE_AGE:
                return result(O.UNKNOWN, R.STALE_REFERENCE)
            ref = a.policy
            if a.copy_scope is None:
                resolution = resolve_data_asset_reference(inventory, ref.scope, ref.classification_id,
                    ref.classification_revision, expected_inventory_revision, evaluated_at)
            else:
                resolution = resolve_data_copy_reference(inventory, a.copy_scope, ref.classification_id,
                    ref.classification_revision, event.expected_storage_revision, expected_inventory_revision, evaluated_at)
            if resolution.outcome is not InventoryOutcome.REFERENCE_FOUND:
                return result(O.UNKNOWN, R.INVENTORY_UNRESOLVED)
            if sha256(envelope.evidence).hexdigest() != o.reported_evidence_sha256:
                return result(O.REJECTED, R.EVIDENCE_MISMATCH)
            if event_fingerprint(event, expected_inventory_revision) != envelope.expected_event_sha256:
                return result(O.REJECTED, R.EVENT_FINGERPRINT_MISMATCH)
            identity = _identity(event)
            if identity in seen and seen[identity] != event:
                return result(O.REJECTED, R.IDENTITY_CONFLICT)
            seen[identity] = event
        if not seen:
            return result(O.NO_OBSERVATIONS, R.NO_OBSERVATIONS)
        return result(O.REFERENCE_ACCEPTED, R.REFERENCES_VALIDATED, tuple(seen[k] for k in sorted(seen)))
    except (TypeError, ValueError, AttributeError, OverflowError):
        return result(O.REJECTED, R.INVALID_REFERENCE)


class ThreatOutcome(str, Enum):
    INDICATORS_PRESENT = 'INDICATORS_PRESENT'
    NO_RECOGNIZED_INDICATORS = 'NO_RECOGNIZED_INDICATORS'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class ThreatReason(str, Enum):
    ADVISORY_INDICATORS = 'ADVISORY_INDICATORS'
    REFERENCE_MATCH = 'REFERENCE_MATCH'
    EVENT_UNRESOLVED = 'EVENT_UNRESOLVED'
    SINGLE_EVENT_REQUIRED = 'SINGLE_EVENT_REQUIRED'
    CONTEXT_UNRESOLVED = 'CONTEXT_UNRESOLVED'
    CONTEXT_CONFLICT = 'CONTEXT_CONFLICT'


class ThreatIndicator(str, Enum):
    POLICY_DENIAL = 'POLICY_DENIAL'
    PURPOSE_CLASSIFICATION_OR_DESTINATION_RULE_MISMATCH = 'PURPOSE_CLASSIFICATION_OR_DESTINATION_RULE_MISMATCH'
    EXTERNAL_DESTINATION_DENIAL = 'EXTERNAL_DESTINATION_DENIAL'
    CONTEXT_DENIAL = 'CONTEXT_DENIAL'
    REPORTED_BYTE_LIMIT = 'REPORTED_BYTE_LIMIT'
    RETENTION_RESTRICTION = 'RETENTION_RESTRICTION'
    PROTECTION_INCONSISTENCY = 'PROTECTION_INCONSISTENCY'
    KEY_LIFECYCLE_OR_REFERENCE_ISSUE = 'KEY_LIFECYCLE_OR_REFERENCE_ISSUE'
    INTEGRITY_DISCREPANCY = 'INTEGRITY_DISCREPANCY'


@dataclass(frozen=True, slots=True)
class DataThreatAssessment(ReferenceBoundary):
    outcome: ThreatOutcome
    reason: ThreatReason
    evaluated_at: datetime
    inventory_revision: int
    event_sha256: str | None = None
    indicators: tuple[ThreatIndicator, ...] = ()

    def __post_init__(self):
        _exact(self.outcome, ThreatOutcome)
        _exact(self.reason, ThreatReason)
        expected = {ThreatReason.ADVISORY_INDICATORS: (ThreatOutcome.INDICATORS_PRESENT,),
            ThreatReason.REFERENCE_MATCH: (ThreatOutcome.NO_RECOGNIZED_INDICATORS,),
            ThreatReason.SINGLE_EVENT_REQUIRED: (ThreatOutcome.REJECTED,),
            ThreatReason.CONTEXT_CONFLICT: (ThreatOutcome.REJECTED,)}
        if self.outcome not in expected.get(self.reason, (ThreatOutcome.UNKNOWN, ThreatOutcome.UNAVAILABLE, ThreatOutcome.REJECTED)):
            raise ValueError('Threat outcome conflict')
        _set(self, 'evaluated_at', _utc(self.evaluated_at))
        _integer(self.inventory_revision)
        _exact(self.indicators, tuple)
        for item in self.indicators:
            _exact(item, ThreatIndicator)
        if len(set(self.indicators)) != len(self.indicators):
            raise ValueError('Duplicate indicators')
        if self.outcome in (ThreatOutcome.INDICATORS_PRESENT, ThreatOutcome.NO_RECOGNIZED_INDICATORS):
            _digest(self.event_sha256)
            if bool(self.indicators) != (self.outcome is ThreatOutcome.INDICATORS_PRESENT):
                raise ValueError('Indicator outcome conflict')
        elif self.event_sha256 is not None or self.indicators:
            raise ValueError('Unresolved assessment exposes references')


def classify_data_threat(envelopes, inventory, expected_inventory_revision, evaluated_at, *,
        availability=Availability.AVAILABLE, policy=None, context_assessments=(), retention=None,
        protection=None, integrity=None, baseline=None, expected_baseline_revision=None):
    """Recompute the relevant assessment; caller-supplied verdicts are never accepted."""
    evaluated_at = _utc(evaluated_at)
    _integer(expected_inventory_revision)
    O, R, I = ThreatOutcome, ThreatReason, ThreatIndicator
    def result(outcome, reason, event=None, indicators=()):
        return DataThreatAssessment(outcome, reason, evaluated_at, expected_inventory_revision,
            event_fingerprint(event, expected_inventory_revision) if event is not None else None, tuple(indicators))
    batch = process_data_events(envelopes, inventory, expected_inventory_revision, evaluated_at, availability=availability)
    if batch.outcome is not EventOutcome.REFERENCE_ACCEPTED:
        return result({EventOutcome.REJECTED: O.REJECTED, EventOutcome.UNAVAILABLE: O.UNAVAILABLE}.get(batch.outcome, O.UNKNOWN), R.EVENT_UNRESOLVED)
    if len(batch.events) != 1:
        return result(O.REJECTED, R.SINGLE_EVENT_REQUIRED)
    event = batch.events[0]
    access = event.observation.access
    indicators = []
    try:
        if event.kind is EventKind.ACCESS_POLICY:
            if any(x is not None for x in (protection, integrity, baseline, expected_baseline_revision)):
                return result(O.REJECTED, R.CONTEXT_CONFLICT)
            assessment = evaluate_data_access_reference(access, policy, inventory, expected_inventory_revision,
                evaluated_at, context_assessments=context_assessments, retention=retention,
                expected_storage_revision=event.expected_storage_revision)
            if assessment.outcome is PolicyOutcome.DENIED_REFERENCE:
                indicators.append(I.POLICY_DENIAL)
                extra = {PolicyReason.DEFAULT_DENY: I.PURPOSE_CLASSIFICATION_OR_DESTINATION_RULE_MISMATCH,
                    PolicyReason.CONTEXT_DENIED: I.CONTEXT_DENIAL, PolicyReason.CONTEXT_MISMATCH: I.CONTEXT_DENIAL,
                    PolicyReason.BYTE_LIMIT: I.REPORTED_BYTE_LIMIT, PolicyReason.RETENTION_RESTRICTED: I.RETENTION_RESTRICTION}
                if assessment.reason in extra:
                    indicators.append(extra[assessment.reason])
                if access.destination is DestinationCategory.OTHER_EXTERNAL:
                    indicators.append(I.EXTERNAL_DESTINATION_DENIAL)
            elif assessment.outcome is not PolicyOutcome.REVIEWABLE_REFERENCE:
                return result({PolicyOutcome.REJECTED: O.REJECTED, PolicyOutcome.UNAVAILABLE: O.UNAVAILABLE}.get(assessment.outcome, O.UNKNOWN), R.CONTEXT_UNRESOLVED)
        else:
            if policy is not None or context_assessments != () or retention is not None:
                return result(O.REJECTED, R.CONTEXT_CONFLICT)
            if any(x is None for x in (protection, integrity, baseline, expected_baseline_revision)):
                return result(O.UNKNOWN, R.CONTEXT_UNRESOLVED)
            protection = _copy(protection, ProtectionReference)
            integrity = _copy(integrity, IntegrityReference)
            baseline = _copy(baseline, ProtectionBaseline)
            if (baseline.policy != access.policy or baseline.scope != access.copy_scope
                    or baseline.storage_revision != event.expected_storage_revision
                    or max(protection.observed_at, integrity.observed_at, baseline.effective_at) > event.observation.occurred_at):
                return result(O.REJECTED, R.CONTEXT_CONFLICT)
            assessment = assess_data_protection_reference(protection, integrity, baseline, inventory,
                expected_inventory_revision, expected_baseline_revision, evaluated_at)
            if assessment.outcome is ProtectionOutcome.INDICATORS_PRESENT:
                findings = set(assessment.findings)
                if findings & {ProtectionFinding.PROTECTION_ABSENT_REPORTED, ProtectionFinding.PROFILE_MISMATCH}:
                    indicators.append(I.PROTECTION_INCONSISTENCY)
                if findings & {ProtectionFinding.KEY_REFERENCE_MISMATCH, ProtectionFinding.KEY_INACTIVE,
                        ProtectionFinding.KEY_REVOKED, ProtectionFinding.KEY_RETIRED}:
                    indicators.append(I.KEY_LIFECYCLE_OR_REFERENCE_ISSUE)
                if ProtectionFinding.DIGEST_MISMATCH in findings:
                    indicators.append(I.INTEGRITY_DISCREPANCY)
                if not indicators:
                    return result(O.UNKNOWN, R.CONTEXT_UNRESOLVED)
            elif assessment.outcome is not ProtectionOutcome.MATCH_REPORTED:
                return result({ProtectionOutcome.REJECTED: O.REJECTED, ProtectionOutcome.UNAVAILABLE: O.UNAVAILABLE}.get(assessment.outcome, O.UNKNOWN), R.CONTEXT_UNRESOLVED)
        return result(O.INDICATORS_PRESENT if indicators else O.NO_RECOGNIZED_INDICATORS,
            R.ADVISORY_INDICATORS if indicators else R.REFERENCE_MATCH, event, indicators)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return result(O.REJECTED, R.CONTEXT_CONFLICT)
