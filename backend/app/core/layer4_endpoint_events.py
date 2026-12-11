"""Bounded offline evidence integrity checks; no collection, persistence or delivery."""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from hashlib import sha256
from hmac import compare_digest
import json

from backend.app.models.layer4_endpoint_models import (
    ObservationReference, ReferenceBoundary, _exact, _integer, _utc, _digest,
)
from backend.app.core.layer4_asset_inventory import _inventory, _boundary
from backend.app.core.layer4_endpoint_telemetry import (
    NormalizedTelemetry, TelemetryOutcome, TelemetryAvailability, TelemetryReason,
    MAX_TELEMETRY_RECORDS, normalize_endpoint_telemetry,
)
from backend.app.core.layer4_process_monitoring import _observation, _raw

MAX_EVIDENCE_BYTES = 65536
MAX_BATCH_EVIDENCE_BYTES = 4 * 1024 * 1024


class EventOutcome(str, Enum):
    REFERENCE_ACCEPTED = "REFERENCE_ACCEPTED"
    UNKNOWN = "UNKNOWN"
    UNAVAILABLE = "UNAVAILABLE"
    REJECTED = "REJECTED"


class EventReason(str, Enum):
    REFERENCE_ONLY = "REFERENCE_ONLY"
    NO_OBSERVATIONS = "NO_OBSERVATIONS"
    SOURCE_UNKNOWN = "SOURCE_UNKNOWN"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    UPSTREAM_REJECTED = "UPSTREAM_REJECTED"
    INVALID_REFERENCE = "INVALID_REFERENCE"
    CONTEXT_MISMATCH = "CONTEXT_MISMATCH"
    TELEMETRY_REVALIDATION_FAILED = "TELEMETRY_REVALIDATION_FAILED"
    OBSERVATION_BINDING_MISMATCH = "OBSERVATION_BINDING_MISMATCH"
    METADATA_DIGEST_MISMATCH = "METADATA_DIGEST_MISMATCH"
    EVIDENCE_DIGEST_MISMATCH = "EVIDENCE_DIGEST_MISMATCH"
    CONFLICTING_EVENT_ID = "CONFLICTING_EVENT_ID"
    CONFLICTING_EVIDENCE_REFERENCE = "CONFLICTING_EVIDENCE_REFERENCE"
    CAPACITY_EXCEEDED = "CAPACITY_EXCEEDED"


def observation_fingerprint(observation, inventory_revision):
    """Schema-versioned canonical SHA-256 of metadata, not a signature."""
    item = _observation(observation)
    _integer(inventory_revision)
    payload = {"schema": "vyurax.layer4.event.v1", "inventory_revision": inventory_revision,
               "observation": _raw(item)}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    return sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class EvidenceEnvelope(ReferenceBoundary):
    observation: ObservationReference
    evidence: bytes = field(repr=False)
    expected_observation_sha256: str

    def __post_init__(self):
        object.__setattr__(self, "observation", _observation(self.observation))
        if type(self.evidence) is not bytes or not 1 <= len(self.evidence) <= MAX_EVIDENCE_BYTES:
            raise ValueError("Invalid bounded evidence")
        _digest(self.expected_observation_sha256)


@dataclass(frozen=True, slots=True)
class AcceptedEndpointEvent(ReferenceBoundary):
    observation: ObservationReference
    inventory_revision: int
    observation_sha256: str

    def __post_init__(self):
        item = _observation(self.observation)
        _integer(self.inventory_revision)
        _digest(self.observation_sha256)
        if not compare_digest(self.observation_sha256,
                              observation_fingerprint(item, self.inventory_revision)):
            raise ValueError("Invalid metadata fingerprint")
        object.__setattr__(self, "observation", item)


@dataclass(frozen=True, slots=True)
class EndpointEventResult(ReferenceBoundary):
    outcome: EventOutcome
    reason: EventReason
    inventory_revision: int
    evaluated_at: datetime
    events: tuple[AcceptedEndpointEvent, ...] = ()
    duplicates: int = 0
    durable_deduplication_established: bool = field(default=False, init=False)
    runtime_persistence_performed: bool = field(default=False, init=False)
    event_delivery_performed: bool = field(default=False, init=False)
    evidence_provenance_authenticated: bool = field(default=False, init=False)

    def __post_init__(self):
        _exact(self.outcome, EventOutcome)
        _exact(self.reason, EventReason)
        _integer(self.inventory_revision)
        object.__setattr__(self, "evaluated_at", _utc(self.evaluated_at))
        if type(self.events) is not tuple or len(self.events) > MAX_TELEMETRY_RECORDS:
            raise ValueError("Invalid event inventory")
        if type(self.duplicates) is not int or not 0 <= self.duplicates <= MAX_TELEMETRY_RECORDS - len(self.events):
            raise ValueError("Invalid duplicate count")
        if self.outcome is EventOutcome.REFERENCE_ACCEPTED:
            if not self.events or self.reason is not EventReason.REFERENCE_ONLY:
                raise ValueError("Inconsistent accepted result")
        elif self.events or self.duplicates:
            raise ValueError("Non-accepted result contains events")
        copied = []
        for event in self.events:
            _exact(event, AcceptedEndpointEvent)
            _boundary(event)
            if event.inventory_revision != self.inventory_revision:
                raise ValueError("Event inventory revision mismatch")
            copied.append(AcceptedEndpointEvent(event.observation, event.inventory_revision,
                                                event.observation_sha256))
        object.__setattr__(self, "events", tuple(copied))


def process_endpoint_events(envelopes, telemetry, inventory, evaluated_at):
    """Revalidate normalized telemetry and supplied evidence, atomically per batch.

    Evidence bytes must be bounded, non-secret caller-supplied laboratory data.
    Matching hashes establish consistency only, never source authentication.
    No raw bytes are retained in returned events. Deduplication is batch-local.
    """
    now = _utc(evaluated_at)
    snapshot = _inventory(inventory)
    O, R = EventOutcome, EventReason

    def result(outcome, reason, events=(), duplicates=0):
        return EndpointEventResult(outcome, reason, snapshot.revision, now, events, duplicates)

    def reject(reason):
        return result(O.REJECTED, reason)

    try:
        _exact(telemetry, NormalizedTelemetry)
        _boundary(telemetry)
        _integer(telemetry.inventory_revision)
        if telemetry.inventory_revision != snapshot.revision or _utc(telemetry.evaluated_at) != now:
            return reject(R.CONTEXT_MISMATCH)
        if snapshot.observed_at > now:
            return reject(R.CONTEXT_MISMATCH)
        if type(envelopes) is not tuple or len(envelopes) > MAX_TELEMETRY_RECORDS:
            return reject(R.CAPACITY_EXCEEDED)
        if type(telemetry.observations) is not tuple or len(telemetry.observations) > MAX_TELEMETRY_RECORDS:
            return reject(R.INVALID_REFERENCE)
        upstream = NormalizedTelemetry(telemetry.outcome, telemetry.reason, telemetry.availability,
                                       telemetry.inventory_revision, now,
                                       tuple(_observation(x) for x in telemetry.observations))
        if upstream.outcome is not TelemetryOutcome.REFERENCE_NORMALIZED:
            if envelopes:
                return reject(R.OBSERVATION_BINDING_MISMATCH)
            if upstream.outcome is TelemetryOutcome.REJECTED:
                return reject(R.UPSTREAM_REJECTED)
            states = {
                TelemetryOutcome.NO_OBSERVATIONS: (TelemetryAvailability.AVAILABLE, TelemetryReason.EMPTY_BATCH, O.UNKNOWN, R.NO_OBSERVATIONS),
                TelemetryOutcome.SOURCE_UNKNOWN: (TelemetryAvailability.UNKNOWN, TelemetryReason.SOURCE_UNKNOWN, O.UNKNOWN, R.SOURCE_UNKNOWN),
                TelemetryOutcome.SOURCE_UNAVAILABLE: (TelemetryAvailability.UNAVAILABLE, TelemetryReason.SOURCE_UNAVAILABLE, O.UNAVAILABLE, R.SOURCE_UNAVAILABLE),
            }
            state = states.get(upstream.outcome)
            if state is None or state[:2] != (upstream.availability, upstream.reason):
                return reject(R.INVALID_REFERENCE)
            return result(*state[2:])
        first = upstream.observations[0]
        checked = normalize_endpoint_telemetry(tuple(_raw(x) for x in upstream.observations),
                                               upstream.availability, first.source_reference, first.origin,
                                               snapshot, snapshot.revision, now)
        if checked != upstream:
            return reject(R.TELEMETRY_REVALIDATION_FAILED)
        if len(envelopes) != len(upstream.observations):
            return reject(R.OBSERVATION_BINDING_MISMATCH)
        copies = []
        total = 0
        for supplied, observation in zip(envelopes, upstream.observations):
            _exact(supplied, EvidenceEnvelope)
            _boundary(supplied)
            item = EvidenceEnvelope(supplied.observation, supplied.evidence,
                                    supplied.expected_observation_sha256)
            if item.observation != observation:
                return reject(R.OBSERVATION_BINDING_MISMATCH)
            total += len(item.evidence)
            if total > MAX_BATCH_EVIDENCE_BYTES:
                return reject(R.CAPACITY_EXCEEDED)
            copies.append(item)
        events = {}
        evidence_refs = {}
        duplicates = 0
        for item in copies:
            obs = item.observation
            fingerprint = observation_fingerprint(obs, snapshot.revision)
            if not compare_digest(fingerprint, item.expected_observation_sha256):
                return reject(R.METADATA_DIGEST_MISMATCH)
            if not compare_digest(sha256(item.evidence).hexdigest(), obs.reported_evidence_sha256):
                return reject(R.EVIDENCE_DIGEST_MISMATCH)
            scope = (obs.asset.issuer_reference, obs.source_reference)
            key = (*scope, obs.event_id)
            reference = (*scope, obs.evidence_reference)
            if key in events:
                if events[key].observation_sha256 != fingerprint:
                    return reject(R.CONFLICTING_EVENT_ID)
                duplicates += 1
                continue
            if reference in evidence_refs and evidence_refs[reference] != obs.reported_evidence_sha256:
                return reject(R.CONFLICTING_EVIDENCE_REFERENCE)
            evidence_refs[reference] = obs.reported_evidence_sha256
            events[key] = AcceptedEndpointEvent(obs, snapshot.revision, fingerprint)
        return result(O.REFERENCE_ACCEPTED, R.REFERENCE_ONLY, tuple(events.values()), duplicates)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return reject(R.INVALID_REFERENCE)
