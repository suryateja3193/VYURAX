"""Reference-only Layer 3 identity telemetry.

The processor accepts typed, non-secret reference observations.
It does not authenticate sources, classify threats, access runtime
databases, publish security events, or authorize defensive actions.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from hashlib import sha256
from hmac import compare_digest
import json
import re

from backend.app.core.layer3_rbac_abac import IdentityKey
from backend.app.core.layer3_identity_inventory import IdentityNotFoundError


MAX_EVENTS = 256
MAX_REVISION = 2**63 - 1
MAX_AGE_SECONDS = 300
SCHEMA_VERSION = 1


class IdentityEventCategory(str, Enum):
    AUTHENTICATION = "AUTHENTICATION"
    AUTHORIZATION = "AUTHORIZATION"
    LIFECYCLE = "LIFECYCLE"
    PRIVILEGE = "PRIVILEGE"
    SESSION = "SESSION"
    POLICY_VALIDATION = "POLICY_VALIDATION"


class IdentityEventOutcome(str, Enum):
    OBSERVED = "OBSERVED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    DENIED = "DENIED"
    CHANGED = "CHANGED"
    UNKNOWN = "UNKNOWN"


class TelemetryAvailability(str, Enum):
    AVAILABLE = "AVAILABLE"
    UNKNOWN = "UNKNOWN"
    UNAVAILABLE = "UNAVAILABLE"


class IdentityResolution(str, Enum):
    KNOWN_REFERENCE = "KNOWN_REFERENCE"
    UNKNOWN_REFERENCE = "UNKNOWN_REFERENCE"


class ProcessingOutcome(str, Enum):
    REFERENCE_ACCEPTED = "REFERENCE_ACCEPTED"
    REJECTED = "REJECTED"
    NO_TELEMETRY = "NO_TELEMETRY"


class ProcessingReason(str, Enum):
    REFERENCE_ONLY = "REFERENCE_ONLY"
    NO_OBSERVATIONS = "NO_OBSERVATIONS"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    INTEGRITY_MISMATCH = "INTEGRITY_MISMATCH"
    INVENTORY_REVISION_MISMATCH = "INVENTORY_REVISION_MISMATCH"
    FUTURE_OBSERVATION = "FUTURE_OBSERVATION"
    STALE_OBSERVATION = "STALE_OBSERVATION"
    CONFLICTING_EVENT_ID = "CONFLICTING_EVENT_ID"


def _reference(value):
    if (
        type(value) is not str
        or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}",
            value,
        ) is None
    ):
        raise ValueError("Invalid bounded reference")


def _revision(value):
    if type(value) is not int or not 1 <= value <= MAX_REVISION:
        raise ValueError("Invalid inventory revision")


def _time(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware datetime required")


def _canonical_time(value):
    return value.astimezone(timezone.utc).isoformat(
        timespec="microseconds"
    )


@dataclass(frozen=True, slots=True)
class IdentityTelemetryEvent:
    event_id: str
    origin_reference: str
    subject: IdentityKey
    correlation_reference: str
    category: IdentityEventCategory
    outcome: IdentityEventOutcome
    inventory_revision: int
    occurred_at: datetime
    observed_at: datetime
    evidence_reference: str

    def __post_init__(self):
        for value in (
            self.event_id,
            self.origin_reference,
            self.correlation_reference,
            self.evidence_reference,
        ):
            _reference(value)

        if type(self.subject) is not IdentityKey:
            raise ValueError("Invalid identity reference")

        _reference(self.subject.issuer_reference)
        _reference(self.subject.identity_id)

        if type(self.category) is not IdentityEventCategory:
            raise ValueError("Invalid event category")

        if type(self.outcome) is not IdentityEventOutcome:
            raise ValueError("Invalid event outcome")

        _revision(self.inventory_revision)
        _time(self.occurred_at)
        _time(self.observed_at)

        if self.observed_at < self.occurred_at:
            raise ValueError("Observation precedes occurrence")


def event_fingerprint(event):
    if type(event) is not IdentityTelemetryEvent:
        raise ValueError("Invalid identity telemetry event")

    canonical = {
        "schema_version": SCHEMA_VERSION,
        "event_id": event.event_id,
        "origin_reference": event.origin_reference,
        "subject": {
            "issuer_reference": event.subject.issuer_reference,
            "identity_id": event.subject.identity_id,
        },
        "correlation_reference": event.correlation_reference,
        "category": event.category.value,
        "outcome": event.outcome.value,
        "inventory_revision": event.inventory_revision,
        "occurred_at": _canonical_time(event.occurred_at),
        "observed_at": _canonical_time(event.observed_at),
        "evidence_reference": event.evidence_reference,
    }

    encoded = json.dumps(
        canonical,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    return sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class TelemetryEnvelope:
    event: IdentityTelemetryEvent
    expected_sha256: str

    def __post_init__(self):
        if type(self.event) is not IdentityTelemetryEvent:
            raise ValueError("Invalid event envelope")

        if (
            type(self.expected_sha256) is not str
            or re.fullmatch(
                r"[0-9a-f]{64}",
                self.expected_sha256,
            ) is None
        ):
            raise ValueError("Invalid integrity reference")


@dataclass(frozen=True, slots=True)
class AcceptedIdentityObservation:
    event: IdentityTelemetryEvent
    sha256: str
    identity_resolution: IdentityResolution


@dataclass(frozen=True, slots=True)
class IdentityTelemetryBatch:
    availability: TelemetryAvailability
    events: tuple[TelemetryEnvelope, ...] = ()

    def __post_init__(self):
        if type(self.availability) is not TelemetryAvailability:
            raise ValueError("Invalid telemetry availability")

        if (
            type(self.events) is not tuple
            or len(self.events) > MAX_EVENTS
            or any(type(item) is not TelemetryEnvelope for item in self.events)
        ):
            raise ValueError("Invalid bounded telemetry collection")

        if (
            self.availability is not TelemetryAvailability.AVAILABLE
            and self.events
        ):
            raise ValueError("Conflicting availability and observations")

        if (
            self.availability is TelemetryAvailability.AVAILABLE
            and not self.events
        ):
            raise ValueError("Available telemetry requires observations")


@dataclass(frozen=True, slots=True)
class IdentityTelemetryResult:
    outcome: ProcessingOutcome
    availability: TelemetryAvailability
    reason: ProcessingReason
    observations: tuple[AcceptedIdentityObservation, ...] = ()
    duplicates: int = 0
    rejected_event_reference: str | None = None

    source_provenance_authenticated: bool = field(default=False, init=False)
    event_provenance_authenticated: bool = field(default=False, init=False)
    source_signature_verified: bool = field(default=False, init=False)
    external_identity_verified: bool = field(default=False, init=False)
    threat_absence_established: bool = field(default=False, init=False)
    threat_classification_performed: bool = field(default=False, init=False)
    runtime_persistence_performed: bool = field(default=False, init=False)
    event_delivery_performed: bool = field(default=False, init=False)
    operationally_authorized: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    human_review_required: bool = field(default=True, init=False)


def process_identity_telemetry(batch, inventory, evaluated_at):
    """Validate a bounded offline batch without external side effects.

    Exact duplicate handling is scoped to this invocation.
    Integrity comparison does not authenticate an event's origin.
    A rejected batch returns no partially accepted observations.
    """

    if type(batch) is not IdentityTelemetryBatch:
        raise ValueError("Invalid identity telemetry batch")

    _time(evaluated_at)
    _revision(inventory.revision)

    O = ProcessingOutcome
    R = ProcessingReason
    A = TelemetryAvailability

    if batch.availability is A.UNKNOWN:
        return IdentityTelemetryResult(
            O.NO_TELEMETRY, A.UNKNOWN, R.NO_OBSERVATIONS
        )

    if batch.availability is A.UNAVAILABLE:
        return IdentityTelemetryResult(
            O.NO_TELEMETRY, A.UNAVAILABLE, R.SOURCE_UNAVAILABLE
        )

    seen = {}
    observations = []
    duplicates = 0

    def reject(event, reason):
        return IdentityTelemetryResult(
            O.REJECTED,
            A.UNKNOWN,
            reason,
            rejected_event_reference=event.event_id,
        )

    for envelope in batch.events:
        event = envelope.event
        digest = event_fingerprint(event)

        if not compare_digest(digest, envelope.expected_sha256):
            return reject(event, R.INTEGRITY_MISMATCH)

        if event.inventory_revision != inventory.revision:
            return reject(event, R.INVENTORY_REVISION_MISMATCH)

        if (
            event.observed_at > evaluated_at
            or event.occurred_at > evaluated_at
        ):
            return reject(event, R.FUTURE_OBSERVATION)

        if (
            evaluated_at - event.observed_at
            >= timedelta(seconds=MAX_AGE_SECONDS)
            or evaluated_at - event.occurred_at
            >= timedelta(seconds=MAX_AGE_SECONDS)
        ):
            return reject(event, R.STALE_OBSERVATION)

        key = (event.origin_reference, event.event_id)

        if key in seen:
            if not compare_digest(seen[key], digest):
                return reject(event, R.CONFLICTING_EVENT_ID)

            duplicates += 1
            continue

        try:
            identity = inventory.get(event.subject)
        except IdentityNotFoundError:
            identity = None

        resolution = (
            IdentityResolution.KNOWN_REFERENCE
            if identity is not None
            else IdentityResolution.UNKNOWN_REFERENCE
        )

        seen[key] = digest

        observations.append(
            AcceptedIdentityObservation(
                event,
                digest,
                resolution,
            )
        )

    return IdentityTelemetryResult(
        O.REFERENCE_ACCEPTED,
        A.AVAILABLE,
        R.REFERENCE_ONLY,
        tuple(observations),
        duplicates,
    )
