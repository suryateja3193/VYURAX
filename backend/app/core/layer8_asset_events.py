"""Bounded synthetic asset event normalization; no collection or execution."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer8_critical_asset_models import (
    AssetScope, ReferenceBoundary, detached, identifier, revision, utc, fresh,
    exact, digest_reference,
)
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory, InventoryState

MAX_EVENTS = 256


class EventKind(str, Enum):
    ACCESS_REVIEW = 'ACCESS_REVIEW'
    INTEGRITY_REVIEW = 'INTEGRITY_REVIEW'
    DEPENDENCY_REVIEW = 'DEPENDENCY_REVIEW'
    CONTINUITY_REVIEW = 'CONTINUITY_REVIEW'
    BACKUP_REVIEW = 'BACKUP_REVIEW'
    UNKNOWN = 'UNKNOWN'


class EventState(str, Enum):
    NORMALIZED_REFERENCE = 'NORMALIZED_REFERENCE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class Availability(str, Enum):
    AVAILABLE = 'AVAILABLE'
    UNAVAILABLE = 'UNAVAILABLE'
    UNKNOWN = 'UNKNOWN'


@dataclass(frozen=True, slots=True)
class AssetEvent(ReferenceBoundary):
    scope: AssetScope
    source_reference: str
    event_reference: str
    sequence: int
    kind: EventKind
    evidence_digest: str
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        identifier(self.source_reference)
        identifier(self.event_reference)
        revision(self.sequence)
        exact(self.kind, EventKind)
        digest_reference(self.evidence_digest)
        utc(self.observed_at)


@dataclass(frozen=True, slots=True)
class EventBatch(ReferenceBoundary):
    state: EventState
    events: tuple = ()

    def __post_init__(self):
        exact(self.state, EventState)
        if type(self.events) is not tuple or len(self.events) > MAX_EVENTS:
            raise ValueError('Invalid event batch')
        if self.state is not EventState.NORMALIZED_REFERENCE and self.events:
            raise ValueError('Unaccepted events cannot be exposed')
        if self.state is EventState.NORMALIZED_REFERENCE and not self.events:
            raise ValueError('Empty normalized event batch')
        object.__setattr__(self, 'events', tuple(detached(e, AssetEvent) for e in self.events))


def normalize_asset_events(inventory, scope, entries, expected_source_reference, now,
                           *, availability=Availability.AVAILABLE):
    try:
        inventory = detached(inventory, CriticalAssetInventory)
        scope = detached(scope, AssetScope)
        identifier(expected_source_reference)
        utc(now)
        exact(availability, Availability)
        if type(entries) is not tuple or len(entries) > MAX_EVENTS:
            return EventBatch(EventState.REJECTED)
        by_id, by_sequence = {}, {}
        unknown = False
        for raw in entries:
            event = detached(raw, AssetEvent)
            if (event.scope != scope or event.source_reference != expected_source_reference
                    or event.observed_at > now):
                return EventBatch(EventState.REJECTED)
            if (event.event_reference in by_id and by_id[event.event_reference] != event
                    or event.sequence in by_sequence and by_sequence[event.sequence] != event):
                return EventBatch(EventState.REJECTED)
            by_id[event.event_reference] = event
            by_sequence[event.sequence] = event
            unknown |= not fresh(event.observed_at, now) or event.kind is EventKind.UNKNOWN
        ordered = tuple(by_sequence[k] for k in sorted(by_sequence))
        if any(a.observed_at > b.observed_at for a,b in zip(ordered, ordered[1:])):
            return EventBatch(EventState.REJECTED)
        if any(a.sequence+1 != b.sequence for a,b in zip(ordered, ordered[1:])):
            unknown = True
        resolution = inventory.resolve(scope.asset, now)
        if resolution.state is InventoryState.CURRENT and resolution.asset.scope != scope:
            return EventBatch(EventState.REJECTED)
        if availability is Availability.UNAVAILABLE:
            return EventBatch(EventState.UNAVAILABLE)
        if (availability is Availability.UNKNOWN or resolution.state is not InventoryState.CURRENT
                or unknown or not ordered):
            return EventBatch(EventState.UNKNOWN)
        return EventBatch(EventState.NORMALIZED_REFERENCE, ordered)
    except (ValueError, TypeError, AttributeError, OverflowError):
        return EventBatch(EventState.REJECTED)
