"""Normalize bounded, caller-supplied endpoint observations offline.

No sensor, network, host, filesystem or process collection is performed.
A reported digest is a reference, not proof of evidence integrity or origin.
"""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import re

from backend.app.models.layer4_endpoint_models import (
    AssetKey, ObservationReference, ObservationOrigin, ReferenceBoundary,
    _exact, _identifier, _integer, _utc,
)
from backend.app.core.layer4_asset_inventory import (
    AssetInventory, InventoryOutcome, MAX_REFERENCE_AGE, _inventory,
    resolve_asset_reference,
)

MAX_TELEMETRY_RECORDS = 256
_FIELDS = frozenset({
    "issuer_reference", "asset_id", "asset_revision", "source_reference",
    "event_id", "origin", "occurred_at", "observed_at", "evidence_reference",
    "reported_evidence_sha256",
})
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


class TelemetryAvailability(str, Enum):
    AVAILABLE = "AVAILABLE"
    UNKNOWN = "UNKNOWN"
    UNAVAILABLE = "UNAVAILABLE"


class TelemetryOutcome(str, Enum):
    REFERENCE_NORMALIZED = "REFERENCE_NORMALIZED"
    NO_OBSERVATIONS = "NO_OBSERVATIONS"
    SOURCE_UNKNOWN = "SOURCE_UNKNOWN"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    REJECTED = "REJECTED"


class TelemetryReason(str, Enum):
    REFERENCE_ONLY = "REFERENCE_ONLY"
    EMPTY_BATCH = "EMPTY_BATCH"
    SOURCE_UNKNOWN = "SOURCE_UNKNOWN"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    INVALID_BATCH = "INVALID_BATCH"
    INVALID_RECORD = "INVALID_RECORD"
    SOURCE_BINDING_MISMATCH = "SOURCE_BINDING_MISMATCH"
    ORIGIN_BINDING_MISMATCH = "ORIGIN_BINDING_MISMATCH"
    INVENTORY_REVISION_MISMATCH = "INVENTORY_REVISION_MISMATCH"
    FUTURE_REFERENCE = "FUTURE_REFERENCE"
    STALE_REFERENCE = "STALE_REFERENCE"
    UNKNOWN_ASSET = "UNKNOWN_ASSET"
    INACTIVE_ASSET = "INACTIVE_ASSET"
    ASSET_REVISION_MISMATCH = "ASSET_REVISION_MISMATCH"


@dataclass(frozen=True, slots=True)
class NormalizedTelemetry(ReferenceBoundary):
    outcome: TelemetryOutcome
    reason: TelemetryReason
    availability: TelemetryAvailability
    inventory_revision: int
    evaluated_at: datetime
    observations: tuple[ObservationReference, ...] = ()

    def __post_init__(self):
        _exact(self.outcome, TelemetryOutcome)
        _exact(self.reason, TelemetryReason)
        _exact(self.availability, TelemetryAvailability)
        _integer(self.inventory_revision)
        object.__setattr__(self, "evaluated_at", _utc(self.evaluated_at))
        if type(self.observations) is not tuple or len(self.observations) > MAX_TELEMETRY_RECORDS:
            raise ValueError("Invalid normalized inventory")
        if self.outcome is TelemetryOutcome.REFERENCE_NORMALIZED:
            if (not self.observations or self.reason is not TelemetryReason.REFERENCE_ONLY
                    or self.availability is not TelemetryAvailability.AVAILABLE):
                raise ValueError("Inconsistent normalized result")
        elif self.observations:
            raise ValueError("Non-normalized result contains observations")
        for item in self.observations:
            _exact(item, ObservationReference)
            if (item.reference_only is not True or item.human_review_required is not True
                    or any(getattr(item, field) is not False for field in (
                        "source_provenance_authenticated", "operational_evidence_authenticated",
                        "operationally_authorized", "operational_execution_authorized",
                        "live_endpoint_enforcement_verified"))):
                raise ValueError("Invalid observation boundary")


def _parse_time(value):
    if type(value) is not str or len(value) > 32 or _TIMESTAMP.fullmatch(value) is None:
        raise ValueError("Expected bounded ISO timestamp with offset")
    return _utc(datetime.fromisoformat(value))


def _normalize(record):
    if type(record) is not dict or len(record) != len(_FIELDS):
        raise ValueError("Invalid observation schema")
    data = record.copy()
    if any(type(key) is not str for key in data) or data.keys() != _FIELDS:
        raise ValueError("Invalid observation fields")
    if type(data["origin"]) is not str or len(data["origin"]) > 32:
        raise ValueError("Invalid origin")
    return ObservationReference(
        AssetKey(data["issuer_reference"], data["asset_id"]),
        data["asset_revision"], data["source_reference"], data["event_id"],
        ObservationOrigin(data["origin"]), _parse_time(data["occurred_at"]),
        _parse_time(data["observed_at"]), data["evidence_reference"],
        data["reported_evidence_sha256"],
    )


def normalize_endpoint_telemetry(records, availability, source_reference, origin,
                                 inventory, expected_inventory_revision, evaluated_at):
    """Return a detached, all-or-nothing normalization of supplied observations.

    Raw input must not be modified concurrently by the caller. Duplicate
    observations are retained; integrity and deduplication belong to Step 24.
    The supplied inventory and source labels are not independently authenticated.
    """
    _exact(availability, TelemetryAvailability)
    _exact(origin, ObservationOrigin)
    _identifier(source_reference)
    _integer(expected_inventory_revision)
    now = _utc(evaluated_at)
    snapshot = _inventory(inventory)
    O, R, A = TelemetryOutcome, TelemetryReason, TelemetryAvailability

    def result(outcome, reason, observations=()):
        return NormalizedTelemetry(outcome, reason, availability,
                                   snapshot.revision, now, observations)

    def reject(reason):
        return result(O.REJECTED, reason)

    if type(records) is not tuple or len(records) > MAX_TELEMETRY_RECORDS:
        return reject(R.INVALID_BATCH)
    if snapshot.revision != expected_inventory_revision:
        return reject(R.INVENTORY_REVISION_MISMATCH)
    if snapshot.observed_at > now:
        return reject(R.FUTURE_REFERENCE)
    if availability is not A.AVAILABLE:
        if records:
            return reject(R.INVALID_BATCH)
        if availability is A.UNKNOWN:
            return result(O.SOURCE_UNKNOWN, R.SOURCE_UNKNOWN)
        return result(O.SOURCE_UNAVAILABLE, R.SOURCE_UNAVAILABLE)
    if not records:
        return result(O.NO_OBSERVATIONS, R.EMPTY_BATCH)
    if now - snapshot.observed_at >= MAX_REFERENCE_AGE:
        return reject(R.STALE_REFERENCE)

    normalized = []
    resolved = {}
    reasons = {
        InventoryOutcome.UNKNOWN_ASSET: R.UNKNOWN_ASSET,
        InventoryOutcome.NOT_ACTIVE: R.INACTIVE_ASSET,
        InventoryOutcome.REVISION_MISMATCH: R.ASSET_REVISION_MISMATCH,
        InventoryOutcome.STALE_REFERENCE: R.STALE_REFERENCE,
        InventoryOutcome.FUTURE_REFERENCE: R.FUTURE_REFERENCE,
    }
    for record in records:
        try:
            item = _normalize(record)
        except (TypeError, ValueError, OverflowError):
            return reject(R.INVALID_RECORD)
        if item.source_reference != source_reference:
            return reject(R.SOURCE_BINDING_MISMATCH)
        if item.origin is not origin:
            return reject(R.ORIGIN_BINDING_MISMATCH)
        if item.observed_at > now:
            return reject(R.FUTURE_REFERENCE)
        if now - item.occurred_at >= MAX_REFERENCE_AGE:
            return reject(R.STALE_REFERENCE)
        binding = (item.asset, item.asset_revision)
        if binding not in resolved:
            resolved[binding] = resolve_asset_reference(snapshot, *binding, now).outcome
        outcome = resolved[binding]
        if outcome is not InventoryOutcome.REFERENCE_FOUND:
            return reject(reasons.get(outcome, R.INVALID_RECORD))
        normalized.append(item)
    return result(O.REFERENCE_NORMALIZED, R.REFERENCE_ONLY, tuple(normalized))
