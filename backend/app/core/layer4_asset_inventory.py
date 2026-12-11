"""Pure Layer 4 inventory and lifecycle reference operations.

No discovery, persistence, external authentication or enforcement occurs.
An ACTIVE reference describes lifecycle state, not operational trust.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.models.layer4_endpoint_models import (
    AssetKey, AssetKind, AssetLifecycle, AssetReference, ReferenceBoundary,
    MAX_REVISION, _exact, _integer, _utc,
)

MAX_ASSETS = 4096
MAX_REFERENCE_AGE = timedelta(seconds=300)


def _key(value):
    _exact(value, AssetKey)
    return AssetKey(value.issuer_reference, value.asset_id)


def _boundary(value):
    for name, expected in (
        ("reference_only", True), ("human_review_required", True),
        ("source_provenance_authenticated", False),
        ("operational_evidence_authenticated", False),
        ("operationally_authorized", False),
        ("operational_execution_authorized", False),
        ("live_endpoint_enforcement_verified", False),
    ):
        if getattr(value, name) is not expected:
            raise ValueError("Reference boundary mismatch")


def _asset(value):
    _exact(value, AssetReference)
    _boundary(value)
    return AssetReference(_key(value.key), value.kind, value.lifecycle,
                          value.revision, value.observed_at)


def _order(asset):
    return asset.key.issuer_reference, asset.key.asset_id


@dataclass(frozen=True, slots=True)
class AssetInventory(ReferenceBoundary):
    revision: int
    observed_at: datetime
    assets: tuple[AssetReference, ...] = ()

    def __post_init__(self):
        _integer(self.revision)
        at = _utc(self.observed_at)
        if type(self.assets) is not tuple or len(self.assets) > MAX_ASSETS:
            raise ValueError("Invalid bounded inventory")
        values = tuple(_asset(item) for item in self.assets)
        if len({item.key for item in values}) != len(values):
            raise ValueError("Duplicate asset identity")
        if any(item.observed_at > at for item in values):
            raise ValueError("Asset observation follows inventory timestamp")
        object.__setattr__(self, "observed_at", at)
        object.__setattr__(self, "assets", tuple(sorted(values, key=_order)))


def _inventory(value):
    _exact(value, AssetInventory)
    _boundary(value)
    return AssetInventory(value.revision, value.observed_at, value.assets)


class InventoryOutcome(str, Enum):
    REFERENCE_UPDATED = "REFERENCE_UPDATED"
    REFERENCE_FOUND = "REFERENCE_FOUND"
    UNKNOWN_ASSET = "UNKNOWN_ASSET"
    NOT_ACTIVE = "NOT_ACTIVE"
    STALE_REFERENCE = "STALE_REFERENCE"
    FUTURE_REFERENCE = "FUTURE_REFERENCE"
    REVISION_MISMATCH = "REVISION_MISMATCH"
    INVALID_TRANSITION = "INVALID_TRANSITION"
    KIND_MISMATCH = "KIND_MISMATCH"
    CAPACITY_EXHAUSTED = "CAPACITY_EXHAUSTED"
    REVISION_EXHAUSTED = "REVISION_EXHAUSTED"
    TIME_REGRESSION = "TIME_REGRESSION"


@dataclass(frozen=True, slots=True)
class InventoryUpdate(ReferenceBoundary):
    outcome: InventoryOutcome
    inventory: AssetInventory

    def __post_init__(self):
        _exact(self.outcome, InventoryOutcome)
        object.__setattr__(self, "inventory", _inventory(self.inventory))


@dataclass(frozen=True, slots=True)
class AssetResolution(ReferenceBoundary):
    outcome: InventoryOutcome
    asset: AssetReference | None = None

    def __post_init__(self):
        _exact(self.outcome, InventoryOutcome)
        if self.asset is not None:
            object.__setattr__(self, "asset", _asset(self.asset))


def _freshness(at, evaluated):
    if at > evaluated:
        return InventoryOutcome.FUTURE_REFERENCE
    if evaluated - at >= MAX_REFERENCE_AGE:
        return InventoryOutcome.STALE_REFERENCE
    return None


def apply_asset_reference(inventory, reference, expected_inventory_revision,
                          evaluated_at):
    """Return a detached snapshot; never mutate the supplied inventory."""
    snapshot = _inventory(inventory)
    item = _asset(reference)
    _integer(expected_inventory_revision)
    now = _utc(evaluated_at)
    O = InventoryOutcome
    L = AssetLifecycle

    def reject(outcome):
        return InventoryUpdate(outcome, snapshot)

    if snapshot.revision != expected_inventory_revision:
        return reject(O.REVISION_MISMATCH)
    if now < snapshot.observed_at:
        return reject(O.TIME_REGRESSION)
    freshness = _freshness(item.observed_at, now)
    if freshness is not None:
        return reject(freshness)
    if snapshot.revision == MAX_REVISION:
        return reject(O.REVISION_EXHAUSTED)
    old = next((asset for asset in snapshot.assets if asset.key == item.key), None)
    if old is None:
        if len(snapshot.assets) == MAX_ASSETS:
            return reject(O.CAPACITY_EXHAUSTED)
        if item.revision != 1:
            return reject(O.REVISION_MISMATCH)
        if item.lifecycle is not L.DISCOVERED:
            return reject(O.INVALID_TRANSITION)
    else:
        if old.revision == MAX_REVISION:
            return reject(O.REVISION_EXHAUSTED)
        if item.revision != old.revision + 1:
            return reject(O.REVISION_MISMATCH)
        if item.kind is not old.kind:
            return reject(O.KIND_MISMATCH)
        if item.observed_at <= old.observed_at:
            return reject(O.TIME_REGRESSION)
        allowed = {
            L.DISCOVERED: (L.DISCOVERED, L.ACTIVE, L.INACTIVE, L.RETIRED, L.UNKNOWN),
            L.ACTIVE: (L.ACTIVE, L.INACTIVE, L.RETIRED, L.UNKNOWN),
            L.INACTIVE: (L.INACTIVE, L.ACTIVE, L.RETIRED, L.UNKNOWN),
            L.UNKNOWN: (L.UNKNOWN, L.DISCOVERED, L.RETIRED),
            L.RETIRED: (),
        }
        if item.lifecycle not in allowed[old.lifecycle]:
            return reject(O.INVALID_TRANSITION)
    updated = tuple(asset for asset in snapshot.assets if asset.key != item.key) + (item,)
    return InventoryUpdate(O.REFERENCE_UPDATED,
                           AssetInventory(snapshot.revision+1, now, updated))


def resolve_asset_reference(inventory, key, expected_asset_revision, evaluated_at):
    """Classify an exact asset reference without granting trust or access."""
    snapshot = _inventory(inventory)
    key = _key(key)
    _integer(expected_asset_revision)
    now = _utc(evaluated_at)
    O = InventoryOutcome
    if snapshot.observed_at > now:
        return AssetResolution(O.FUTURE_REFERENCE)
    item = next((asset for asset in snapshot.assets if asset.key == key), None)
    if item is None:
        return AssetResolution(O.UNKNOWN_ASSET)
    if item.revision != expected_asset_revision:
        return AssetResolution(O.REVISION_MISMATCH)
    freshness = _freshness(item.observed_at, now)
    if freshness is not None:
        return AssetResolution(freshness)
    if item.lifecycle is not AssetLifecycle.ACTIVE:
        return AssetResolution(O.NOT_ACTIVE, item)
    return AssetResolution(O.REFERENCE_FOUND, item)
