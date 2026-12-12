"""Bounded, immutable Layer 7 asset inventory and advisory resolution."""
from dataclasses import dataclass
from enum import Enum
from datetime import datetime
from backend.app.models.layer7_infrastructure_models import (
    ReferenceBoundary, AssetScope, InfrastructureAsset, Lifecycle,
    AssetKind, Criticality, MAX_REFERENCE_AGE, detached, revision, utc,
)

MAX_ASSETS = 4096


def key_of(asset):
    return asset.scope.asset.issuer_reference, asset.scope.asset.asset_id


@dataclass(frozen=True, slots=True)
class InfrastructureInventory(ReferenceBoundary):
    revision: int
    observed_at: datetime
    assets: tuple[InfrastructureAsset, ...] = ()

    def __post_init__(self):
        revision(self.revision)
        utc(self.observed_at)
        if type(self.assets) is not tuple or len(self.assets) > MAX_ASSETS:
            raise ValueError('Invalid inventory capacity or collection')
        assets = tuple(detached(a, InfrastructureAsset) for a in self.assets)
        if len({key_of(a) for a in assets}) != len(assets):
            raise ValueError('Duplicate asset identity')
        if any(a.observed_at > self.observed_at for a in assets):
            raise ValueError('Future asset observation')
        object.__setattr__(self, 'assets', tuple(sorted(assets, key=key_of)))


class InventoryOutcome(str, Enum):
    REFERENCE_FOUND = 'REFERENCE_FOUND'
    UNKNOWN_ASSET = 'UNKNOWN_ASSET'
    REVISION_MISMATCH = 'REVISION_MISMATCH'
    STALE_REFERENCE = 'STALE_REFERENCE'
    FUTURE_REFERENCE = 'FUTURE_REFERENCE'
    LIFECYCLE_UNKNOWN = 'LIFECYCLE_UNKNOWN'
    CLASSIFICATION_UNKNOWN = 'CLASSIFICATION_UNKNOWN'
    NOT_ACTIVE = 'NOT_ACTIVE'


@dataclass(frozen=True, slots=True)
class InventoryResolution(ReferenceBoundary):
    outcome: InventoryOutcome
    asset: InfrastructureAsset | None = None

    def __post_init__(self):
        if type(self.outcome) is not InventoryOutcome:
            raise ValueError('Invalid outcome')
        if self.outcome is InventoryOutcome.REFERENCE_FOUND:
            asset = detached(self.asset, InfrastructureAsset)
            if asset.lifecycle is not Lifecycle.ACTIVE or asset.kind is AssetKind.UNKNOWN or asset.criticality is Criticality.UNKNOWN:
                raise ValueError('Ineligible asset reference')
            object.__setattr__(self, 'asset', asset)
        elif self.asset is not None:
            raise ValueError('Ineligible resolution cannot expose asset')


def resolve_infrastructure_asset(inventory, scope, expected_inventory_revision, evaluated_at):
    inventory = detached(inventory, InfrastructureInventory)
    scope = detached(scope, AssetScope)
    revision(expected_inventory_revision)
    utc(evaluated_at)
    O = InventoryOutcome
    if inventory.revision != expected_inventory_revision:
        return InventoryResolution(O.REVISION_MISMATCH)
    if inventory.observed_at > evaluated_at:
        return InventoryResolution(O.FUTURE_REFERENCE)
    if evaluated_at - inventory.observed_at >= MAX_REFERENCE_AGE:
        return InventoryResolution(O.STALE_REFERENCE)
    asset = next((a for a in inventory.assets if a.scope.asset == scope.asset), None)
    if asset is None:
        return InventoryResolution(O.UNKNOWN_ASSET)
    if asset.scope != scope:
        return InventoryResolution(O.REVISION_MISMATCH)
    if evaluated_at - asset.observed_at >= MAX_REFERENCE_AGE:
        return InventoryResolution(O.STALE_REFERENCE)
    if asset.lifecycle is Lifecycle.UNKNOWN:
        return InventoryResolution(O.LIFECYCLE_UNKNOWN)
    if asset.lifecycle is not Lifecycle.ACTIVE:
        return InventoryResolution(O.NOT_ACTIVE)
    if asset.kind is AssetKind.UNKNOWN or asset.criticality is Criticality.UNKNOWN:
        return InventoryResolution(O.CLASSIFICATION_UNKNOWN)
    return InventoryResolution(O.REFERENCE_FOUND, asset)


_ALLOWED = {
    Lifecycle.DISCOVERED: frozenset((Lifecycle.DISCOVERED, Lifecycle.ACTIVE, Lifecycle.INACTIVE, Lifecycle.UNKNOWN, Lifecycle.RETIRED)),
    Lifecycle.ACTIVE: frozenset((Lifecycle.ACTIVE, Lifecycle.INACTIVE, Lifecycle.UNKNOWN, Lifecycle.RETIRED)),
    Lifecycle.INACTIVE: frozenset((Lifecycle.INACTIVE, Lifecycle.ACTIVE, Lifecycle.UNKNOWN, Lifecycle.RETIRED)),
    Lifecycle.UNKNOWN: frozenset((Lifecycle.UNKNOWN, Lifecycle.ACTIVE, Lifecycle.INACTIVE, Lifecycle.RETIRED)),
    Lifecycle.RETIRED: frozenset((Lifecycle.RETIRED,)),
}


def apply_inventory_transition(previous, proposed, evaluated_at):
    """Validate complete metadata snapshot; no durable write or discovery."""
    previous = detached(previous, InfrastructureInventory)
    proposed = detached(proposed, InfrastructureInventory)
    utc(evaluated_at)
    if (proposed.revision != previous.revision + 1 or
            not previous.observed_at <= proposed.observed_at <= evaluated_at or
            evaluated_at - proposed.observed_at >= MAX_REFERENCE_AGE):
        raise ValueError('Invalid inventory revision or chronology')
    old = {key_of(a): a for a in previous.assets}
    new = {key_of(a): a for a in proposed.assets}
    if not old.keys() <= new.keys():
        raise ValueError('Historical identities must remain present')
    for key, asset in new.items():
        if key not in old:
            if (asset.scope.revision != 1 or asset.lifecycle not in (Lifecycle.DISCOVERED, Lifecycle.UNKNOWN)
                    or asset.observed_at < previous.observed_at):
                raise ValueError('Invalid new asset')
            continue
        prior = old[key]
        if asset == prior:
            continue
        if (asset.scope.revision != prior.scope.revision + 1 or asset.observed_at < prior.observed_at
                or asset.observed_at < previous.observed_at or asset.lifecycle not in _ALLOWED[prior.lifecycle]):
            raise ValueError('Invalid asset transition')
        if prior.lifecycle is Lifecycle.RETIRED and (asset.kind != prior.kind or asset.criticality != prior.criticality):
            raise ValueError('Retired asset classification cannot change')
    return proposed
