"""Versioned, bounded advisory inventory for Layer 8 critical assets."""
from dataclasses import dataclass
from enum import Enum
from backend.app.models.layer8_critical_asset_models import (
    AssetKey, CriticalAsset, Lifecycle, Criticality, AssetKind,
    ReferenceBoundary, detached, utc, fresh,
)

MAX_ASSETS = 1024


class InventoryState(str, Enum):
    CURRENT = 'CURRENT'
    UNKNOWN = 'UNKNOWN'
    STALE = 'STALE'
    FUTURE = 'FUTURE'
    CONFLICT = 'CONFLICT'
    INACTIVE = 'INACTIVE'


@dataclass(frozen=True, slots=True)
class InventoryResolution(ReferenceBoundary):
    state: InventoryState
    asset: CriticalAsset | None = None

    def __post_init__(self):
        if type(self.state) is not InventoryState:
            raise ValueError('Invalid resolution state')
        if self.state is InventoryState.CURRENT:
            object.__setattr__(self, 'asset', detached(self.asset, CriticalAsset))
        elif self.asset is not None:
            raise ValueError('Noncurrent resolution cannot expose asset')


@dataclass(frozen=True, slots=True)
class CriticalAssetInventory(ReferenceBoundary):
    assets: tuple

    def __post_init__(self):
        if type(self.assets) is not tuple or len(self.assets) > MAX_ASSETS:
            raise ValueError('Invalid inventory size or type')
        object.__setattr__(self, 'assets', tuple(detached(x, CriticalAsset) for x in self.assets))

    def resolve(self, key, now):
        key = detached(key, AssetKey)
        utc(now)
        entries = [a for a in self.assets if a.scope.asset == key]
        if not entries:
            return InventoryResolution(InventoryState.UNKNOWN)
        latest = max(a.scope.revision for a in entries)
        candidates = [a for a in entries if a.scope.revision == latest]
        # Duplicate identical reports are harmless; contradictory reports fail closed.
        if any(a != candidates[0] for a in candidates[1:]):
            return InventoryResolution(InventoryState.CONFLICT)
        asset = candidates[0]
        if any(a.observed_at > asset.observed_at for a in entries if a.scope.revision < latest):
            return InventoryResolution(InventoryState.CONFLICT)
        if asset.observed_at > now:
            return InventoryResolution(InventoryState.FUTURE)
        if not fresh(asset.observed_at, now):
            return InventoryResolution(InventoryState.STALE)
        if asset.lifecycle is Lifecycle.UNKNOWN or asset.kind is AssetKind.UNKNOWN or asset.criticality is Criticality.UNKNOWN:
            return InventoryResolution(InventoryState.UNKNOWN)
        if asset.lifecycle is not Lifecycle.ACTIVE:
            return InventoryResolution(InventoryState.INACTIVE)
        if any(a.lifecycle is Lifecycle.RETIRED and a.scope.revision < latest for a in entries):
            return InventoryResolution(InventoryState.CONFLICT)
        return InventoryResolution(InventoryState.CURRENT, asset)
