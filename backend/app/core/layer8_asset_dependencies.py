"""Bounded advisory graph and trust-boundary assessment; no live discovery."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer8_critical_asset_models import (
    AssetScope, ReferenceBoundary, detached, identifier, utc, fresh, exact,
)
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory, InventoryState

MAX_EDGES = 4096
MAX_NODES = 128


class BoundaryDisposition(str, Enum):
    SAME_DECLARED_BOUNDARY = 'SAME_DECLARED_BOUNDARY'
    REVIEWED_CROSS_BOUNDARY = 'REVIEWED_CROSS_BOUNDARY'
    DENIED = 'DENIED'
    UNKNOWN = 'UNKNOWN'


class DependencyState(str, Enum):
    REFERENCE_CONSISTENT = 'REFERENCE_CONSISTENT'
    UNKNOWN = 'UNKNOWN'
    CYCLE = 'CYCLE'
    DENIED = 'DENIED'
    REJECTED = 'REJECTED'


@dataclass(frozen=True, slots=True)
class BoundaryReference(ReferenceBoundary):
    source: AssetScope
    target: AssetScope
    source_boundary: str
    target_boundary: str
    disposition: BoundaryDisposition
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'source', detached(self.source, AssetScope))
        object.__setattr__(self, 'target', detached(self.target, AssetScope))
        if self.source.asset == self.target.asset:
            raise ValueError('Self edge')
        identifier(self.source_boundary)
        identifier(self.target_boundary)
        exact(self.disposition, BoundaryDisposition)
        utc(self.observed_at)
        if self.disposition is BoundaryDisposition.SAME_DECLARED_BOUNDARY and self.source_boundary != self.target_boundary:
            raise ValueError('Inconsistent boundary reference')
        if self.disposition is BoundaryDisposition.REVIEWED_CROSS_BOUNDARY and self.source_boundary == self.target_boundary:
            raise ValueError('Inconsistent cross-boundary reference')


@dataclass(frozen=True, slots=True)
class DependencyAssessment(ReferenceBoundary):
    state: DependencyState

    def __post_init__(self):
        exact(self.state, DependencyState)


def assess_asset_dependencies(inventory, scope, boundaries, now):
    try:
        inventory = detached(inventory, CriticalAssetInventory)
        scope = detached(scope, AssetScope)
        utc(now)
        if type(boundaries) is not tuple or len(boundaries) > MAX_EDGES:
            return DependencyAssessment(DependencyState.REJECTED)
        by_edge = {}
        for entry in boundaries:
            entry = detached(entry, BoundaryReference)
            by_edge.setdefault((entry.source.asset, entry.target.asset), []).append(entry)
        root = inventory.resolve(scope.asset, now)
        if root.state is not InventoryState.CURRENT:
            return DependencyAssessment(DependencyState.UNKNOWN)
        if root.asset.scope != scope:
            return DependencyAssessment(DependencyState.REJECTED)
        visited, active, flags, declarations = set(), set(), set(), {}
        edge_count = 0

        def walk(asset):
            nonlocal edge_count
            key = asset.scope.asset
            if key in active:
                flags.add(DependencyState.CYCLE)
                return
            if key in visited:
                return
            if len(visited) >= MAX_NODES:
                flags.add(DependencyState.REJECTED)
                return
            visited.add(key)
            active.add(key)
            for target in asset.dependency_references:
                edge_count += 1
                if edge_count > MAX_EDGES:
                    flags.add(DependencyState.REJECTED)
                    break
                resolved = inventory.resolve(target, now)
                if resolved.state is not InventoryState.CURRENT:
                    flags.add(DependencyState.UNKNOWN)
                    continue
                other = resolved.asset
                entries = by_edge.get((key, target), [])
                if not entries:
                    flags.add(DependencyState.UNKNOWN)
                elif any(item != entries[0] for item in entries[1:]):
                    flags.add(DependencyState.REJECTED)
                else:
                    entry = entries[0]
                    if entry.source != asset.scope or entry.target != other.scope or entry.observed_at > now:
                        flags.add(DependencyState.REJECTED)
                    elif not fresh(entry.observed_at, now):
                        flags.add(DependencyState.UNKNOWN)
                    else:
                        for ref, label in ((key, entry.source_boundary), (target, entry.target_boundary)):
                            if ref in declarations and declarations[ref] != label:
                                flags.add(DependencyState.REJECTED)
                            declarations[ref] = label
                        if entry.disposition is BoundaryDisposition.DENIED:
                            flags.add(DependencyState.DENIED)
                        elif entry.disposition is BoundaryDisposition.UNKNOWN:
                            flags.add(DependencyState.UNKNOWN)
                walk(other)
            active.remove(key)

        walk(root.asset)
        for state in (DependencyState.REJECTED, DependencyState.CYCLE, DependencyState.DENIED, DependencyState.UNKNOWN):
            if state in flags:
                return DependencyAssessment(state)
        return DependencyAssessment(DependencyState.REFERENCE_CONSISTENT)
    except (ValueError, TypeError, AttributeError, OverflowError):
        return DependencyAssessment(DependencyState.REJECTED)
