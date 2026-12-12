"""Versioned Layer 6 inventory references; no discovery or access authorization."""
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.models.layer6_data_models import (
    ReferenceBoundary, DataAssetKey, DataAssetScope, DataAssetReference,
    ClassificationReference, DataCopyScope, StorageReference, DataLifecycle,
    DataClassification, DataState, _boundary, _copy, _exact, _integer, _utc, _set, _identifier,
)

MAX_ASSETS = 4096
MAX_COPIES = 16384
MAX_REFERENCE_AGE = timedelta(seconds=300)


def _asset_id(key):
    return key.issuer_reference, key.asset_id


def _copy_id(scope):
    return (*_asset_id(scope.asset.asset), scope.copy_id)


def _records(values, expected, limit, identity, observed_at):
    _exact(values, tuple)
    if len(values) > limit:
        raise ValueError('Inventory capacity exceeded')
    index = {}
    for value in values:
        value = _copy(value, expected)
        key = identity(value)
        if key in index or value.observed_at > observed_at:
            raise ValueError('Duplicate identity or future member')
        index[key] = value
    return tuple(index[key] for key in sorted(index))


@dataclass(frozen=True, slots=True)
class DataInventory(ReferenceBoundary):
    revision: int
    observed_at: datetime
    assets: tuple[DataAssetReference, ...] = ()
    classifications: tuple[ClassificationReference, ...] = ()
    storage: tuple[StorageReference, ...] = ()

    def __post_init__(self):
        _integer(self.revision)
        _set(self, 'observed_at', _utc(self.observed_at))
        _set(self, 'assets', _records(self.assets, DataAssetReference, MAX_ASSETS,
                                     lambda a: _asset_id(a.scope.asset), self.observed_at))
        _set(self, 'classifications', _records(self.classifications, ClassificationReference, MAX_ASSETS,
                                               lambda c: _asset_id(c.scope.asset), self.observed_at))
        _set(self, 'storage', _records(self.storage, StorageReference, MAX_COPIES,
                                       lambda s: _copy_id(s.scope), self.observed_at))
        assets, classes, copies = _indexes(self)
        if assets.keys() != classes.keys():
            raise ValueError('Every asset requires one explicit classification reference')
        for identity, classification in classes.items():
            asset = assets[identity]
            if classification.scope != asset.scope or classification.observed_at < asset.observed_at:
                raise ValueError('Classification scope or chronology mismatch')
        for storage in copies.values():
            asset = assets.get(_asset_id(storage.scope.asset.asset))
            if asset is None or storage.scope.asset != asset.scope or storage.observed_at < asset.observed_at:
                raise ValueError('Storage scope or chronology mismatch')


def _indexes(inventory):
    return ({_asset_id(a.scope.asset): a for a in inventory.assets},
            {_asset_id(c.scope.asset): c for c in inventory.classifications},
            {_copy_id(s.scope): s for s in inventory.storage})


def _inventory(value):
    return _copy(value, DataInventory)


class InventoryOutcome(str, Enum):
    REFERENCE_FOUND = 'REFERENCE_FOUND'
    UNKNOWN_ASSET = 'UNKNOWN_ASSET'
    UNKNOWN_COPY = 'UNKNOWN_COPY'
    LIFECYCLE_UNKNOWN = 'LIFECYCLE_UNKNOWN'
    NOT_ACTIVE = 'NOT_ACTIVE'
    CLASSIFICATION_UNKNOWN = 'CLASSIFICATION_UNKNOWN'
    STORAGE_STATE_UNKNOWN = 'STORAGE_STATE_UNKNOWN'
    STALE_REFERENCE = 'STALE_REFERENCE'
    FUTURE_REFERENCE = 'FUTURE_REFERENCE'
    REVISION_MISMATCH = 'REVISION_MISMATCH'


@dataclass(frozen=True, slots=True)
class InventoryResolution(ReferenceBoundary):
    outcome: InventoryOutcome
    asset: DataAssetReference | None = None
    classification: ClassificationReference | None = None
    storage: StorageReference | None = None

    def __post_init__(self):
        _exact(self.outcome, InventoryOutcome)
        if self.outcome is not InventoryOutcome.REFERENCE_FOUND:
            if any(v is not None for v in (self.asset, self.classification, self.storage)):
                raise ValueError('Unresolved result cannot contain references')
            return
        asset = _copy(self.asset, DataAssetReference)
        classification = _copy(self.classification, ClassificationReference)
        if (asset.lifecycle is not DataLifecycle.ACTIVE or classification.scope != asset.scope
                or classification.classification is DataClassification.UNKNOWN
                or classification.observed_at < asset.observed_at):
            raise ValueError('Invalid resolved asset or classification')
        _set(self, 'asset', asset)
        _set(self, 'classification', classification)
        if self.storage is not None:
            storage = _copy(self.storage, StorageReference)
            if (storage.scope.asset != asset.scope or storage.state is DataState.UNKNOWN
                    or storage.observed_at < asset.observed_at):
                raise ValueError('Invalid resolved storage')
            _set(self, 'storage', storage)


def _freshness(observed_at, evaluated_at):
    if observed_at > evaluated_at:
        return InventoryOutcome.FUTURE_REFERENCE
    if evaluated_at - observed_at >= MAX_REFERENCE_AGE:
        return InventoryOutcome.STALE_REFERENCE
    return None


def _resolve(inventory, scope, classification_id, classification_revision,
             expected_inventory_revision, evaluated_at, copy_scope=None, storage_revision=None):
    inventory = _inventory(inventory)
    scope = _copy(scope, DataAssetScope)
    _identifier(classification_id)
    _integer(classification_revision)
    _integer(expected_inventory_revision)
    evaluated_at = _utc(evaluated_at)
    if inventory.revision != expected_inventory_revision:
        return InventoryResolution(InventoryOutcome.REVISION_MISMATCH)
    outcome = _freshness(inventory.observed_at, evaluated_at)
    if outcome:
        return InventoryResolution(outcome)
    assets, classes, copies = _indexes(inventory)
    identity = _asset_id(scope.asset)
    asset = assets.get(identity)
    if asset is None:
        return InventoryResolution(InventoryOutcome.UNKNOWN_ASSET)
    classification = classes[identity]
    if (asset.scope != scope or classification.classification_id != classification_id
            or classification.classification_revision != classification_revision):
        return InventoryResolution(InventoryOutcome.REVISION_MISMATCH)
    storage = None
    if copy_scope is not None:
        storage = copies.get(_copy_id(copy_scope))
        if storage is None:
            return InventoryResolution(InventoryOutcome.UNKNOWN_COPY)
        if storage.scope != copy_scope or storage.storage_revision != storage_revision:
            return InventoryResolution(InventoryOutcome.REVISION_MISMATCH)
    for value in (asset, classification, storage):
        if value is not None:
            outcome = _freshness(value.observed_at, evaluated_at)
            if outcome:
                return InventoryResolution(outcome)
    if asset.lifecycle is DataLifecycle.UNKNOWN:
        return InventoryResolution(InventoryOutcome.LIFECYCLE_UNKNOWN)
    if asset.lifecycle is not DataLifecycle.ACTIVE:
        return InventoryResolution(InventoryOutcome.NOT_ACTIVE)
    if classification.classification is DataClassification.UNKNOWN:
        return InventoryResolution(InventoryOutcome.CLASSIFICATION_UNKNOWN)
    if storage is not None and storage.state is DataState.UNKNOWN:
        return InventoryResolution(InventoryOutcome.STORAGE_STATE_UNKNOWN)
    return InventoryResolution(InventoryOutcome.REFERENCE_FOUND, asset, classification, storage)


def resolve_data_asset_reference(inventory, scope, classification_id, classification_revision,
                                 expected_inventory_revision, evaluated_at):
    """Resolve an exact active asset and known classification; never grant access."""
    return _resolve(inventory, scope, classification_id, classification_revision,
                    expected_inventory_revision, evaluated_at)


def resolve_data_copy_reference(inventory, scope, classification_id, classification_revision,
                                expected_storage_revision, expected_inventory_revision, evaluated_at):
    """Resolve exact copy and storage revisions in addition to asset classification."""
    scope = _copy(scope, DataCopyScope)
    _integer(expected_storage_revision)
    return _resolve(inventory, scope.asset, classification_id, classification_revision,
                    expected_inventory_revision, evaluated_at, scope, expected_storage_revision)


_TRANSITIONS = {
    DataLifecycle.DISCOVERED: frozenset((DataLifecycle.DISCOVERED, DataLifecycle.ACTIVE, DataLifecycle.INACTIVE,
                                        DataLifecycle.RETIRED, DataLifecycle.UNKNOWN)),
    DataLifecycle.ACTIVE: frozenset((DataLifecycle.ACTIVE, DataLifecycle.INACTIVE, DataLifecycle.RETIRED,
                                    DataLifecycle.UNKNOWN)),
    DataLifecycle.INACTIVE: frozenset((DataLifecycle.INACTIVE, DataLifecycle.ACTIVE, DataLifecycle.RETIRED,
                                      DataLifecycle.UNKNOWN)),
    DataLifecycle.UNKNOWN: frozenset((DataLifecycle.UNKNOWN, DataLifecycle.INACTIVE, DataLifecycle.ACTIVE,
                                     DataLifecycle.RETIRED)),
    DataLifecycle.RETIRED: frozenset(),
}


def apply_inventory_transition(inventory, proposed, expected_inventory_revision, evaluated_at):
    """Validate a complete successor atomically in memory; retain retired identities."""
    inventory, proposed = _inventory(inventory), _inventory(proposed)
    _integer(expected_inventory_revision)
    evaluated_at = _utc(evaluated_at)
    if (inventory.revision != expected_inventory_revision or proposed.revision != inventory.revision + 1
            or proposed.observed_at <= inventory.observed_at or _freshness(proposed.observed_at, evaluated_at)):
        raise ValueError('Invalid inventory revision or chronology')
    old_assets, old_classes, old_copies = _indexes(inventory)
    assets, classes, copies = _indexes(proposed)
    if not (old_assets.keys() <= assets.keys() and old_copies.keys() <= copies.keys()):
        raise ValueError('Inventory identities cannot disappear')
    if (assets, classes, copies) == (old_assets, old_classes, old_copies):
        raise ValueError('Empty transition')

    def changed(value, old):
        if (value.observed_at <= inventory.observed_at or _freshness(value.observed_at, evaluated_at)
                or (old is not None and value.observed_at <= old.observed_at)):
            raise ValueError('Changed reference must be fresh and sequential')

    for identity, asset in assets.items():
        old = old_assets.get(identity)
        if old is None:
            changed(asset, None)
            if asset.scope.asset_version != 1 or asset.lifecycle is not DataLifecycle.DISCOVERED:
                raise ValueError('New asset must be discovered at version one')
        elif asset != old:
            changed(asset, old)
            # A fresh observation may retain the same version only if its lifecycle is unchanged.
            same = asset.scope == old.scope and asset.lifecycle is old.lifecycle
            if (old.lifecycle is DataLifecycle.RETIRED or (not same and
                    (asset.scope.asset_version != old.scope.asset_version + 1
                     or asset.lifecycle not in _TRANSITIONS[old.lifecycle]))):
                raise ValueError('Invalid asset lifecycle or version transition')
        classification = classes[identity]
        prior = old_classes.get(identity)
        if classification != prior:
            changed(classification, prior)
            if prior is None:
                if classification.classification_revision != 1:
                    raise ValueError('New classification must start at revision one')
            else:
                same = (classification.scope == prior.scope and classification.classification is prior.classification)
                if (old.lifecycle is DataLifecycle.RETIRED or classification.classification_id != prior.classification_id
                        or classification.classification_revision != prior.classification_revision + (0 if same else 1)):
                    raise ValueError('Invalid classification transition')
    for identity, storage in copies.items():
        prior = old_copies.get(identity)
        parent = assets[_asset_id(storage.scope.asset.asset)]
        old_parent = old_assets.get(_asset_id(storage.scope.asset.asset))
        if storage == prior:
            continue
        changed(storage, prior)
        if old_parent is not None and old_parent.lifecycle is DataLifecycle.RETIRED:
            raise ValueError('Retired asset storage is terminal')
        if prior is None:
            if (parent.lifecycle is DataLifecycle.RETIRED or storage.scope.copy_revision != 1
                    or storage.storage_revision != 1):
                raise ValueError('Invalid new storage reference')
        else:
            if storage.scope.asset != prior.scope.asset:
                if storage.scope.copy_revision != prior.scope.copy_revision + 1:
                    raise ValueError('Asset rebind requires next copy revision')
            elif storage.scope.copy_revision not in (prior.scope.copy_revision, prior.scope.copy_revision + 1):
                raise ValueError('Invalid copy revision')
            same = (storage.scope == prior.scope and storage.storage_reference == prior.storage_reference
                    and storage.state is prior.state)
            if storage.storage_revision != prior.storage_revision + (0 if same else 1):
                raise ValueError('Invalid storage revision')
    return proposed
