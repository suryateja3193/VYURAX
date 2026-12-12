"""Reported integrity and configuration comparison, without live measurement."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer8_critical_asset_models import (
    AssetScope, IntegrityReference, ReferenceBoundary, detached, identifier,
    revision, utc, fresh, exact, digest_reference,
)
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory, InventoryState


class IntegrityState(str, Enum):
    REPORTED_MATCH = 'REPORTED_MATCH'
    REPORTED_DRIFT = 'REPORTED_DRIFT'
    UNKNOWN = 'UNKNOWN'
    REJECTED = 'REJECTED'


@dataclass(frozen=True, slots=True)
class ConfigurationReference(ReferenceBoundary):
    scope: AssetScope
    configuration_reference: str
    configuration_revision: int
    digest: str
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        identifier(self.configuration_reference)
        revision(self.configuration_revision)
        digest_reference(self.digest)
        utc(self.observed_at)


@dataclass(frozen=True, slots=True)
class IntegrityAssessment(ReferenceBoundary):
    state: IntegrityState

    def __post_init__(self):
        exact(self.state, IntegrityState)


def assess_asset_integrity(inventory, scope, integrity, baseline, current, expected_configuration_reference,
                           expected_baseline_revision, expected_current_revision, now):
    try:
        inventory = detached(inventory, CriticalAssetInventory)
        scope = detached(scope, AssetScope)
        identifier(expected_configuration_reference)
        revision(expected_baseline_revision)
        revision(expected_current_revision)
        utc(now)
        if any(item is None for item in (integrity, baseline, current)):
            return IntegrityAssessment(IntegrityState.UNKNOWN)
        integrity = detached(integrity, IntegrityReference)
        baseline = detached(baseline, ConfigurationReference)
        current = detached(current, ConfigurationReference)
        if (any(item.scope != scope for item in (integrity, baseline, current))
                or baseline.configuration_reference != expected_configuration_reference
                or current.configuration_reference != expected_configuration_reference
                or baseline.configuration_revision != expected_baseline_revision
                or current.configuration_revision != expected_current_revision
                or current.configuration_revision < baseline.configuration_revision
                or current.observed_at < baseline.observed_at
                or integrity.observed_at < current.observed_at
                or integrity.baseline_digest != baseline.digest
                or integrity.observed_digest != current.digest
                or (current.configuration_revision == baseline.configuration_revision and current.digest != baseline.digest)):
            return IntegrityAssessment(IntegrityState.REJECTED)
        resolved = inventory.resolve(scope.asset, now)
        if resolved.state is not InventoryState.CURRENT:
            return IntegrityAssessment(IntegrityState.UNKNOWN)
        if resolved.asset.scope != scope or any(item.observed_at > now for item in (integrity, baseline, current)):
            return IntegrityAssessment(IntegrityState.REJECTED)
        # The baseline is a historical declaration; the current measurement references must be fresh.
        if not fresh(current.observed_at, now) or not fresh(integrity.observed_at, now):
            return IntegrityAssessment(IntegrityState.UNKNOWN)
        state = IntegrityState.REPORTED_MATCH if baseline.digest == current.digest else IntegrityState.REPORTED_DRIFT
        return IntegrityAssessment(state)
    except (ValueError, TypeError, AttributeError, OverflowError):
        return IntegrityAssessment(IntegrityState.REJECTED)
