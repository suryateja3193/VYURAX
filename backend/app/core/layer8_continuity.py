"""Advisory continuity assessment of declared objectives and exercise estimates."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer8_critical_asset_models import (
    AssetScope, RecoveryObjective, ReferenceBoundary, detached, identifier,
    revision, utc, fresh, exact,
)
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory, InventoryState
from backend.app.core.layer8_asset_dependencies import assess_asset_dependencies, DependencyState


class ContinuityState(str, Enum):
    REPORTED_WITHIN_OBJECTIVES = 'REPORTED_WITHIN_OBJECTIVES'
    REPORTED_EXCEEDS_OBJECTIVES = 'REPORTED_EXCEEDS_OBJECTIVES'
    UNKNOWN = 'UNKNOWN'
    REJECTED = 'REJECTED'


@dataclass(frozen=True, slots=True)
class ContinuityEstimate(ReferenceBoundary):
    scope: AssetScope
    plan_reference: str
    plan_revision: int
    estimated_outage_seconds: int
    estimated_data_loss_seconds: int
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        identifier(self.plan_reference)
        revision(self.plan_revision)
        for value in (self.estimated_outage_seconds, self.estimated_data_loss_seconds):
            if type(value) is not int or not 0 <= value <= 31536000:
                raise ValueError('Invalid estimate duration')
        utc(self.observed_at)


@dataclass(frozen=True, slots=True)
class ContinuityAssessment(ReferenceBoundary):
    state: ContinuityState

    def __post_init__(self):
        exact(self.state, ContinuityState)


def assess_continuity(inventory, scope, objective, estimate, expected_plan_reference,
                      expected_plan_revision, boundaries, now):
    try:
        inventory = detached(inventory, CriticalAssetInventory)
        scope = detached(scope, AssetScope)
        identifier(expected_plan_reference)
        revision(expected_plan_revision)
        utc(now)
        if objective is None or estimate is None:
            return ContinuityAssessment(ContinuityState.UNKNOWN)
        objective = detached(objective, RecoveryObjective)
        estimate = detached(estimate, ContinuityEstimate)
        if (objective.scope != scope or estimate.scope != scope
                or estimate.plan_reference != expected_plan_reference
                or estimate.plan_revision != expected_plan_revision
                or objective.observed_at > estimate.observed_at or estimate.observed_at > now):
            return ContinuityAssessment(ContinuityState.REJECTED)
        resolution = inventory.resolve(scope.asset, now)
        if resolution.state is not InventoryState.CURRENT:
            return ContinuityAssessment(ContinuityState.UNKNOWN)
        if resolution.asset.scope != scope:
            return ContinuityAssessment(ContinuityState.REJECTED)
        if not fresh(objective.observed_at, now) or not fresh(estimate.observed_at, now):
            return ContinuityAssessment(ContinuityState.UNKNOWN)
        dependencies = assess_asset_dependencies(inventory, scope, boundaries, now)
        if dependencies.state is DependencyState.REJECTED:
            return ContinuityAssessment(ContinuityState.REJECTED)
        if dependencies.state is not DependencyState.REFERENCE_CONSISTENT:
            return ContinuityAssessment(ContinuityState.UNKNOWN)
        within = (estimate.estimated_outage_seconds <= objective.maximum_outage_seconds
                  and estimate.estimated_data_loss_seconds <= objective.maximum_data_loss_seconds)
        return ContinuityAssessment(ContinuityState.REPORTED_WITHIN_OBJECTIVES if within
                                    else ContinuityState.REPORTED_EXCEEDS_OBJECTIVES)
    except (ValueError, TypeError, AttributeError, OverflowError):
        return ContinuityAssessment(ContinuityState.REJECTED)
