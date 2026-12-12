"""Scoped advisory access policy; never grants or enforces access."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer8_critical_asset_models import (
    AssetScope, ReferenceBoundary, detached, identifier, revision, utc, fresh, exact,
)
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory, InventoryState


class Action(str, Enum):
    READ = 'READ'
    MODIFY = 'MODIFY'
    ADMINISTER = 'ADMINISTER'
    RECOVER = 'RECOVER'


class Effect(str, Enum):
    ALLOW_REFERENCE = 'ALLOW_REFERENCE'
    DENY_REFERENCE = 'DENY_REFERENCE'


class PolicyState(str, Enum):
    ADVISORY_MATCH = 'ADVISORY_MATCH'
    DENIED = 'DENIED'
    UNKNOWN = 'UNKNOWN'
    REJECTED = 'REJECTED'


@dataclass(frozen=True, slots=True)
class AccessContext(ReferenceBoundary):
    scope: AssetScope
    principal_reference: str
    action: Action
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        identifier(self.principal_reference)
        exact(self.action, Action)
        utc(self.observed_at)


@dataclass(frozen=True, slots=True)
class PolicyRule:
    principal_reference: str
    action: Action
    effect: Effect

    def __post_init__(self):
        identifier(self.principal_reference)
        exact(self.action, Action)
        exact(self.effect, Effect)


@dataclass(frozen=True, slots=True)
class AssetPolicy(ReferenceBoundary):
    scope: AssetScope
    policy_reference: str
    policy_revision: int
    observed_at: datetime
    rules: tuple

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        identifier(self.policy_reference)
        revision(self.policy_revision)
        utc(self.observed_at)
        if type(self.rules) is not tuple or len(self.rules) > 256:
            raise ValueError('Invalid policy rule inventory')
        object.__setattr__(self, 'rules', tuple(detached(x, PolicyRule) for x in self.rules))


@dataclass(frozen=True, slots=True)
class PolicyAssessment(ReferenceBoundary):
    state: PolicyState

    def __post_init__(self):
        exact(self.state, PolicyState)


def assess_asset_policy(inventory, request, policy, expected_policy_reference, expected_policy_revision, now):
    try:
        inventory = detached(inventory, CriticalAssetInventory)
        request = detached(request, AccessContext)
        identifier(expected_policy_reference)
        revision(expected_policy_revision)
        utc(now)
        if policy is None:
            return PolicyAssessment(PolicyState.UNKNOWN)
        policy = detached(policy, AssetPolicy)
        if (policy.scope != request.scope or policy.policy_reference != expected_policy_reference
                or policy.policy_revision != expected_policy_revision):
            return PolicyAssessment(PolicyState.REJECTED)
        resolved = inventory.resolve(request.scope.asset, now)
        if resolved.state is not InventoryState.CURRENT:
            return PolicyAssessment(PolicyState.UNKNOWN)
        if resolved.asset.scope != request.scope:
            return PolicyAssessment(PolicyState.REJECTED)
        if request.observed_at > now or policy.observed_at > now:
            return PolicyAssessment(PolicyState.REJECTED)
        if not fresh(request.observed_at, now) or not fresh(policy.observed_at, now):
            return PolicyAssessment(PolicyState.UNKNOWN)
        effects = {r.effect for r in policy.rules if r.principal_reference == request.principal_reference
                   and r.action is request.action}
        if Effect.DENY_REFERENCE in effects or not effects:
            return PolicyAssessment(PolicyState.DENIED)
        return PolicyAssessment(PolicyState.ADVISORY_MATCH)
    except (ValueError, TypeError, AttributeError, OverflowError):
        return PolicyAssessment(PolicyState.REJECTED)
