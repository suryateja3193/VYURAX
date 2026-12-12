"""Read-only privileged account and independent identity lifecycle references."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer7_infrastructure_models import (
    ReferenceBoundary, AccountReference, ContextReference, ContextKind,
    AdministrativeRequest, Lifecycle, MAX_REFERENCE_AGE, detached, exact, revision, utc,
)
from backend.app.core.layer7_infrastructure_inventory import (
    InfrastructureInventory, InventoryOutcome, resolve_infrastructure_asset,
)


class Availability(str, Enum):
    AVAILABLE = 'AVAILABLE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'


class AccountOutcome(str, Enum):
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    DENIED_REFERENCE = 'DENIED_REFERENCE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


@dataclass(frozen=True, slots=True)
class IdentityLifecycleReference(ReferenceBoundary):
    account: AccountReference
    identity: ContextReference
    lifecycle: Lifecycle
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'account', detached(self.account, AccountReference))
        object.__setattr__(self, 'identity', detached(self.identity, ContextReference))
        exact(self.lifecycle, Lifecycle)
        utc(self.observed_at)
        if self.identity.kind is not ContextKind.IDENTITY or max(self.account.observed_at, self.identity.observed_at) > self.observed_at:
            raise ValueError('Invalid identity lifecycle binding')


@dataclass(frozen=True, slots=True)
class AccountInventory(ReferenceBoundary):
    revision: int
    observed_at: datetime
    accounts: tuple[AccountReference, ...] = ()

    def __post_init__(self):
        revision(self.revision)
        utc(self.observed_at)
        if type(self.accounts) is not tuple or len(self.accounts) > 4096:
            raise ValueError('Invalid account inventory')
        values = tuple(detached(a, AccountReference) for a in self.accounts)
        if len({_key(a) for a in values}) != len(values) or any(a.observed_at > self.observed_at for a in values):
            raise ValueError('Duplicate or future account reference')
        object.__setattr__(self, 'accounts', tuple(sorted(values, key=_key)))


def _key(account):
    return (account.scope.asset.issuer_reference, account.scope.asset.asset_id,
            account.account_issuer, account.account_id)


def fresh(observed, evaluated):
    return observed <= evaluated and evaluated - observed < MAX_REFERENCE_AGE


@dataclass(frozen=True, slots=True)
class AccountAssessment(ReferenceBoundary):
    outcome: AccountOutcome
    evaluated_at: datetime
    request: AdministrativeRequest | None = None

    def __post_init__(self):
        exact(self.outcome, AccountOutcome)
        utc(self.evaluated_at)
        if self.outcome is AccountOutcome.REVIEWABLE_REFERENCE:
            request = detached(self.request, AdministrativeRequest)
            if request.account.lifecycle is not Lifecycle.ACTIVE or not fresh(request.observed_at, self.evaluated_at):
                raise ValueError('Ineligible request')
            object.__setattr__(self, 'request', request)
        elif self.request is not None:
            raise ValueError('Ineligible assessment exposes request')


def assess_account_reference(request, assets, expected_asset_revision, accounts,
                             expected_account_inventory_revision, identity, evaluated_at,
                             *, availability=Availability.AVAILABLE):
    utc(evaluated_at)
    O = AccountOutcome
    def result(outcome, ref=None):
        return AccountAssessment(outcome, evaluated_at, ref)
    try:
        exact(availability, Availability)
        request = detached(request, AdministrativeRequest)
        revision(expected_asset_revision)
        revision(expected_account_inventory_revision)
        if availability is Availability.UNAVAILABLE:
            return result(O.UNAVAILABLE)
        if availability is Availability.UNKNOWN or any(x is None for x in (assets, accounts, identity)):
            return result(O.UNKNOWN)
        assets = detached(assets, InfrastructureInventory)
        accounts = detached(accounts, AccountInventory)
        identity = detached(identity, IdentityLifecycleReference)
        if accounts.revision != expected_account_inventory_revision:
            return result(O.REJECTED)
        if identity.account != request.account or identity.identity != request.identity:
            return result(O.REJECTED)
        current = next((a for a in accounts.accounts if _key(a) == _key(request.account)), None)
        if current is not None and current != request.account:
            return result(O.REJECTED)
        times = (request.observed_at, request.account.observed_at, request.identity.observed_at,
                 identity.observed_at, accounts.observed_at)
        if any(t > evaluated_at for t in times) or identity.observed_at > request.observed_at:
            return result(O.REJECTED)
        asset = resolve_infrastructure_asset(assets, request.account.scope, expected_asset_revision, evaluated_at)
        if asset.outcome in (InventoryOutcome.REVISION_MISMATCH, InventoryOutcome.FUTURE_REFERENCE):
            return result(O.REJECTED)
        if current is None or any(not fresh(t, evaluated_at) for t in times):
            return result(O.UNKNOWN)
        if asset.outcome is InventoryOutcome.NOT_ACTIVE or any(s in (Lifecycle.INACTIVE, Lifecycle.RETIRED, Lifecycle.DISCOVERED) for s in (current.lifecycle, identity.lifecycle)):
            return result(O.DENIED_REFERENCE)
        if asset.outcome is not InventoryOutcome.REFERENCE_FOUND or Lifecycle.UNKNOWN in (current.lifecycle, identity.lifecycle):
            return result(O.UNKNOWN)
        if asset.asset.observed_at > request.observed_at:
            return result(O.REJECTED)
        return result(O.REVIEWABLE_REFERENCE, request)
    except (ValueError, TypeError, AttributeError):
        return result(O.REJECTED)
