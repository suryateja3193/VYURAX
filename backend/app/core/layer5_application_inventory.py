"""Detached application and deployment inventory reference operations.

No discovery, durable inventory, access grant or live enforcement occurs.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.models.layer5_application_models import (
    ApplicationKey, ApplicationReference, ApplicationLifecycle,
    DeploymentScope, DeploymentReference, ReferenceBoundary,
    MAX_REVISION, _boundary, _copy, _exact, _integer, _utc,
)

MAX_APPLICATIONS = 4096
MAX_DEPLOYMENTS = 16384
MAX_REFERENCE_AGE = timedelta(seconds=300)
L = ApplicationLifecycle


def _app_key(value):
    return value.key.issuer_reference, value.key.application_id


def _dep_key(value):
    scope = value.scope
    return scope.application.issuer_reference, scope.application.application_id, scope.deployment_id


@dataclass(frozen=True, slots=True)
class ApplicationInventory(ReferenceBoundary):
    revision: int
    observed_at: datetime
    applications: tuple[ApplicationReference, ...] = ()
    deployments: tuple[DeploymentReference, ...] = ()

    def __post_init__(self):
        _integer(self.revision)
        at = _utc(self.observed_at)
        if type(self.applications) is not tuple or len(self.applications) > MAX_APPLICATIONS:
            raise ValueError('Invalid application inventory capacity')
        if type(self.deployments) is not tuple or len(self.deployments) > MAX_DEPLOYMENTS:
            raise ValueError('Invalid deployment inventory capacity')
        apps = tuple(_copy(x, ApplicationReference) for x in self.applications)
        deps = tuple(_copy(x, DeploymentReference) for x in self.deployments)
        by_key = {x.key: x for x in apps}
        if len(by_key) != len(apps) or len({_dep_key(x) for x in deps}) != len(deps):
            raise ValueError('Duplicate inventory identity')
        if any(x.observed_at > at for x in apps + deps):
            raise ValueError('Future inventory member')
        for dep in deps:
            app = by_key.get(dep.scope.application)
            if app is None or dep.scope.application_revision != app.revision:
                raise ValueError('Deployment application scope mismatch')
            if dep.observed_at < app.observed_at:
                raise ValueError('Deployment observation precedes application revision')
            if dep.lifecycle is L.ACTIVE and app.lifecycle is not L.ACTIVE:
                raise ValueError('Active deployment requires active application')
            if app.lifecycle is L.RETIRED and dep.lifecycle is not L.RETIRED:
                raise ValueError('Retired application requires retired deployments')
        object.__setattr__(self, 'observed_at', at)
        object.__setattr__(self, 'applications', tuple(sorted(apps, key=_app_key)))
        object.__setattr__(self, 'deployments', tuple(sorted(deps, key=_dep_key)))


def _inventory(value):
    _exact(value, ApplicationInventory)
    _boundary(value)
    return ApplicationInventory(value.revision, value.observed_at, value.applications, value.deployments)


class InventoryOutcome(str, Enum):
    REFERENCE_FOUND = 'REFERENCE_FOUND'
    UNKNOWN_APPLICATION = 'UNKNOWN_APPLICATION'
    UNKNOWN_DEPLOYMENT = 'UNKNOWN_DEPLOYMENT'
    LIFECYCLE_UNKNOWN = 'LIFECYCLE_UNKNOWN'
    NOT_ACTIVE = 'NOT_ACTIVE'
    STALE_REFERENCE = 'STALE_REFERENCE'
    FUTURE_REFERENCE = 'FUTURE_REFERENCE'
    REVISION_MISMATCH = 'REVISION_MISMATCH'


@dataclass(frozen=True, slots=True)
class InventoryResolution(ReferenceBoundary):
    outcome: InventoryOutcome
    application: ApplicationReference | None = None
    deployment: DeploymentReference | None = None

    def __post_init__(self):
        _exact(self.outcome, InventoryOutcome)
        if self.outcome is InventoryOutcome.REFERENCE_FOUND:
            app = _copy(self.application, ApplicationReference)
            if app.lifecycle is not L.ACTIVE:
                raise ValueError('Nonactive application resolution')
            object.__setattr__(self, 'application', app)
            if self.deployment is not None:
                dep = _copy(self.deployment, DeploymentReference)
                if (dep.lifecycle is not L.ACTIVE or dep.scope.application != app.key
                        or dep.scope.application_revision != app.revision or dep.observed_at < app.observed_at):
                    raise ValueError('Invalid resolved deployment scope')
                object.__setattr__(self, 'deployment', dep)
        elif self.application is not None or self.deployment is not None:
            raise ValueError('Unresolved result cannot carry references')


def _freshness(at, now):
    if at > now:
        return InventoryOutcome.FUTURE_REFERENCE
    if now - at >= MAX_REFERENCE_AGE:
        return InventoryOutcome.STALE_REFERENCE
    return None


def _lifecycle(value):
    if value is L.UNKNOWN:
        return InventoryOutcome.LIFECYCLE_UNKNOWN
    if value is not L.ACTIVE:
        return InventoryOutcome.NOT_ACTIVE
    return None


def _resolve_app(snapshot, key, revision, inventory_revision, now):
    O = InventoryOutcome
    if snapshot.revision != inventory_revision:
        return InventoryResolution(O.REVISION_MISMATCH)
    failure = _freshness(snapshot.observed_at, now)
    if failure is not None:
        return InventoryResolution(failure)
    app = next((x for x in snapshot.applications if x.key == key), None)
    if app is None:
        return InventoryResolution(O.UNKNOWN_APPLICATION)
    if app.revision != revision:
        return InventoryResolution(O.REVISION_MISMATCH)
    failure = _freshness(app.observed_at, now) or _lifecycle(app.lifecycle)
    return InventoryResolution(failure) if failure is not None else InventoryResolution(O.REFERENCE_FOUND, app)


def resolve_application_reference(inventory, key, expected_application_revision,
                                  expected_inventory_revision, evaluated_at):
    snapshot = _inventory(inventory)
    key = _copy(key, ApplicationKey)
    _integer(expected_application_revision)
    _integer(expected_inventory_revision)
    return _resolve_app(snapshot, key, expected_application_revision,
                        expected_inventory_revision, _utc(evaluated_at))


def resolve_deployment_reference(inventory, scope, expected_inventory_revision, evaluated_at):
    snapshot = _inventory(inventory)
    scope = _copy(scope, DeploymentScope)
    _integer(expected_inventory_revision)
    now = _utc(evaluated_at)
    result = _resolve_app(snapshot, scope.application, scope.application_revision,
                          expected_inventory_revision, now)
    O = InventoryOutcome
    if result.outcome is not O.REFERENCE_FOUND:
        return result
    dep = next((x for x in snapshot.deployments if x.scope.application == scope.application
                and x.scope.deployment_id == scope.deployment_id), None)
    if dep is None:
        return InventoryResolution(O.UNKNOWN_DEPLOYMENT)
    if dep.scope != scope:
        return InventoryResolution(O.REVISION_MISMATCH)
    failure = _freshness(dep.observed_at, now) or _lifecycle(dep.lifecycle)
    return InventoryResolution(failure) if failure is not None else InventoryResolution(O.REFERENCE_FOUND, result.application, dep)


def _transition(old, new):
    allowed = {
        L.DISCOVERED: (L.DISCOVERED, L.ACTIVE, L.INACTIVE, L.RETIRED, L.UNKNOWN),
        L.ACTIVE: (L.ACTIVE, L.INACTIVE, L.RETIRED, L.UNKNOWN),
        L.INACTIVE: (L.INACTIVE, L.ACTIVE, L.RETIRED, L.UNKNOWN),
        L.UNKNOWN: (L.UNKNOWN, L.DISCOVERED, L.RETIRED),
        L.RETIRED: (),
    }
    if new not in allowed[old]:
        raise ValueError('Invalid lifecycle transition')


def apply_inventory_transition(inventory, proposed, expected_inventory_revision, evaluated_at):
    """Validate an entire successor atomically in memory; errors leave inputs unchanged.

    A prior snapshot may be historical. Every changed observation and the
    proposed snapshot must be fresh. Retired identities cannot be removed.
    """
    old, new = _inventory(inventory), _inventory(proposed)
    _integer(expected_inventory_revision)
    now = _utc(evaluated_at)
    if old.revision != expected_inventory_revision or old.revision == MAX_REVISION or new.revision != old.revision + 1:
        raise ValueError('Inventory revision conflict')
    if new.observed_at <= old.observed_at or _freshness(new.observed_at, now) is not None:
        raise ValueError('Invalid successor observation time')
    changed = 0
    for before, after, key, revision in (
        (old.applications, new.applications, _app_key, lambda x: x.revision),
        (old.deployments, new.deployments, _dep_key, lambda x: x.scope.deployment_revision),
    ):
        previous = {key(x): x for x in before}
        following = {key(x): x for x in after}
        if not previous.keys() <= following.keys():
            raise ValueError('Inventory identity removal prohibited')
        for identity, item in following.items():
            prior = previous.get(identity)
            if prior == item:
                continue
            changed += 1
            if _freshness(item.observed_at, now) is not None or item.observed_at <= old.observed_at:
                raise ValueError('Invalid changed observation time')
            if prior is None:
                if revision(item) != 1 or item.lifecycle is not L.DISCOVERED:
                    raise ValueError('New identity must begin discovered at revision one')
                continue
            if revision(prior) == MAX_REVISION or revision(item) != revision(prior) + 1:
                raise ValueError('Member revision conflict')
            if item.observed_at <= prior.observed_at:
                raise ValueError('Member time regression')
            if type(item) is ApplicationReference and item.kind is not prior.kind:
                raise ValueError('Application kind cannot change')
            if type(item) is DeploymentReference and prior.lifecycle is L.RETIRED:
                # Permit only parent-revision rebinding, not retirement reversal.
                if (item.lifecycle is not L.RETIRED or item.release_version != prior.release_version
                        or item.scope.application_revision == prior.scope.application_revision):
                    raise ValueError('Retired deployment is terminal')
            else:
                _transition(prior.lifecycle, item.lifecycle)
    if not changed:
        raise ValueError('Empty inventory transition')
    return new
