"""Immutable critical-asset metadata; no live authority or collection."""
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone, timedelta
from enum import Enum
import re

MAX_REVISION = 2**63 - 1
MAX_REFERENCE_AGE = timedelta(seconds=300)
MAX_DEPENDENCIES = 64


def identifier(value):
    if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', value):
        raise ValueError('Invalid opaque reference')
    return value


def revision(value):
    if type(value) is not int or not 1 <= value <= MAX_REVISION:
        raise ValueError('Invalid revision')
    return value


def utc(value):
    if type(value) is not datetime or value.tzinfo is not timezone.utc:
        raise ValueError('UTC timestamp required')
    return value


def exact(value, expected):
    if type(value) is not expected:
        raise ValueError('Unexpected reference type')
    return value


def digest_reference(value):
    if type(value) is not str or not re.fullmatch(r'[0-9a-f]{64}', value):
        raise ValueError('Invalid digest reference')
    return value


@dataclass(frozen=True, slots=True)
class ReferenceBoundary:
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    source_provenance_authenticated: bool = field(default=False, init=False)
    live_asset_protection_verified: bool = field(default=False, init=False)
    asset_access_granted: bool = field(default=False, init=False)
    recovery_executed: bool = field(default=False, init=False)
    production_readiness_established: bool = field(default=False, init=False)


def detached(value, expected):
    exact(value, expected)
    if isinstance(value, ReferenceBoundary):
        for item in fields(ReferenceBoundary):
            if getattr(value, item.name) is not item.default:
                raise ValueError('Reference boundary changed')
    return expected(**{item.name: getattr(value, item.name) for item in fields(expected) if item.init})


class AssetKind(str, Enum):
    ESSENTIAL_SERVICE = 'ESSENTIAL_SERVICE'
    CRITICAL_DATA = 'CRITICAL_DATA'
    CONTROL_SYSTEM = 'CONTROL_SYSTEM'
    TRUST_ANCHOR = 'TRUST_ANCHOR'
    RECOVERY_INFRASTRUCTURE = 'RECOVERY_INFRASTRUCTURE'
    UNKNOWN = 'UNKNOWN'


class Criticality(str, Enum):
    CRITICAL = 'CRITICAL'
    HIGH = 'HIGH'
    UNKNOWN = 'UNKNOWN'


class Lifecycle(str, Enum):
    DISCOVERED = 'DISCOVERED'
    ACTIVE = 'ACTIVE'
    INACTIVE = 'INACTIVE'
    RETIRED = 'RETIRED'
    UNKNOWN = 'UNKNOWN'


@dataclass(frozen=True, slots=True)
class AssetKey:
    issuer_reference: str
    asset_id: str

    def __post_init__(self):
        identifier(self.issuer_reference)
        identifier(self.asset_id)


@dataclass(frozen=True, slots=True)
class AssetScope:
    asset: AssetKey
    revision: int

    def __post_init__(self):
        object.__setattr__(self, 'asset', detached(self.asset, AssetKey))
        revision(self.revision)


@dataclass(frozen=True, slots=True)
class CriticalAsset(ReferenceBoundary):
    scope: AssetScope
    kind: AssetKind
    criticality: Criticality
    lifecycle: Lifecycle
    observed_at: datetime
    dependency_references: tuple = ()

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        exact(self.kind, AssetKind)
        exact(self.criticality, Criticality)
        exact(self.lifecycle, Lifecycle)
        utc(self.observed_at)
        if type(self.dependency_references) is not tuple or len(self.dependency_references) > MAX_DEPENDENCIES:
            raise ValueError('Invalid dependency references')
        refs = tuple(detached(x, AssetKey) for x in self.dependency_references)
        if len(set(refs)) != len(refs) or self.scope.asset in refs:
            raise ValueError('Duplicate or self dependency')
        object.__setattr__(self, 'dependency_references', refs)


@dataclass(frozen=True, slots=True)
class RecoveryObjective(ReferenceBoundary):
    scope: AssetScope
    maximum_outage_seconds: int
    maximum_data_loss_seconds: int
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        for value in (self.maximum_outage_seconds, self.maximum_data_loss_seconds):
            if type(value) is not int or not 0 <= value <= 31536000:
                raise ValueError('Invalid recovery objective')
        utc(self.observed_at)


@dataclass(frozen=True, slots=True)
class IntegrityReference(ReferenceBoundary):
    scope: AssetScope
    baseline_digest: str
    observed_digest: str
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        digest_reference(self.baseline_digest)
        digest_reference(self.observed_digest)
        utc(self.observed_at)


def fresh(observed_at, now):
    utc(observed_at)
    utc(now)
    return timedelta(0) <= now - observed_at <= MAX_REFERENCE_AGE
