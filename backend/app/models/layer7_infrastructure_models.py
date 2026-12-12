"""Immutable, reference-only privileged infrastructure metadata."""
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta, timezone
from enum import Enum
import re

MAX_REVISION = 2**63 - 1
MAX_REFERENCE_AGE = timedelta(seconds=300)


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


def digest_reference(value):
    if type(value) is not str or not re.fullmatch(r'[0-9a-f]{64}', value):
        raise ValueError('Invalid SHA-256 reference')
    return value


def exact(value, expected):
    if type(value) is not expected:
        raise ValueError('Unexpected reference type')
    return value


@dataclass(frozen=True, slots=True)
class ReferenceBoundary:
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    privileged_access_granted: bool = field(default=False, init=False)
    administrative_command_executed: bool = field(default=False, init=False)
    source_provenance_authenticated: bool = field(default=False, init=False)
    operational_evidence_authenticated: bool = field(default=False, init=False)
    live_infrastructure_collection_verified: bool = field(default=False, init=False)
    privileged_policy_enforced: bool = field(default=False, init=False)
    trust_restoration_authorized: bool = field(default=False, init=False)
    production_readiness_established: bool = field(default=False, init=False)


def detached(value, expected):
    exact(value, expected)
    if isinstance(value, ReferenceBoundary):
        for item in fields(ReferenceBoundary):
            if getattr(value, item.name) is not item.default:
                raise ValueError('Reference boundary changed')
    return expected(**{item.name: getattr(value, item.name) for item in fields(expected) if item.init})


class Lifecycle(str, Enum):
    DISCOVERED = 'DISCOVERED'
    ACTIVE = 'ACTIVE'
    INACTIVE = 'INACTIVE'
    RETIRED = 'RETIRED'
    UNKNOWN = 'UNKNOWN'


class AssetKind(str, Enum):
    MANAGEMENT_PLANE = 'MANAGEMENT_PLANE'
    NETWORK_INFRASTRUCTURE = 'NETWORK_INFRASTRUCTURE'
    COMPUTE_INFRASTRUCTURE = 'COMPUTE_INFRASTRUCTURE'
    IDENTITY_INFRASTRUCTURE = 'IDENTITY_INFRASTRUCTURE'
    SECURITY_INFRASTRUCTURE = 'SECURITY_INFRASTRUCTURE'
    STORAGE_INFRASTRUCTURE = 'STORAGE_INFRASTRUCTURE'
    UNKNOWN = 'UNKNOWN'


class Criticality(str, Enum):
    HIGH = 'HIGH'
    CRITICAL = 'CRITICAL'
    STANDARD = 'STANDARD'
    UNKNOWN = 'UNKNOWN'


class AdministrativeAction(str, Enum):
    READ_CONFIGURATION = 'READ_CONFIGURATION'
    CHANGE_CONFIGURATION = 'CHANGE_CONFIGURATION'
    MANAGE_IDENTITY = 'MANAGE_IDENTITY'
    MANAGE_SERVICE = 'MANAGE_SERVICE'
    MANAGE_NETWORK = 'MANAGE_NETWORK'
    MANAGE_STORAGE = 'MANAGE_STORAGE'
    UNKNOWN = 'UNKNOWN'


class ContextKind(str, Enum):
    IDENTITY = 'IDENTITY'
    AUTHORIZATION = 'AUTHORIZATION'
    WORKLOAD = 'WORKLOAD'
    APPLICATION = 'APPLICATION'


class SessionState(str, Enum):
    OPEN_REPORTED = 'OPEN_REPORTED'
    CLOSED_REPORTED = 'CLOSED_REPORTED'
    REVOKED_REPORTED = 'REVOKED_REPORTED'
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
class InfrastructureAsset(ReferenceBoundary):
    scope: AssetScope
    kind: AssetKind
    criticality: Criticality
    lifecycle: Lifecycle
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        exact(self.kind, AssetKind)
        exact(self.criticality, Criticality)
        exact(self.lifecycle, Lifecycle)
        utc(self.observed_at)


@dataclass(frozen=True, slots=True)
class ManagementBoundary(ReferenceBoundary):
    scope: AssetScope
    boundary_id: str
    revision: int
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        identifier(self.boundary_id)
        revision(self.revision)
        utc(self.observed_at)


@dataclass(frozen=True, slots=True)
class AccountReference(ReferenceBoundary):
    scope: AssetScope
    account_issuer: str
    account_id: str
    revision: int
    lifecycle: Lifecycle
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        identifier(self.account_issuer)
        identifier(self.account_id)
        revision(self.revision)
        exact(self.lifecycle, Lifecycle)
        utc(self.observed_at)


@dataclass(frozen=True, slots=True)
class ContextReference(ReferenceBoundary):
    kind: ContextKind
    issuer_reference: str
    context_id: str
    revision: int
    observed_at: datetime

    def __post_init__(self):
        exact(self.kind, ContextKind)
        identifier(self.issuer_reference)
        identifier(self.context_id)
        revision(self.revision)
        utc(self.observed_at)


@dataclass(frozen=True, slots=True)
class AdministrativeRequest(ReferenceBoundary):
    account: AccountReference
    boundary: ManagementBoundary
    action: AdministrativeAction
    purpose_reference: str
    observed_at: datetime
    identity: ContextReference
    authorization: ContextReference
    workload: ContextReference
    application: ContextReference

    def __post_init__(self):
        for name, cls in (('account', AccountReference), ('boundary', ManagementBoundary)):
            object.__setattr__(self, name, detached(getattr(self, name), cls))
        if self.account.scope != self.boundary.scope:
            raise ValueError('Asset scope mismatch')
        exact(self.action, AdministrativeAction)
        identifier(self.purpose_reference)
        utc(self.observed_at)
        for name, kind in (('identity', ContextKind.IDENTITY), ('authorization', ContextKind.AUTHORIZATION),
                           ('workload', ContextKind.WORKLOAD), ('application', ContextKind.APPLICATION)):
            value = detached(getattr(self, name), ContextReference)
            if value.kind is not kind or value.observed_at > self.observed_at:
                raise ValueError('Context mismatch')
            object.__setattr__(self, name, value)
        if max(self.account.observed_at, self.boundary.observed_at) > self.observed_at:
            raise ValueError('Reference chronology mismatch')


@dataclass(frozen=True, slots=True)
class SessionReference(ReferenceBoundary):
    request: AdministrativeRequest
    session_id: str
    revision: int
    state: SessionState
    opened_at: datetime
    observed_at: datetime
    expires_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'request', detached(self.request, AdministrativeRequest))
        identifier(self.session_id)
        revision(self.revision)
        exact(self.state, SessionState)
        for t in (self.opened_at, self.observed_at, self.expires_at):
            utc(t)
        if not self.request.observed_at <= self.opened_at <= self.observed_at or self.expires_at <= self.opened_at:
            raise ValueError('Invalid session chronology')


@dataclass(frozen=True, slots=True)
class ConfigurationReference(ReferenceBoundary):
    scope: AssetScope
    configuration_id: str
    revision: int
    reported_sha256: str
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', detached(self.scope, AssetScope))
        identifier(self.configuration_id)
        revision(self.revision)
        digest_reference(self.reported_sha256)
        utc(self.observed_at)


@dataclass(frozen=True, slots=True)
class OperationObservation(ReferenceBoundary):
    request: AdministrativeRequest
    event_id: str
    source_reference: str
    occurred_at: datetime
    observed_at: datetime
    reported_evidence_sha256: str

    def __post_init__(self):
        object.__setattr__(self, 'request', detached(self.request, AdministrativeRequest))
        identifier(self.event_id)
        identifier(self.source_reference)
        utc(self.occurred_at)
        utc(self.observed_at)
        if not self.request.observed_at <= self.occurred_at <= self.observed_at:
            raise ValueError('Invalid event chronology')
        digest_reference(self.reported_evidence_sha256)
