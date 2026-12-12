"""Immutable, bounded application-security reference contracts.

All input identifiers are opaque references, not URLs, filesystem paths,
credentials or authenticated identities. No collection or enforcement occurs.
"""
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from enum import Enum
import re

MAX_REVISION = 2**63 - 1
MAX_CONTENT_BYTES = 2**63 - 1


class ApplicationKind(str, Enum):
    WEB_APPLICATION = 'WEB_APPLICATION'
    API_SERVICE = 'API_SERVICE'
    BACKEND_SERVICE = 'BACKEND_SERVICE'
    WORKER = 'WORKER'


class ApplicationLifecycle(str, Enum):
    DISCOVERED = 'DISCOVERED'
    ACTIVE = 'ACTIVE'
    INACTIVE = 'INACTIVE'
    RETIRED = 'RETIRED'
    UNKNOWN = 'UNKNOWN'


class RequestMethod(str, Enum):
    GET = 'GET'
    HEAD = 'HEAD'
    POST = 'POST'
    PUT = 'PUT'
    PATCH = 'PATCH'
    DELETE = 'DELETE'
    OPTIONS = 'OPTIONS'


class ContentKind(str, Enum):
    NONE_REPORTED = 'NONE_REPORTED'
    JSON = 'JSON'
    FORM = 'FORM'
    TEXT = 'TEXT'
    BINARY = 'BINARY'
    OTHER = 'OTHER'
    UNKNOWN = 'UNKNOWN'


class ValidationState(str, Enum):
    REPORTED_VALID = 'REPORTED_VALID'
    REPORTED_INVALID = 'REPORTED_INVALID'
    UNKNOWN = 'UNKNOWN'


class ObservationOrigin(str, Enum):
    REPORTED = 'REPORTED'
    SYNTHETIC_LABORATORY = 'SYNTHETIC_LABORATORY'


def _identifier(value):
    if type(value) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', value) is None:
        raise ValueError('Invalid opaque identifier')


def _integer(value, maximum=MAX_REVISION, minimum=1):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError('Invalid bounded integer')


def _exact(value, expected):
    if type(value) is not expected:
        raise TypeError('Unexpected reference type')


def _utc(value):
    if type(value) is not datetime or value.utcoffset() is None:
        raise ValueError('Timezone-aware datetime required')
    return value.astimezone(timezone.utc)


def _digest(value):
    if type(value) is not str or re.fullmatch(r'[0-9a-f]{64}', value) is None:
        raise ValueError('Invalid canonical SHA-256 digest')


def _version(value):
    if type(value) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:+-]{0,127}', value) is None:
        raise ValueError('Invalid opaque version reference')


@dataclass(frozen=True, slots=True)
class ReferenceBoundary:
    reference_only: bool = field(default=True, init=False)
    source_provenance_authenticated: bool = field(default=False, init=False)
    operational_evidence_authenticated: bool = field(default=False, init=False)
    operationally_authorized: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    live_application_enforcement_verified: bool = field(default=False, init=False)
    live_application_collection_verified: bool = field(default=False, init=False)
    application_policy_enforced: bool = field(default=False, init=False)
    application_access_granted: bool = field(default=False, init=False)
    human_review_required: bool = field(default=True, init=False)


def _boundary(value):
    for item in fields(ReferenceBoundary):
        if getattr(value, item.name) is not item.default:
            raise ValueError('Invalid reference authority boundary')


def _copy(value, expected):
    _exact(value, expected)
    if isinstance(value, ReferenceBoundary):
        _boundary(value)
    return expected(**{item.name: getattr(value, item.name) for item in fields(expected) if item.init})


def _normalize_time(value, name):
    object.__setattr__(value, name, _utc(getattr(value, name)))


def _event_times(value):
    _normalize_time(value, 'occurred_at')
    _normalize_time(value, 'observed_at')
    if value.observed_at < value.occurred_at:
        raise ValueError('Observation precedes occurrence')


@dataclass(frozen=True, slots=True)
class ApplicationKey:
    issuer_reference: str
    application_id: str

    def __post_init__(self):
        _identifier(self.issuer_reference)
        _identifier(self.application_id)


@dataclass(frozen=True, slots=True)
class ApplicationReference(ReferenceBoundary):
    key: ApplicationKey
    kind: ApplicationKind
    lifecycle: ApplicationLifecycle
    revision: int
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'key', _copy(self.key, ApplicationKey))
        _exact(self.kind, ApplicationKind)
        _exact(self.lifecycle, ApplicationLifecycle)
        _integer(self.revision)
        _normalize_time(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class DeploymentScope(ReferenceBoundary):
    application: ApplicationKey
    application_revision: int
    deployment_id: str
    deployment_revision: int

    def __post_init__(self):
        object.__setattr__(self, 'application', _copy(self.application, ApplicationKey))
        _integer(self.application_revision)
        _identifier(self.deployment_id)
        _integer(self.deployment_revision)


@dataclass(frozen=True, slots=True)
class DeploymentReference(ReferenceBoundary):
    scope: DeploymentScope
    lifecycle: ApplicationLifecycle
    release_version: str
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', _copy(self.scope, DeploymentScope))
        _exact(self.lifecycle, ApplicationLifecycle)
        _version(self.release_version)
        _normalize_time(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class RouteReference(ReferenceBoundary):
    scope: DeploymentScope
    service_id: str
    route_id: str
    method: RequestMethod
    route_revision: int
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', _copy(self.scope, DeploymentScope))
        _identifier(self.service_id)
        _identifier(self.route_id)
        _exact(self.method, RequestMethod)
        _integer(self.route_revision)
        _normalize_time(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class PolicyReference(ReferenceBoundary):
    scope: DeploymentScope
    policy_id: str
    policy_revision: int
    effective_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', _copy(self.scope, DeploymentScope))
        _identifier(self.policy_id)
        _integer(self.policy_revision)
        _normalize_time(self, 'effective_at')


@dataclass(frozen=True, slots=True)
class RequestReference(ReferenceBoundary):
    route: RouteReference
    policy: PolicyReference
    request_id: str
    content_kind: ContentKind
    reported_content_bytes: int | None
    validation: ValidationState
    occurred_at: datetime
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'route', _copy(self.route, RouteReference))
        object.__setattr__(self, 'policy', _copy(self.policy, PolicyReference))
        if self.route.scope != self.policy.scope:
            raise ValueError('Route and policy scope mismatch')
        _identifier(self.request_id)
        _exact(self.content_kind, ContentKind)
        _exact(self.validation, ValidationState)
        if self.reported_content_bytes is not None:
            _integer(self.reported_content_bytes, MAX_CONTENT_BYTES, minimum=0)
        if self.content_kind is ContentKind.NONE_REPORTED and self.reported_content_bytes not in (None, 0):
            raise ValueError('Contradictory content metadata')
        _event_times(self)
        if self.policy.effective_at > self.occurred_at or self.route.observed_at > self.occurred_at:
            raise ValueError('Request precedes supplied route or policy reference')


@dataclass(frozen=True, slots=True)
class ConfigurationReference(ReferenceBoundary):
    scope: DeploymentScope
    manifest_id: str
    configuration_revision: int
    reported_sha256: str
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', _copy(self.scope, DeploymentScope))
        _identifier(self.manifest_id)
        _integer(self.configuration_revision)
        _digest(self.reported_sha256)
        _normalize_time(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class DependencyReference(ReferenceBoundary):
    scope: DeploymentScope
    manifest_id: str
    manifest_revision: int
    dependency_id: str
    version: str
    reported_sha256: str
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'scope', _copy(self.scope, DeploymentScope))
        _identifier(self.manifest_id)
        _integer(self.manifest_revision)
        _identifier(self.dependency_id)
        _version(self.version)
        _digest(self.reported_sha256)
        _normalize_time(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class VulnerabilityReference(ReferenceBoundary):
    dependency: DependencyReference
    vulnerability_id: str
    source_reference: str
    observed_at: datetime
    exploitability_established: bool = field(default=False, init=False)
    compromise_confirmed: bool = field(default=False, init=False)

    def __post_init__(self):
        object.__setattr__(self, 'dependency', _copy(self.dependency, DependencyReference))
        _identifier(self.vulnerability_id)
        _identifier(self.source_reference)
        _normalize_time(self, 'observed_at')
        if self.observed_at < self.dependency.observed_at:
            raise ValueError('Vulnerability report precedes dependency observation')


@dataclass(frozen=True, slots=True)
class ObservationReference(ReferenceBoundary):
    scope: DeploymentScope
    source_reference: str
    event_id: str
    origin: ObservationOrigin
    occurred_at: datetime
    observed_at: datetime
    evidence_reference: str
    reported_evidence_sha256: str

    def __post_init__(self):
        object.__setattr__(self, 'scope', _copy(self.scope, DeploymentScope))
        _identifier(self.source_reference)
        _identifier(self.event_id)
        _exact(self.origin, ObservationOrigin)
        _identifier(self.evidence_reference)
        _digest(self.reported_evidence_sha256)
        _event_times(self)
