"""Layer 6 metadata-only reference contracts; no operational authorization."""
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from enum import Enum
import re

MAX_REVISION = 2**63 - 1
MAX_REPORTED_BYTES = 2**63 - 1


class DataLifecycle(str, Enum):
    DISCOVERED = 'DISCOVERED'
    ACTIVE = 'ACTIVE'
    INACTIVE = 'INACTIVE'
    RETIRED = 'RETIRED'
    UNKNOWN = 'UNKNOWN'


class DataClassification(str, Enum):
    PUBLIC = 'PUBLIC'
    INTERNAL = 'INTERNAL'
    CONFIDENTIAL = 'CONFIDENTIAL'
    RESTRICTED = 'RESTRICTED'
    UNKNOWN = 'UNKNOWN'


class DataState(str, Enum):
    AT_REST = 'AT_REST'
    IN_TRANSIT = 'IN_TRANSIT'
    IN_USE = 'IN_USE'
    UNKNOWN = 'UNKNOWN'


class DataAction(str, Enum):
    READ = 'READ'
    WRITE = 'WRITE'
    TRANSFER = 'TRANSFER'
    EXPORT = 'EXPORT'
    DELETE = 'DELETE'


class DestinationCategory(str, Enum):
    INTERNAL = 'INTERNAL'
    APPROVED_EXTERNAL_REPORTED = 'APPROVED_EXTERNAL_REPORTED'
    OTHER_EXTERNAL = 'OTHER_EXTERNAL'
    NOT_APPLICABLE = 'NOT_APPLICABLE'
    UNKNOWN = 'UNKNOWN'


class ContextKind(str, Enum):
    PRINCIPAL = 'PRINCIPAL'
    AUTHORIZATION = 'AUTHORIZATION'
    WORKLOAD = 'WORKLOAD'
    APPLICATION = 'APPLICATION'


class ReportedState(str, Enum):
    PRESENT_REPORTED = 'PRESENT_REPORTED'
    ABSENT_REPORTED = 'ABSENT_REPORTED'
    UNKNOWN = 'UNKNOWN'


class KeyLifecycle(str, Enum):
    ACTIVE = 'ACTIVE'
    INACTIVE = 'INACTIVE'
    REVOKED = 'REVOKED'
    RETIRED = 'RETIRED'
    UNKNOWN = 'UNKNOWN'


class DisposalState(str, Enum):
    PENDING_REPORTED = 'PENDING_REPORTED'
    DISPOSED_REPORTED = 'DISPOSED_REPORTED'
    UNKNOWN = 'UNKNOWN'


class ObservationOrigin(str, Enum):
    REPORTED = 'REPORTED'
    SYNTHETIC_LABORATORY = 'SYNTHETIC_LABORATORY'


def _exact(value, expected):
    if type(value) is not expected:
        raise TypeError(f'Expected {expected.__name__}')
    return value


def _identifier(value):
    _exact(value, str)
    if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', value) is None:
        raise ValueError('Invalid opaque identifier')
    return value


def _integer(value, maximum=MAX_REVISION, minimum=1):
    _exact(value, int)
    if not minimum <= value <= maximum:
        raise ValueError('Integer outside reference bounds')
    return value


def _utc(value):
    _exact(value, datetime)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError('Timezone-aware timestamp required')
    return value.astimezone(timezone.utc)


def _digest(value):
    _exact(value, str)
    if re.fullmatch(r'[a-f0-9]{64}', value) is None:
        raise ValueError('Invalid SHA-256 reference')
    return value


@dataclass(frozen=True, slots=True)
class ReferenceBoundary:
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    source_provenance_authenticated: bool = field(default=False, init=False)
    operational_evidence_authenticated: bool = field(default=False, init=False)
    operationally_authorized: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    live_data_protection_verified: bool = field(default=False, init=False)
    live_data_collection_verified: bool = field(default=False, init=False)
    data_access_granted: bool = field(default=False, init=False)
    data_policy_enforced: bool = field(default=False, init=False)
    live_encryption_verified: bool = field(default=False, init=False)
    live_dlp_enforcement_verified: bool = field(default=False, init=False)
    operational_key_management_authorized: bool = field(default=False, init=False)
    privacy_compliance_established: bool = field(default=False, init=False)
    confidentiality_established: bool = field(default=False, init=False)
    disposal_verified: bool = field(default=False, init=False)


def _boundary(value):
    if not isinstance(value, ReferenceBoundary):
        raise TypeError('Reference boundary required')
    for f in fields(ReferenceBoundary):
        if getattr(value, f.name) is not f.default:
            raise ValueError('Reference boundary changed')


def _copy(value, expected):
    _exact(value, expected)
    if isinstance(value, ReferenceBoundary):
        _boundary(value)
    return expected(**{f.name: getattr(value, f.name) for f in fields(expected) if f.init})


def _set(value, name, checked):
    object.__setattr__(value, name, checked)


def _times(value, *names):
    for name in names:
        _set(value, name, _utc(getattr(value, name)))
    for a, b in zip(names, names[1:]):
        if getattr(value, a) > getattr(value, b):
            raise ValueError('Reference chronology conflict')


@dataclass(frozen=True, slots=True)
class DataAssetKey:
    issuer_reference: str
    asset_id: str

    def __post_init__(self):
        _identifier(self.issuer_reference)
        _identifier(self.asset_id)


@dataclass(frozen=True, slots=True)
class DataAssetScope:
    asset: DataAssetKey
    asset_version: int

    def __post_init__(self):
        _set(self, 'asset', _copy(self.asset, DataAssetKey))
        _integer(self.asset_version)


@dataclass(frozen=True, slots=True)
class DataAssetReference(ReferenceBoundary):
    scope: DataAssetScope
    lifecycle: DataLifecycle
    observed_at: datetime

    def __post_init__(self):
        _set(self, 'scope', _copy(self.scope, DataAssetScope))
        _exact(self.lifecycle, DataLifecycle)
        _times(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class ClassificationReference(ReferenceBoundary):
    scope: DataAssetScope
    classification_id: str
    classification_revision: int
    classification: DataClassification
    observed_at: datetime

    def __post_init__(self):
        _set(self, 'scope', _copy(self.scope, DataAssetScope))
        _identifier(self.classification_id)
        _integer(self.classification_revision)
        _exact(self.classification, DataClassification)
        _times(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class DataCopyScope:
    asset: DataAssetScope
    copy_id: str
    copy_revision: int

    def __post_init__(self):
        _set(self, 'asset', _copy(self.asset, DataAssetScope))
        _identifier(self.copy_id)
        _integer(self.copy_revision)


@dataclass(frozen=True, slots=True)
class StorageReference(ReferenceBoundary):
    scope: DataCopyScope
    storage_reference: str
    storage_revision: int
    state: DataState
    observed_at: datetime

    def __post_init__(self):
        _set(self, 'scope', _copy(self.scope, DataCopyScope))
        _identifier(self.storage_reference)
        _integer(self.storage_revision)
        _exact(self.state, DataState)
        _times(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class PolicyReference(ReferenceBoundary):
    scope: DataAssetScope
    policy_id: str
    policy_revision: int
    classification_id: str
    classification_revision: int
    effective_at: datetime

    def __post_init__(self):
        _set(self, 'scope', _copy(self.scope, DataAssetScope))
        for name in ('policy_id', 'classification_id'):
            _identifier(getattr(self, name))
        for name in ('policy_revision', 'classification_revision'):
            _integer(getattr(self, name))
        _times(self, 'effective_at')


@dataclass(frozen=True, slots=True)
class ContextReference(ReferenceBoundary):
    kind: ContextKind
    issuer_reference: str
    context_id: str
    context_revision: int
    observed_at: datetime

    def __post_init__(self):
        _identifier(self.issuer_reference)
        _exact(self.kind, ContextKind)
        _identifier(self.context_id)
        _integer(self.context_revision)
        _times(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class AccessReference(ReferenceBoundary):
    policy: PolicyReference
    request_id: str
    action: DataAction
    purpose_reference: str
    destination: DestinationCategory
    occurred_at: datetime
    observed_at: datetime
    principal: ContextReference | None = None
    authorization: ContextReference | None = None
    workload: ContextReference | None = None
    application: ContextReference | None = None
    reported_bytes: int | None = None
    copy_scope: DataCopyScope | None = None

    def __post_init__(self):
        _set(self, 'policy', _copy(self.policy, PolicyReference))
        _identifier(self.request_id)
        _identifier(self.purpose_reference)
        _exact(self.action, DataAction)
        _exact(self.destination, DestinationCategory)
        _times(self, 'occurred_at', 'observed_at')
        if self.policy.effective_at > self.occurred_at:
            raise ValueError('Policy not effective at event time')
        if self.copy_scope is not None:
            _set(self, 'copy_scope', _copy(self.copy_scope, DataCopyScope))
            if self.copy_scope.asset != self.policy.scope:
                raise ValueError('Copy scope differs from policy asset')
        for name in ('principal', 'authorization', 'workload', 'application'):
            value = getattr(self, name)
            if value is not None:
                value = _copy(value, ContextReference)
                if value.kind is not ContextKind[name.upper()]:
                    raise ValueError('Context kind mismatch')
                if value.observed_at > self.occurred_at:
                    raise ValueError('Context postdates event')
                _set(self, name, value)
        if self.reported_bytes is not None:
            _integer(self.reported_bytes, MAX_REPORTED_BYTES, 0)
        if self.action in (DataAction.TRANSFER, DataAction.EXPORT) and self.destination is DestinationCategory.NOT_APPLICABLE:
            raise ValueError('Transfer or export requires destination reference')


@dataclass(frozen=True, slots=True)
class RetentionReference(ReferenceBoundary):
    policy: PolicyReference
    obligation_id: str
    obligation_revision: int
    retain_until: datetime | None
    disposal: DisposalState
    observed_at: datetime

    def __post_init__(self):
        _set(self, 'policy', _copy(self.policy, PolicyReference))
        _identifier(self.obligation_id)
        _integer(self.obligation_revision)
        _exact(self.disposal, DisposalState)
        _times(self, 'observed_at')
        if self.observed_at < self.policy.effective_at:
            raise ValueError('Retention observation predates policy')
        if self.retain_until is not None:
            _times(self, 'retain_until')
            if self.retain_until < self.policy.effective_at:
                raise ValueError('Retention deadline predates policy')


@dataclass(frozen=True, slots=True)
class KeyReference(ReferenceBoundary):
    scope: DataCopyScope
    key_issuer_reference: str
    key_id: str
    key_revision: int
    lifecycle: KeyLifecycle
    observed_at: datetime

    def __post_init__(self):
        _set(self, 'scope', _copy(self.scope, DataCopyScope))
        _identifier(self.key_issuer_reference)
        _identifier(self.key_id)
        _integer(self.key_revision)
        _exact(self.lifecycle, KeyLifecycle)
        _times(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class ProtectionReference(ReferenceBoundary):
    storage: StorageReference
    protection: ReportedState
    profile_reference: str | None
    key: KeyReference | None
    observed_at: datetime

    def __post_init__(self):
        _set(self, 'storage', _copy(self.storage, StorageReference))
        _exact(self.protection, ReportedState)
        _times(self, 'observed_at')
        if self.storage.observed_at > self.observed_at:
            raise ValueError('Storage observation postdates protection reference')
        if self.profile_reference is not None:
            _identifier(self.profile_reference)
        if self.key is not None:
            _set(self, 'key', _copy(self.key, KeyReference))
            if self.key.scope != self.storage.scope or self.key.observed_at > self.observed_at:
                raise ValueError('Key reference scope or chronology conflict')


@dataclass(frozen=True, slots=True)
class IntegrityReference(ReferenceBoundary):
    scope: DataCopyScope
    manifest_id: str
    manifest_revision: int
    reported_sha256: str
    observed_at: datetime

    def __post_init__(self):
        _set(self, 'scope', _copy(self.scope, DataCopyScope))
        _identifier(self.manifest_id)
        _integer(self.manifest_revision)
        _digest(self.reported_sha256)
        _times(self, 'observed_at')


@dataclass(frozen=True, slots=True)
class ObservationReference(ReferenceBoundary):
    access: AccessReference
    source_reference: str
    event_id: str
    origin: ObservationOrigin
    occurred_at: datetime
    observed_at: datetime
    evidence_reference: str
    reported_evidence_sha256: str

    def __post_init__(self):
        _set(self, 'access', _copy(self.access, AccessReference))
        for name in ('source_reference', 'event_id', 'evidence_reference'):
            _identifier(getattr(self, name))
        _exact(self.origin, ObservationOrigin)
        _digest(self.reported_evidence_sha256)
        _times(self, 'occurred_at', 'observed_at')
        if self.occurred_at != self.access.occurred_at or self.observed_at < self.access.observed_at:
            raise ValueError('Event/access chronology mismatch')
