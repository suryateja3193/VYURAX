"""Layer 4 bounded, offline reference domain models.

Identifiers and supplied digests are not authenticated evidence. These
models do not access hosts, files, processes or workload runtimes.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import re

MAX_REVISION = 2**63 - 1
MAX_PROCESS_ID = 2**32 - 1


class AssetKind(str, Enum):
    PHYSICAL_ENDPOINT = "PHYSICAL_ENDPOINT"
    VIRTUAL_MACHINE = "VIRTUAL_MACHINE"
    CONTAINER = "CONTAINER"
    LOGICAL_WORKLOAD = "LOGICAL_WORKLOAD"


class AssetLifecycle(str, Enum):
    DISCOVERED = "DISCOVERED"
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"
    RETIRED = "RETIRED"
    UNKNOWN = "UNKNOWN"


class ProcessState(str, Enum):
    RUNNING = "RUNNING"
    EXITED = "EXITED"
    SUSPENDED = "SUSPENDED"
    UNKNOWN = "UNKNOWN"


class ObservationOrigin(str, Enum):
    REPORTED = "REPORTED"
    SYNTHETIC_LABORATORY = "SYNTHETIC_LABORATORY"


def _identifier(value):
    if type(value) is not str or re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value
    ) is None:
        raise ValueError("Invalid opaque reference identifier")


def _integer(value, maximum=MAX_REVISION):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError("Invalid positive bounded integer")


def _exact(value, expected):
    if type(value) is not expected:
        raise TypeError("Unexpected reference field type")


def _utc(value):
    if type(value) is not datetime or value.utcoffset() is None:
        raise ValueError("Timezone-aware datetime required")
    return value.astimezone(timezone.utc)


def _digest(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("Invalid canonical SHA-256 reference")


@dataclass(frozen=True, slots=True)
class ReferenceBoundary:
    reference_only: bool = field(default=True, init=False)
    source_provenance_authenticated: bool = field(default=False, init=False)
    operational_evidence_authenticated: bool = field(default=False, init=False)
    operationally_authorized: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    live_endpoint_enforcement_verified: bool = field(default=False, init=False)
    human_review_required: bool = field(default=True, init=False)


@dataclass(frozen=True, slots=True)
class AssetKey:
    issuer_reference: str
    asset_id: str

    def __post_init__(self):
        _identifier(self.issuer_reference)
        _identifier(self.asset_id)


@dataclass(frozen=True, slots=True)
class AssetReference(ReferenceBoundary):
    key: AssetKey
    kind: AssetKind
    lifecycle: AssetLifecycle
    revision: int
    observed_at: datetime

    def __post_init__(self):
        _exact(self.key, AssetKey)
        _exact(self.kind, AssetKind)
        _exact(self.lifecycle, AssetLifecycle)
        _integer(self.revision)
        object.__setattr__(self, "observed_at", _utc(self.observed_at))


@dataclass(frozen=True, slots=True)
class WorkloadReference(ReferenceBoundary):
    asset: AssetKey
    asset_revision: int
    workload_id: str
    deployment_instance: str
    configuration_revision: int
    observed_at: datetime

    def __post_init__(self):
        _exact(self.asset, AssetKey)
        _integer(self.asset_revision)
        _identifier(self.workload_id)
        _identifier(self.deployment_instance)
        _integer(self.configuration_revision)
        object.__setattr__(self, "observed_at", _utc(self.observed_at))


@dataclass(frozen=True, slots=True)
class ProcessReference(ReferenceBoundary):
    asset: AssetKey
    asset_revision: int
    execution_instance: str
    process_id: int
    executable_reference: str
    state: ProcessState
    started_at: datetime
    observed_at: datetime
    parent_instance: str | None = None

    def __post_init__(self):
        _exact(self.asset, AssetKey)
        _integer(self.asset_revision)
        _identifier(self.execution_instance)
        _integer(self.process_id, MAX_PROCESS_ID)
        _identifier(self.executable_reference)
        _exact(self.state, ProcessState)
        if self.parent_instance is not None:
            _identifier(self.parent_instance)
            if self.parent_instance == self.execution_instance:
                raise ValueError("Process cannot be its own parent")
        started = _utc(self.started_at)
        observed = _utc(self.observed_at)
        if observed < started:
            raise ValueError("Observation precedes process start")
        object.__setattr__(self, "started_at", started)
        object.__setattr__(self, "observed_at", observed)


@dataclass(frozen=True, slots=True)
class FileIntegrityReference(ReferenceBoundary):
    asset: AssetKey
    asset_revision: int
    object_reference: str
    configuration_revision: int
    reported_sha256: str
    observed_at: datetime

    def __post_init__(self):
        _exact(self.asset, AssetKey)
        _integer(self.asset_revision)
        _identifier(self.object_reference)
        _integer(self.configuration_revision)
        _digest(self.reported_sha256)
        object.__setattr__(self, "observed_at", _utc(self.observed_at))


@dataclass(frozen=True, slots=True)
class ObservationReference(ReferenceBoundary):
    asset: AssetKey
    asset_revision: int
    source_reference: str
    event_id: str
    origin: ObservationOrigin
    occurred_at: datetime
    observed_at: datetime
    evidence_reference: str
    reported_evidence_sha256: str

    def __post_init__(self):
        _exact(self.asset, AssetKey)
        _integer(self.asset_revision)
        _identifier(self.source_reference)
        _identifier(self.event_id)
        _exact(self.origin, ObservationOrigin)
        _identifier(self.evidence_reference)
        _digest(self.reported_evidence_sha256)
        occurred = _utc(self.occurred_at)
        observed = _utc(self.observed_at)
        if observed < occurred:
            raise ValueError("Observation precedes occurrence")
        object.__setattr__(self, "occurred_at", occurred)
        object.__setattr__(self, "observed_at", observed)
