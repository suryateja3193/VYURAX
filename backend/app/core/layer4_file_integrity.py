"""Compare bounded file and configuration references without filesystem access.

The caller supplies file metadata and its observation association.
Neither that association nor the reported digest authenticates evidence.
"""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from backend.app.models.layer4_endpoint_models import (
    ObservationReference, FileIntegrityReference, ReferenceBoundary,
    _exact, _integer, _utc,
)
from backend.app.core.layer4_asset_inventory import _boundary, _inventory, _key
from backend.app.core.layer4_endpoint_telemetry import (
    MAX_TELEMETRY_RECORDS, NormalizedTelemetry, TelemetryOutcome,
    TelemetryAvailability, TelemetryReason,
    normalize_endpoint_telemetry,
)


class IntegrityOutcome(str, Enum):
    REFERENCE_COMPARED = "REFERENCE_COMPARED"
    UNKNOWN = "UNKNOWN"
    UNAVAILABLE = "UNAVAILABLE"
    REJECTED = "REJECTED"


class IntegrityReason(str, Enum):
    REFERENCE_ONLY = "REFERENCE_ONLY"
    NO_FILE_OBSERVATIONS = "NO_FILE_OBSERVATIONS"
    SOURCE_UNKNOWN = "SOURCE_UNKNOWN"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    UPSTREAM_REJECTED = "UPSTREAM_REJECTED"
    INVALID_REFERENCE = "INVALID_REFERENCE"
    CONTEXT_MISMATCH = "CONTEXT_MISMATCH"
    TELEMETRY_REVALIDATION_FAILED = "TELEMETRY_REVALIDATION_FAILED"
    OBSERVATION_BINDING_MISMATCH = "OBSERVATION_BINDING_MISMATCH"
    BASELINE_CONFLICT = "BASELINE_CONFLICT"
    BASELINE_TIME_CONFLICT = "BASELINE_TIME_CONFLICT"
    OBSERVATION_CONFLICT = "OBSERVATION_CONFLICT"


class IntegrityState(str, Enum):
    MATCH_REPORTED = "MATCH_REPORTED"
    DIGEST_MISMATCH = "DIGEST_MISMATCH"
    CONFIGURATION_REVISION_MISMATCH = "CONFIGURATION_REVISION_MISMATCH"
    BASELINE_UNKNOWN = "BASELINE_UNKNOWN"


MAX_BASELINES = 4096


def _observation(value):
    _exact(value, ObservationReference)
    _boundary(value)
    return ObservationReference(
        _key(value.asset), value.asset_revision, value.source_reference,
        value.event_id, value.origin, value.occurred_at, value.observed_at,
        value.evidence_reference, value.reported_evidence_sha256,
    )


def _file(value):
    _exact(value, FileIntegrityReference)
    _boundary(value)
    return FileIntegrityReference(
        _key(value.asset), value.asset_revision, value.object_reference,
        value.configuration_revision, value.reported_sha256, value.observed_at,
    )


@dataclass(frozen=True, slots=True)
class FileObservation(ReferenceBoundary):
    file: FileIntegrityReference
    observation: ObservationReference

    def __post_init__(self):
        file = _file(self.file)
        observation = _observation(self.observation)
        if (file.asset != observation.asset
                or file.asset_revision != observation.asset_revision
                or file.observed_at != observation.observed_at):
            raise ValueError("File and observation binding mismatch")
        object.__setattr__(self, "file", file)
        object.__setattr__(self, "observation", observation)


@dataclass(frozen=True, slots=True)
class FileComparison(ReferenceBoundary):
    entry: FileObservation
    baseline: FileIntegrityReference | None
    state: IntegrityState

    def __post_init__(self):
        _exact(self.entry, FileObservation)
        _boundary(self.entry)
        _exact(self.state, IntegrityState)
        entry = FileObservation(self.entry.file, self.entry.observation)
        baseline = None if self.baseline is None else _file(self.baseline)
        if baseline is not None:
            if ((baseline.asset, baseline.asset_revision, baseline.object_reference)
                    != (entry.file.asset, entry.file.asset_revision, entry.file.object_reference)
                    or baseline.observed_at > entry.observation.occurred_at):
                raise ValueError("Invalid comparison baseline")
        if self.state is not _compare(entry.file, baseline):
            raise ValueError("Inconsistent comparison state")
        object.__setattr__(self, "entry", entry)
        object.__setattr__(self, "baseline", baseline)


def _compare(file, baseline):
    if baseline is None:
        return IntegrityState.BASELINE_UNKNOWN
    if file.configuration_revision != baseline.configuration_revision:
        return IntegrityState.CONFIGURATION_REVISION_MISMATCH
    if file.reported_sha256 != baseline.reported_sha256:
        return IntegrityState.DIGEST_MISMATCH
    return IntegrityState.MATCH_REPORTED


@dataclass(frozen=True, slots=True)
class FileIntegrityAssessment(ReferenceBoundary):
    outcome: IntegrityOutcome
    reason: IntegrityReason
    inventory_revision: int
    evaluated_at: datetime
    comparisons: tuple[FileComparison, ...] = ()
    live_file_collection_verified: bool = field(default=False, init=False)
    baseline_provenance_authenticated: bool = field(default=False, init=False)
    file_evidence_binding_authenticated: bool = field(default=False, init=False)
    filesystem_mutation_authorized: bool = field(default=False, init=False)
    malicious_modification_confirmed: bool = field(default=False, init=False)

    def __post_init__(self):
        _exact(self.outcome, IntegrityOutcome)
        _exact(self.reason, IntegrityReason)
        _integer(self.inventory_revision)
        object.__setattr__(self, "evaluated_at", _utc(self.evaluated_at))
        if type(self.comparisons) is not tuple or len(self.comparisons) > MAX_TELEMETRY_RECORDS:
            raise ValueError("Invalid comparison inventory")
        if self.outcome is IntegrityOutcome.REFERENCE_COMPARED:
            if not self.comparisons or self.reason is not IntegrityReason.REFERENCE_ONLY:
                raise ValueError("Inconsistent comparison result")
        elif self.comparisons:
            raise ValueError("Non-compared result contains comparisons")
        copies = []
        for item in self.comparisons:
            _exact(item, FileComparison)
            _boundary(item)
            copies.append(FileComparison(item.entry, item.baseline, item.state))
        object.__setattr__(self, "comparisons", tuple(copies))


def _raw(item):
    return dict(
        issuer_reference=item.asset.issuer_reference, asset_id=item.asset.asset_id,
        asset_revision=item.asset_revision, source_reference=item.source_reference,
        event_id=item.event_id, origin=item.origin.value,
        occurred_at=item.occurred_at.isoformat(), observed_at=item.observed_at.isoformat(),
        evidence_reference=item.evidence_reference,
        reported_evidence_sha256=item.reported_evidence_sha256,
    )


def assess_file_integrity_references(entries, baselines, telemetry, inventory, evaluated_at):
    """Compare caller-supplied digests against explicit historical baselines.

    Baselines need not be recent, but must predate or coincide with the event.
    No filesystem access or source authentication is performed.
    """
    now = _utc(evaluated_at)
    snapshot = _inventory(inventory)
    O, R = IntegrityOutcome, IntegrityReason

    def result(outcome, reason, comparisons=()):
        return FileIntegrityAssessment(outcome, reason, snapshot.revision, now,
                                 comparisons)

    def reject(reason):
        return result(O.REJECTED, reason)

    try:
        if type(baselines) is not tuple or len(baselines) > MAX_BASELINES:
            return reject(R.INVALID_REFERENCE)
        baseline_index = {}
        for item in baselines:
            item = _file(item)
            identity = (item.asset, item.asset_revision, item.object_reference)
            if identity in baseline_index:
                return reject(R.BASELINE_CONFLICT)
            if item.observed_at > now:
                return reject(R.BASELINE_TIME_CONFLICT)
            baseline_index[identity] = item
        _exact(telemetry, NormalizedTelemetry)
        _boundary(telemetry)
        _integer(telemetry.inventory_revision)
        if _utc(telemetry.evaluated_at) != now or telemetry.inventory_revision != snapshot.revision:
            return reject(R.CONTEXT_MISMATCH)
        if type(entries) is not tuple or len(entries) > MAX_TELEMETRY_RECORDS:
            return reject(R.INVALID_REFERENCE)
        if type(telemetry.observations) is not tuple or len(telemetry.observations) > MAX_TELEMETRY_RECORDS:
            return reject(R.INVALID_REFERENCE)
        upstream = NormalizedTelemetry(
            telemetry.outcome, telemetry.reason, telemetry.availability,
            telemetry.inventory_revision, now,
            tuple(_observation(item) for item in telemetry.observations),
        )
        if upstream.outcome is not TelemetryOutcome.REFERENCE_NORMALIZED:
            if entries or upstream.observations:
                return reject(R.OBSERVATION_BINDING_MISMATCH)
            if upstream.outcome is TelemetryOutcome.REJECTED:
                return reject(R.UPSTREAM_REJECTED)
            consistency = {
                TelemetryOutcome.NO_OBSERVATIONS: (TelemetryAvailability.AVAILABLE, TelemetryReason.EMPTY_BATCH),
                TelemetryOutcome.SOURCE_UNKNOWN: (TelemetryAvailability.UNKNOWN, TelemetryReason.SOURCE_UNKNOWN),
                TelemetryOutcome.SOURCE_UNAVAILABLE: (TelemetryAvailability.UNAVAILABLE, TelemetryReason.SOURCE_UNAVAILABLE),
            }
            if consistency.get(upstream.outcome) != (upstream.availability, upstream.reason):
                return reject(R.INVALID_REFERENCE)
            empty = {
                TelemetryOutcome.NO_OBSERVATIONS: (O.UNKNOWN, R.NO_FILE_OBSERVATIONS),
                TelemetryOutcome.SOURCE_UNKNOWN: (O.UNKNOWN, R.SOURCE_UNKNOWN),
                TelemetryOutcome.SOURCE_UNAVAILABLE: (O.UNAVAILABLE, R.SOURCE_UNAVAILABLE),
            }
            return result(*empty.get(upstream.outcome, (O.REJECTED, R.UPSTREAM_REJECTED)))
        copies = []
        for item in entries:
            _exact(item, FileObservation)
            _boundary(item)
            copies.append(FileObservation(item.file, item.observation))
        copies = tuple(copies)
        if tuple(item.observation for item in copies) != upstream.observations:
            return reject(R.OBSERVATION_BINDING_MISMATCH)
        first = upstream.observations[0]
        rechecked = normalize_endpoint_telemetry(
            tuple(_raw(item) for item in upstream.observations),
            upstream.availability, first.source_reference, first.origin,
            snapshot, snapshot.revision, now,
        )
        if rechecked != upstream:
            return reject(R.TELEMETRY_REVALIDATION_FAILED)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return reject(R.INVALID_REFERENCE)

    comparisons = []
    seen = {}
    for item in copies:
        file = item.file
        identity = (file.asset, file.asset_revision, file.object_reference)
        # Two different claims for the same object and occurrence are conflicting.
        observation_key = (identity, item.observation.occurred_at)
        claim = (file.configuration_revision, file.reported_sha256)
        if observation_key in seen and seen[observation_key] != claim:
            return reject(R.OBSERVATION_CONFLICT)
        seen[observation_key] = claim
        baseline = baseline_index.get(identity)
        if baseline is not None and baseline.observed_at > item.observation.occurred_at:
            return reject(R.BASELINE_TIME_CONFLICT)
        comparisons.append(FileComparison(item, baseline, _compare(file, baseline)))
    return result(O.REFERENCE_COMPARED, R.REFERENCE_ONLY, tuple(comparisons))
