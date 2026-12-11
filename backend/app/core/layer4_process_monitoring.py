"""Validate bounded process-execution references without host access.

The caller supplies process metadata and its observation association.
Neither that association nor the reported digest authenticates evidence.
"""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from backend.app.models.layer4_endpoint_models import (
    ObservationReference, ProcessReference, ProcessState, ReferenceBoundary,
    _exact, _integer, _utc,
)
from backend.app.core.layer4_asset_inventory import _boundary, _inventory, _key
from backend.app.core.layer4_endpoint_telemetry import (
    MAX_TELEMETRY_RECORDS, NormalizedTelemetry, TelemetryOutcome,
    TelemetryAvailability, TelemetryReason,
    normalize_endpoint_telemetry,
)


class ProcessOutcome(str, Enum):
    REFERENCE_VALIDATED = "REFERENCE_VALIDATED"
    UNKNOWN = "UNKNOWN"
    UNAVAILABLE = "UNAVAILABLE"
    REJECTED = "REJECTED"


class ProcessReason(str, Enum):
    REFERENCE_ONLY = "REFERENCE_ONLY"
    NO_PROCESS_OBSERVATIONS = "NO_PROCESS_OBSERVATIONS"
    SOURCE_UNKNOWN = "SOURCE_UNKNOWN"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    UPSTREAM_REJECTED = "UPSTREAM_REJECTED"
    INVALID_REFERENCE = "INVALID_REFERENCE"
    CONTEXT_MISMATCH = "CONTEXT_MISMATCH"
    TELEMETRY_REVALIDATION_FAILED = "TELEMETRY_REVALIDATION_FAILED"
    OBSERVATION_BINDING_MISMATCH = "OBSERVATION_BINDING_MISMATCH"
    EXECUTION_IDENTITY_CONFLICT = "EXECUTION_IDENTITY_CONFLICT"
    STATE_CONFLICT = "STATE_CONFLICT"
    PID_REUSE_CONFLICT = "PID_REUSE_CONFLICT"
    PARENT_CONFLICT = "PARENT_CONFLICT"


def _observation(value):
    _exact(value, ObservationReference)
    _boundary(value)
    return ObservationReference(
        _key(value.asset), value.asset_revision, value.source_reference,
        value.event_id, value.origin, value.occurred_at, value.observed_at,
        value.evidence_reference, value.reported_evidence_sha256,
    )


def _process(value):
    _exact(value, ProcessReference)
    _boundary(value)
    return ProcessReference(
        _key(value.asset), value.asset_revision, value.execution_instance,
        value.process_id, value.executable_reference, value.state,
        value.started_at, value.observed_at, value.parent_instance,
    )


@dataclass(frozen=True, slots=True)
class ProcessObservation(ReferenceBoundary):
    process: ProcessReference
    observation: ObservationReference

    def __post_init__(self):
        process = _process(self.process)
        observation = _observation(self.observation)
        if (process.asset != observation.asset
                or process.asset_revision != observation.asset_revision
                or process.observed_at != observation.observed_at
                or process.started_at > observation.occurred_at):
            raise ValueError("Process and observation binding mismatch")
        object.__setattr__(self, "process", process)
        object.__setattr__(self, "observation", observation)


@dataclass(frozen=True, slots=True)
class ProcessAssessment(ReferenceBoundary):
    outcome: ProcessOutcome
    reason: ProcessReason
    inventory_revision: int
    evaluated_at: datetime
    observations: tuple[ProcessObservation, ...] = ()
    unresolved_parents: int = 0
    live_process_collection_verified: bool = field(default=False, init=False)
    process_evidence_binding_authenticated: bool = field(default=False, init=False)
    process_termination_authorized: bool = field(default=False, init=False)

    def __post_init__(self):
        _exact(self.outcome, ProcessOutcome)
        _exact(self.reason, ProcessReason)
        _integer(self.inventory_revision)
        object.__setattr__(self, "evaluated_at", _utc(self.evaluated_at))
        if type(self.observations) is not tuple or len(self.observations) > MAX_TELEMETRY_RECORDS:
            raise ValueError("Invalid process assessment inventory")
        if type(self.unresolved_parents) is not int or not 0 <= self.unresolved_parents <= len(self.observations):
            raise ValueError("Invalid unresolved parent count")
        if self.outcome is ProcessOutcome.REFERENCE_VALIDATED:
            if not self.observations or self.reason is not ProcessReason.REFERENCE_ONLY:
                raise ValueError("Inconsistent validated result")
        elif self.observations or self.unresolved_parents:
            raise ValueError("Non-validated result contains process observations")
        copied = []
        for item in self.observations:
            _exact(item, ProcessObservation)
            _boundary(item)
            copied.append(ProcessObservation(item.process, item.observation))
        object.__setattr__(self, "observations", tuple(copied))


def _raw(item):
    return dict(
        issuer_reference=item.asset.issuer_reference, asset_id=item.asset.asset_id,
        asset_revision=item.asset_revision, source_reference=item.source_reference,
        event_id=item.event_id, origin=item.origin.value,
        occurred_at=item.occurred_at.isoformat(), observed_at=item.observed_at.isoformat(),
        evidence_reference=item.evidence_reference,
        reported_evidence_sha256=item.reported_evidence_sha256,
    )


def assess_process_references(entries, telemetry, inventory, evaluated_at):
    """Validate one bounded batch against one exact inventory revision.

    Observations must correspond positionally to the supplied normalized batch.
    Duplicate records are retained; event integrity/deduplication is separate.
    PID reuse requires an earlier reported exit before a later execution starts.
    Parent evidence missing from this batch remains explicitly unresolved.
    """
    now = _utc(evaluated_at)
    snapshot = _inventory(inventory)
    O, R = ProcessOutcome, ProcessReason

    def result(outcome, reason, observations=(), unresolved=0):
        return ProcessAssessment(outcome, reason, snapshot.revision, now,
                                 observations, unresolved)

    def reject(reason):
        return result(O.REJECTED, reason)

    try:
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
                TelemetryOutcome.NO_OBSERVATIONS: (O.UNKNOWN, R.NO_PROCESS_OBSERVATIONS),
                TelemetryOutcome.SOURCE_UNKNOWN: (O.UNKNOWN, R.SOURCE_UNKNOWN),
                TelemetryOutcome.SOURCE_UNAVAILABLE: (O.UNAVAILABLE, R.SOURCE_UNAVAILABLE),
            }
            return result(*empty.get(upstream.outcome, (O.REJECTED, R.UPSTREAM_REJECTED)))
        copies = []
        for item in entries:
            _exact(item, ProcessObservation)
            _boundary(item)
            copies.append(ProcessObservation(item.process, item.observation))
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

    groups = {}
    for item in copies:
        process = item.process
        identity = (process.asset, process.execution_instance)
        groups.setdefault(identity, []).append(item)

    histories = {}
    pids = {}
    for identity, items in groups.items():
        items.sort(key=lambda item: (item.observation.occurred_at, item.observation.observed_at))
        first = items[0].process
        invariant = (first.asset_revision, first.process_id, first.executable_reference,
                     first.started_at, first.parent_instance)
        prior = None
        exit_at = None
        exit_occurred = None
        for item in items:
            process = item.process
            if (process.asset_revision, process.process_id, process.executable_reference,
                    process.started_at, process.parent_instance) != invariant:
                return reject(R.EXECUTION_IDENTITY_CONFLICT)
            at = item.observation.occurred_at
            if prior is not None:
                old_at, old_state = prior
                if at == old_at and process.state is not old_state:
                    return reject(R.STATE_CONFLICT)
                if old_state is ProcessState.EXITED and process.state is not ProcessState.EXITED:
                    return reject(R.STATE_CONFLICT)
            if process.state is ProcessState.EXITED and exit_at is None:
                exit_at = process.observed_at
                exit_occurred = at
            prior = (at, process.state)
        histories[identity] = (first, exit_occurred)
        pids.setdefault((first.asset, first.process_id), []).append((first, exit_at))

    for items in pids.values():
        items.sort(key=lambda item: item[0].started_at)
        for (old, exit_at), (new, _) in zip(items, items[1:]):
            if (old.started_at >= new.started_at or exit_at is None
                    or exit_at > new.started_at):
                return reject(R.PID_REUSE_CONFLICT)

    unresolved = 0
    for identity, (process, _) in histories.items():
        parent = process.parent_instance
        if parent is None:
            continue
        parent_key = (process.asset, parent)
        if parent_key not in histories:
            unresolved += 1
            continue
        parent_process, parent_exit = histories[parent_key]
        if (parent_process.started_at > process.started_at
                or (parent_exit is not None and parent_exit < process.started_at)):
            return reject(R.PARENT_CONFLICT)
        visited = {identity}
        while parent_key in histories:
            if parent_key in visited:
                return reject(R.PARENT_CONFLICT)
            visited.add(parent_key)
            ancestor = histories[parent_key][0].parent_instance
            if ancestor is None:
                break
            parent_key = (process.asset, ancestor)

    return result(O.REFERENCE_VALIDATED, R.REFERENCE_ONLY, copies, unresolved)
