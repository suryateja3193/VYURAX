"""Advisory workload isolation policy comparisons; no host or workload access."""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from backend.app.models.layer4_endpoint_models import (
    AssetKey, WorkloadReference, ObservationReference, ReferenceBoundary,
    _exact, _identifier, _integer, _utc,
)
from backend.app.core.layer4_asset_inventory import _key, _boundary, _inventory
from backend.app.core.layer4_endpoint_telemetry import (
    NormalizedTelemetry, TelemetryOutcome, TelemetryReason, TelemetryAvailability,
    normalize_endpoint_telemetry,
)


class IsolationControl(str, Enum):
    NETWORK_BOUNDARY = "NETWORK_BOUNDARY"
    FILESYSTEM_BOUNDARY = "FILESYSTEM_BOUNDARY"
    PRIVILEGE_BOUNDARY = "PRIVILEGE_BOUNDARY"
    EXECUTION_BOUNDARY = "EXECUTION_BOUNDARY"
    RESOURCE_BOUNDARY = "RESOURCE_BOUNDARY"
    IDENTITY_BOUNDARY = "IDENTITY_BOUNDARY"


class ControlState(str, Enum):
    REPORTED_PRESENT = "REPORTED_PRESENT"
    REPORTED_ABSENT = "REPORTED_ABSENT"
    UNKNOWN = "UNKNOWN"


class IsolationOutcome(str, Enum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    DENIED_REFERENCE = "DENIED_REFERENCE"
    UNKNOWN = "UNKNOWN"
    UNAVAILABLE = "UNAVAILABLE"
    REJECTED = "REJECTED"


class IsolationReason(str, Enum):
    REFERENCE_ONLY = "REFERENCE_ONLY"
    CONTROL_ABSENT = "CONTROL_ABSENT"
    CONTROL_UNKNOWN = "CONTROL_UNKNOWN"
    NO_OBSERVATION = "NO_OBSERVATION"
    SOURCE_UNKNOWN = "SOURCE_UNKNOWN"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    INVALID_REFERENCE = "INVALID_REFERENCE"
    UPSTREAM_REJECTED = "UPSTREAM_REJECTED"
    CONTEXT_MISMATCH = "CONTEXT_MISMATCH"
    OBSERVATION_BINDING_MISMATCH = "OBSERVATION_BINDING_MISMATCH"
    TELEMETRY_REVALIDATION_FAILED = "TELEMETRY_REVALIDATION_FAILED"
    POLICY_BINDING_MISMATCH = "POLICY_BINDING_MISMATCH"
    WORKLOAD_BINDING_MISMATCH = "WORKLOAD_BINDING_MISMATCH"
    POLICY_TIME_CONFLICT = "POLICY_TIME_CONFLICT"


def _workload(value):
    _exact(value, WorkloadReference)
    _boundary(value)
    return WorkloadReference(_key(value.asset), value.asset_revision,
                             value.workload_id, value.deployment_instance,
                             value.configuration_revision, value.observed_at)


def _observation(value):
    _exact(value, ObservationReference)
    _boundary(value)
    return ObservationReference(_key(value.asset), value.asset_revision,
                                value.source_reference, value.event_id, value.origin,
                                value.occurred_at, value.observed_at,
                                value.evidence_reference, value.reported_evidence_sha256)


def _raw(item):
    return dict(issuer_reference=item.asset.issuer_reference, asset_id=item.asset.asset_id,
                asset_revision=item.asset_revision, source_reference=item.source_reference,
                event_id=item.event_id, origin=item.origin.value,
                occurred_at=item.occurred_at.isoformat(), observed_at=item.observed_at.isoformat(),
                evidence_reference=item.evidence_reference,
                reported_evidence_sha256=item.reported_evidence_sha256)


@dataclass(frozen=True, slots=True)
class IsolationPolicyReference(ReferenceBoundary):
    policy_id: str
    policy_revision: int
    asset: AssetKey
    asset_revision: int
    workload_id: str
    deployment_instance: str
    configuration_revision: int
    effective_at: datetime
    required_controls: tuple[IsolationControl, ...]

    def __post_init__(self):
        _identifier(self.policy_id)
        _integer(self.policy_revision)
        object.__setattr__(self, "asset", _key(self.asset))
        _integer(self.asset_revision)
        _identifier(self.workload_id)
        _identifier(self.deployment_instance)
        _integer(self.configuration_revision)
        object.__setattr__(self, "effective_at", _utc(self.effective_at))
        controls = self.required_controls
        if type(controls) is not tuple or not 1 <= len(controls) <= len(IsolationControl):
            raise ValueError("Invalid required control inventory")
        if any(type(c) is not IsolationControl for c in controls) or len(set(controls)) != len(controls):
            raise ValueError("Invalid or duplicate required control")
        object.__setattr__(self, "required_controls", tuple(sorted(controls, key=lambda c: c.value)))


def _policy(value):
    _exact(value, IsolationPolicyReference)
    _boundary(value)
    return IsolationPolicyReference(value.policy_id, value.policy_revision, value.asset,
                                    value.asset_revision, value.workload_id, value.deployment_instance,
                                    value.configuration_revision, value.effective_at, value.required_controls)


@dataclass(frozen=True, slots=True)
class IsolationControlObservation(ReferenceBoundary):
    control: IsolationControl
    state: ControlState

    def __post_init__(self):
        _exact(self.control, IsolationControl)
        _exact(self.state, ControlState)


@dataclass(frozen=True, slots=True)
class WorkloadIsolationObservation(ReferenceBoundary):
    workload: WorkloadReference
    observation: ObservationReference
    policy_id: str
    policy_revision: int
    controls: tuple[IsolationControlObservation, ...] = ()

    def __post_init__(self):
        workload = _workload(self.workload)
        observation = _observation(self.observation)
        if (workload.asset, workload.asset_revision, workload.observed_at) != (
                observation.asset, observation.asset_revision, observation.observed_at):
            raise ValueError("Workload observation binding mismatch")
        _identifier(self.policy_id)
        _integer(self.policy_revision)
        if type(self.controls) is not tuple or len(self.controls) > len(IsolationControl):
            raise ValueError("Invalid control observation inventory")
        copies = []
        for item in self.controls:
            _exact(item, IsolationControlObservation)
            _boundary(item)
            copies.append(IsolationControlObservation(item.control, item.state))
        if len({item.control for item in copies}) != len(copies):
            raise ValueError("Duplicate or conflicting control observation")
        object.__setattr__(self, "workload", workload)
        object.__setattr__(self, "observation", observation)
        object.__setattr__(self, "controls", tuple(sorted(copies, key=lambda item: item.control.value)))


@dataclass(frozen=True, slots=True)
class WorkloadIsolationAssessment(ReferenceBoundary):
    outcome: IsolationOutcome
    reason: IsolationReason
    inventory_revision: int
    evaluated_at: datetime
    missing_controls: tuple[IsolationControl, ...] = ()
    absent_controls: tuple[IsolationControl, ...] = ()
    workload_isolation_authorized: bool = field(default=False, init=False)
    workload_isolation_verified: bool = field(default=False, init=False)
    policy_provenance_authenticated: bool = field(default=False, init=False)
    isolation_evidence_binding_authenticated: bool = field(default=False, init=False)
    access_granted: bool = field(default=False, init=False)

    def __post_init__(self):
        _exact(self.outcome, IsolationOutcome)
        _exact(self.reason, IsolationReason)
        _integer(self.inventory_revision)
        object.__setattr__(self, "evaluated_at", _utc(self.evaluated_at))
        for controls in (self.missing_controls, self.absent_controls):
            if (type(controls) is not tuple or len(controls) > len(IsolationControl)
                    or any(type(c) is not IsolationControl for c in controls)
                    or len(set(controls)) != len(controls)):
                raise ValueError("Invalid assessment control inventory")
        if set(self.missing_controls) & set(self.absent_controls):
            raise ValueError("Conflicting assessment control inventory")
        O, R = IsolationOutcome, IsolationReason
        if self.outcome is O.REVIEWABLE_REFERENCE:
            valid = self.reason is R.REFERENCE_ONLY and not (self.missing_controls or self.absent_controls)
        elif self.outcome is O.DENIED_REFERENCE:
            valid = self.reason is R.CONTROL_ABSENT and bool(self.absent_controls)
        elif self.outcome is O.UNKNOWN:
            valid = not self.absent_controls and (
                (self.reason is R.CONTROL_UNKNOWN and bool(self.missing_controls)) or
                (self.reason in (R.NO_OBSERVATION, R.SOURCE_UNKNOWN) and not self.missing_controls))
        elif self.outcome is O.UNAVAILABLE:
            valid = self.reason is R.SOURCE_UNAVAILABLE and not (self.missing_controls or self.absent_controls)
        else:
            valid = self.reason in (R.INVALID_REFERENCE, R.UPSTREAM_REJECTED, R.CONTEXT_MISMATCH,
                                    R.OBSERVATION_BINDING_MISMATCH, R.TELEMETRY_REVALIDATION_FAILED,
                                    R.POLICY_BINDING_MISMATCH, R.WORKLOAD_BINDING_MISMATCH,
                                    R.POLICY_TIME_CONFLICT) and not (self.missing_controls or self.absent_controls)
        if not valid:
            raise ValueError("Inconsistent isolation assessment")


def assess_workload_isolation_reference(policy, report, telemetry, inventory, evaluated_at):
    """Evaluate one workload and one telemetry observation; never grant a permit.

    Required controls are explicit; additional controls confer no authorization.
    Historical policies may be older than telemetry, but must precede the event.
    Caller-supplied policy and observation associations are not authenticated.
    """
    now = _utc(evaluated_at)
    snapshot = _inventory(inventory)
    O, R = IsolationOutcome, IsolationReason

    def result(outcome, reason, missing=(), absent=()):
        return WorkloadIsolationAssessment(outcome, reason, snapshot.revision, now, missing, absent)

    def reject(reason):
        return result(O.REJECTED, reason)

    try:
        policy = _policy(policy)
        if policy.effective_at > now:
            return reject(R.POLICY_TIME_CONFLICT)
        _exact(telemetry, NormalizedTelemetry)
        _boundary(telemetry)
        _integer(telemetry.inventory_revision)
        if _utc(telemetry.evaluated_at) != now or telemetry.inventory_revision != snapshot.revision:
            return reject(R.CONTEXT_MISMATCH)
        if type(telemetry.observations) is not tuple or len(telemetry.observations) > 1:
            return reject(R.OBSERVATION_BINDING_MISMATCH)
        upstream = NormalizedTelemetry(telemetry.outcome, telemetry.reason, telemetry.availability,
                                       telemetry.inventory_revision, now,
                                       tuple(_observation(item) for item in telemetry.observations))
        if upstream.outcome is not TelemetryOutcome.REFERENCE_NORMALIZED:
            if report is not None:
                return reject(R.OBSERVATION_BINDING_MISMATCH)
            if upstream.outcome is TelemetryOutcome.REJECTED:
                return reject(R.UPSTREAM_REJECTED)
            empty = {
                TelemetryOutcome.NO_OBSERVATIONS: (TelemetryAvailability.AVAILABLE, TelemetryReason.EMPTY_BATCH, O.UNKNOWN, R.NO_OBSERVATION),
                TelemetryOutcome.SOURCE_UNKNOWN: (TelemetryAvailability.UNKNOWN, TelemetryReason.SOURCE_UNKNOWN, O.UNKNOWN, R.SOURCE_UNKNOWN),
                TelemetryOutcome.SOURCE_UNAVAILABLE: (TelemetryAvailability.UNAVAILABLE, TelemetryReason.SOURCE_UNAVAILABLE, O.UNAVAILABLE, R.SOURCE_UNAVAILABLE),
            }
            expected = empty.get(upstream.outcome)
            if expected is None or expected[:2] != (upstream.availability, upstream.reason):
                return reject(R.INVALID_REFERENCE)
            return result(*expected[2:])
        _exact(report, WorkloadIsolationObservation)
        _boundary(report)
        report = WorkloadIsolationObservation(report.workload, report.observation,
                                             report.policy_id, report.policy_revision, report.controls)
        if upstream.observations != (report.observation,):
            return reject(R.OBSERVATION_BINDING_MISMATCH)
        item = report.observation
        rechecked = normalize_endpoint_telemetry((_raw(item),), upstream.availability,
                                                item.source_reference, item.origin, snapshot,
                                                snapshot.revision, now)
        if rechecked != upstream:
            return reject(R.TELEMETRY_REVALIDATION_FAILED)
        if (policy.policy_id, policy.policy_revision) != (report.policy_id, report.policy_revision):
            return reject(R.POLICY_BINDING_MISMATCH)
        workload = report.workload
        if (policy.asset, policy.asset_revision, policy.workload_id, policy.deployment_instance,
                policy.configuration_revision) != (workload.asset, workload.asset_revision,
                workload.workload_id, workload.deployment_instance, workload.configuration_revision):
            return reject(R.WORKLOAD_BINDING_MISMATCH)
        if policy.effective_at > item.occurred_at:
            return reject(R.POLICY_TIME_CONFLICT)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return reject(R.INVALID_REFERENCE)

    states = {entry.control: entry.state for entry in report.controls}
    missing = tuple(c for c in policy.required_controls if states.get(c, ControlState.UNKNOWN) is ControlState.UNKNOWN)
    absent = tuple(c for c in policy.required_controls if states.get(c) is ControlState.REPORTED_ABSENT)
    if absent:
        return result(O.DENIED_REFERENCE, R.CONTROL_ABSENT, missing, absent)
    if missing:
        return result(O.UNKNOWN, R.CONTROL_UNKNOWN, missing)
    return result(O.REVIEWABLE_REFERENCE, R.REFERENCE_ONLY)
