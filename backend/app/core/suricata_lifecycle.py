"""Non-executing sensor lifecycle and laboratory isolation safeguards."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.core.suricata_execution_boundary import (
    BoundaryState,
    SensorConfigurationReference,
    SensorBoundaryEvidence,
    SensorExecutionBoundary,
    _identifier,
    _digest,
    _boot_id,
    _utc,
)


def _positive_integer(value):
    if type(value) is not int or value <= 0:
        raise ValueError("Positive integer identity required.")

    return value


class LifecycleState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    STOPPED_OBSERVED = "STOPPED_OBSERVED"
    RUNNING_OBSERVED = "RUNNING_OBSERVED"


ISOLATION_CHECKS = (
    "namespace_present",
    "interface_present",
    "namespace_identity_verified",
    "interface_identity_verified",
    "peer_topology_verified",
    "forwarding_disabled",
    "external_connectivity_excluded",
    "process_identity_verified",
)


@dataclass(frozen=True, slots=True)
class LaboratoryIdentityReference:
    """Expected laboratory identities from a trusted external source."""

    reference_fingerprint: str
    boot_id: str
    namespace_inode: int
    interface_index: int

    def __post_init__(self):
        _digest(self.reference_fingerprint)
        _boot_id(self.boot_id)
        _positive_integer(self.namespace_inode)
        _positive_integer(self.interface_index)


@dataclass(frozen=True, slots=True)
class LifecycleEvidence:
    """Supplied observations; no execution or isolation authority."""

    reference_fingerprint: str
    component_id: str
    observer_id: str
    observed_at: datetime
    boot_id: str

    namespace_inode: int | None = None
    host_namespace_inode: int | None = None
    interface_index: int | None = None

    namespace_present: bool | None = None
    interface_present: bool | None = None
    namespace_identity_verified: bool | None = None
    interface_identity_verified: bool | None = None
    peer_topology_verified: bool | None = None
    forwarding_disabled: bool | None = None
    external_connectivity_excluded: bool | None = None
    process_identity_verified: bool | None = None

    sensor_running: bool | None = None
    sensor_pid: int | None = None
    sensor_namespace_inode: int | None = None
    process_start_ticks: int | None = None

    def __post_init__(self):
        _digest(self.reference_fingerprint)
        _identifier(self.component_id)
        _identifier(self.observer_id)
        _boot_id(self.boot_id)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        for name in (
            "namespace_inode",
            "host_namespace_inode",
            "interface_index",
            "sensor_pid",
            "sensor_namespace_inode",
            "process_start_ticks",
        ):
            value = getattr(self, name)

            if value is not None:
                _positive_integer(value)

        for name in (*ISOLATION_CHECKS, "sensor_running"):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise ValueError("Invalid lifecycle measurement.")

        if self.sensor_running is False and any(
            value is not None
            for value in (
                self.sensor_pid,
                self.sensor_namespace_inode,
                self.process_start_ticks,
            )
        ):
            raise ValueError("Stopped sensor has process identifiers.")


@dataclass(frozen=True, slots=True)
class LifecycleAssessment:
    reference_fingerprint: str
    state: LifecycleState
    reasons: tuple[str, ...]
    evaluated_at: datetime

    @property
    def execution_authorized(self):
        return False

    @property
    def isolation_independently_verified(self):
        return False


class SensorLifecycleEvaluator:
    """Compose configuration boundary and lifecycle observations."""

    @staticmethod
    def evaluate(
        reference,
        laboratory,
        boundary_evidence,
        lifecycle_evidence,
        *,
        evaluated_at,
        max_age,
    ):
        for value, expected in (
            (reference, SensorConfigurationReference),
            (laboratory, LaboratoryIdentityReference),
            (boundary_evidence, SensorBoundaryEvidence),
            (lifecycle_evidence, LifecycleEvidence),
        ):
            if type(value) is not expected:
                raise ValueError("Invalid lifecycle assessment input.")

        evaluated_at = _utc(evaluated_at)

        if (
            type(max_age) is not timedelta
            or max_age <= timedelta(0)
        ):
            raise ValueError("Positive freshness threshold required.")

        boundary = SensorExecutionBoundary.evaluate(
            reference,
            boundary_evidence,
            evaluated_at=evaluated_at,
            max_age=max_age,
        )

        evidence = lifecycle_evidence
        blocked = []
        unknown = []

        if boundary.state is BoundaryState.BLOCKED:
            blocked.extend(
                f"BOUNDARY_{reason}" for reason in boundary.reasons
            )

        elif boundary.state is BoundaryState.INDETERMINATE:
            unknown.extend(
                f"BOUNDARY_{reason}" for reason in boundary.reasons
            )

        if evidence.observed_at > evaluated_at:
            blocked.append("FUTURE_LIFECYCLE_EVIDENCE")

        elif evaluated_at - evidence.observed_at > max_age:
            blocked.append("STALE_LIFECYCLE_EVIDENCE")

        for name, actual, expected in (
            (
                "LABORATORY_REFERENCE",
                laboratory.reference_fingerprint,
                reference.fingerprint,
            ),
            (
                "LIFECYCLE_REFERENCE",
                evidence.reference_fingerprint,
                reference.fingerprint,
            ),
            (
                "LABORATORY_BOOT",
                laboratory.boot_id,
                reference.boot_id,
            ),
            ("LIFECYCLE_BOOT", evidence.boot_id, reference.boot_id),
            ("COMPONENT", evidence.component_id, reference.component_id),
            (
                "NAMESPACE_INODE",
                evidence.namespace_inode,
                laboratory.namespace_inode,
            ),
            (
                "INTERFACE_INDEX",
                evidence.interface_index,
                laboratory.interface_index,
            ),
        ):
            if actual is None:
                unknown.append(f"{name}_MISSING")

            elif actual != expected:
                blocked.append(f"{name}_MISMATCH")

        if evidence.host_namespace_inode is None:
            unknown.append("HOST_NAMESPACE_IDENTITY_MISSING")

        elif evidence.host_namespace_inode == laboratory.namespace_inode:
            blocked.append("HOST_NAMESPACE_COLLISION")

        for name in ISOLATION_CHECKS:
            value = getattr(evidence, name)

            if value is False:
                blocked.append(f"{name.upper()}_FAILED")

            elif value is None:
                unknown.append(f"{name.upper()}_UNKNOWN")

        if evidence.sensor_running is None:
            unknown.append("SENSOR_RUNNING_UNKNOWN")

        elif evidence.sensor_running is True:
            if evidence.sensor_pid is None:
                unknown.append("SENSOR_PID_MISSING")

            if evidence.process_start_ticks is None:
                unknown.append("PROCESS_START_IDENTITY_MISSING")

            if evidence.sensor_namespace_inode is None:
                unknown.append("PROCESS_NAMESPACE_MISSING")

            elif (
                evidence.sensor_namespace_inode
                != laboratory.namespace_inode
            ):
                blocked.append("PROCESS_NAMESPACE_MISMATCH")

        if blocked:
            state = LifecycleState.BLOCKED

        elif unknown:
            state = LifecycleState.INDETERMINATE

        elif evidence.sensor_running:
            state = LifecycleState.RUNNING_OBSERVED

        else:
            state = LifecycleState.STOPPED_OBSERVED

        return LifecycleAssessment(
            reference_fingerprint=reference.fingerprint,
            state=state,
            reasons=tuple(blocked + unknown),
            evaluated_at=evaluated_at,
        )
