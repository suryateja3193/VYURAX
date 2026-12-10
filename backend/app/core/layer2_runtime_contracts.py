"""Layer 2 read-only monitoring reference contracts.

These contracts describe supplied observations. They do not
authenticate evidence, grant execution authority, establish
live service availability or modify operational state.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum


RUNTIME_CONTRACT_VERSION = 1
MAX_MONITORING_AGE = timedelta(minutes=5)


class MonitoringCapability(StrEnum):
    COMPONENT_INVENTORY = "COMPONENT_INVENTORY"
    FORMATION_STATUS = "FORMATION_STATUS"
    NETWORK_SEGMENTATION = "NETWORK_SEGMENTATION"
    SECURITY_POLICY = "SECURITY_POLICY"
    SECURITY_TELEMETRY = "SECURITY_TELEMETRY"
    SECURITY_EVENTS = "SECURITY_EVENTS"
    ASLFR = "ASLFR"
    CADR = "CADR"
    ACRR = "ACRR"


class ObservationKind(StrEnum):
    OFFLINE_REFERENCE = "OFFLINE_REFERENCE"
    RUNTIME_REPORT = "RUNTIME_REPORT"


class ReportedState(StrEnum):
    AVAILABLE = "AVAILABLE"
    DEGRADED = "DEGRADED"
    UNAVAILABLE = "UNAVAILABLE"
    UNKNOWN = "UNKNOWN"


class MonitoringState(StrEnum):
    REFERENCE_REVIEWABLE = "REFERENCE_REVIEWABLE"
    RUNTIME_REPORTED = "RUNTIME_REPORTED"
    UNAVAILABLE = "UNAVAILABLE"
    INDETERMINATE = "INDETERMINATE"
    MISSING = "MISSING"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _ReadOnlyBoundary:
    __slots__ = ()

    read_only = property(lambda self: True)
    human_review_required = property(lambda self: True)
    reference_decision = property(lambda self: "DENY")
    operational_execution_authorized = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    operational_readiness_verified = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)
    live_runtime_verified = property(lambda self: False)
    automatic_failover_authorized = property(lambda self: False)
    automatic_rotation_authorized = property(lambda self: False)
    automatic_remediation_authorized = property(lambda self: False)
    firewall_mutation_authorized = property(lambda self: False)
    quarantine_release_authorized = property(lambda self: False)
    trust_restoration_authorized = property(lambda self: False)
    production_readiness_established = property(lambda self: False)


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError("Invalid observer identity")


def _digest(value):
    if (
        type(value) is not str
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError("Invalid evidence fingerprint")


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class MonitoringObservation(_ReadOnlyBoundary):
    capability: MonitoringCapability
    kind: ObservationKind
    reported_state: ReportedState
    observer_id: str
    observed_at: datetime
    evidence_sha256: str

    def __post_init__(self):
        for name, model in (
            ("capability", MonitoringCapability),
            ("kind", ObservationKind),
            ("reported_state", ReportedState),
        ):
            if type(getattr(self, name)) is not model:
                raise TypeError("Invalid "+name)

        _identity(self.observer_id)
        _digest(self.evidence_sha256)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )


@dataclass(frozen=True, slots=True)
class MonitoringCapabilityAssessment(_ReadOnlyBoundary):
    capability: MonitoringCapability
    state: MonitoringState
    reason_codes: tuple[str, ...]
    observation: MonitoringObservation | None = None


@dataclass(frozen=True, slots=True)
class Layer2MonitoringAssessment(_ReadOnlyBoundary):
    evaluated_at: datetime
    capabilities: tuple[MonitoringCapabilityAssessment, ...]

    @property
    def total_capabilities(self):
        return len(MonitoringCapability)

    @property
    def reference_reviewable_count(self):
        return sum(
            item.state is MonitoringState.REFERENCE_REVIEWABLE
            for item in self.capabilities
        )

    @property
    def runtime_reported_count(self):
        return sum(
            item.state is MonitoringState.RUNTIME_REPORTED
            for item in self.capabilities
        )

    @property
    def verified_live_capabilities(self):
        return 0

    @property
    def complete_inventory(self):
        return (
            len(self.capabilities) == len(MonitoringCapability)
            and {
                item.capability for item in self.capabilities
            } == set(MonitoringCapability)
        )


def _inventory(values):
    if type(values) is not tuple or len(values) > 64:
        raise ValueError("Invalid observation inventory")

    result = {}

    for item in values:
        if type(item) is not MonitoringObservation:
            raise TypeError("Invalid monitoring observation")

        result.setdefault(item.capability, []).append(item)

    return result


def assess_layer2_monitoring(
    observations,
    *,
    expected_observations,
    evaluated_at,
    maximum_age,
):
    """Compare bounded references without authenticating them."""

    evaluated_at = _utc(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_MONITORING_AGE
    ):
        raise ValueError("Invalid monitoring freshness threshold")

    supplied = _inventory(observations)
    expected = _inventory(expected_observations)

    assessments = []

    for capability in MonitoringCapability:
        actual = supplied.get(capability, [])
        reference = expected.get(capability, [])

        observed = actual + reference

        if any(
            item.observed_at > evaluated_at
            for item in observed
        ):
            state = MonitoringState.REJECTED
            reason = "FUTURE_OBSERVATION"
            accepted = None

        elif len(actual) > 1 or len(reference) > 1:
            state = MonitoringState.CONFLICTING
            reason = "DUPLICATE_CAPABILITY_REFERENCE"
            accepted = None

        elif actual and reference and actual[0] != reference[0]:
            state = MonitoringState.CONFLICTING
            reason = "EXPECTED_OBSERVATION_MISMATCH"
            accepted = None

        elif any(
            evaluated_at-item.observed_at >= maximum_age
            for item in observed
        ):
            state = MonitoringState.STALE
            reason = "OBSERVATION_STALE"
            accepted = None

        elif not actual or not reference:
            state = MonitoringState.MISSING
            reason = "OBSERVATION_REFERENCE_MISSING"
            accepted = None

        else:
            accepted = actual[0]

            if accepted.reported_state is ReportedState.UNKNOWN:
                state = MonitoringState.INDETERMINATE
                reason = "REPORTED_STATE_UNKNOWN"

            elif accepted.reported_state is ReportedState.UNAVAILABLE:
                state = MonitoringState.UNAVAILABLE
                reason = "CAPABILITY_REPORTED_UNAVAILABLE"

            elif accepted.reported_state is ReportedState.DEGRADED:
                state = MonitoringState.INDETERMINATE
                reason = "CAPABILITY_REPORTED_DEGRADED"

            elif accepted.kind is ObservationKind.OFFLINE_REFERENCE:
                state = MonitoringState.REFERENCE_REVIEWABLE
                reason = "OFFLINE_REFERENCE_CONSISTENT"

            else:
                state = MonitoringState.RUNTIME_REPORTED
                reason = "UNAUTHENTICATED_RUNTIME_REPORT"

        assessments.append(
            MonitoringCapabilityAssessment(
                capability=capability,
                state=state,
                reason_codes=(reason,),
                observation=accepted,
            )
        )

    return Layer2MonitoringAssessment(
        evaluated_at=evaluated_at,
        capabilities=tuple(assessments),
    )


def monitoring_payload(result):
    """Produce a JSON-compatible, read-only monitoring payload."""

    if type(result) is not Layer2MonitoringAssessment:
        raise TypeError("Invalid monitoring assessment")

    return {
        "schema_version": RUNTIME_CONTRACT_VERSION,
        "layer_id": 2,
        "evaluated_at": result.evaluated_at.isoformat(),
        "snapshot_atomic": False,
        "total_capabilities": result.total_capabilities,
        "reference_reviewable_count":
            result.reference_reviewable_count,
        "runtime_reported_count":
            result.runtime_reported_count,
        "verified_live_capabilities": 0,
        "complete_inventory": result.complete_inventory,
        "read_only": True,
        "reference_decision": "DENY",
        "human_review_required": True,
        "operational_evidence_authenticated": False,
        "operational_execution_authorized": False,
        "operational_readiness_verified": False,
        "live_runtime_verified": False,
        "live_segmentation_verified": False,
        "production_readiness_established": False,
        "capabilities": [
            {
                "capability": item.capability.value,
                "state": item.state.value,
                "reason_codes": list(item.reason_codes),
                "reported_kind": (
                    item.observation.kind.value
                    if item.observation is not None
                    else None
                ),
                "reported_state": (
                    item.observation.reported_state.value
                    if item.observation is not None
                    else None
                ),
                "observed_at": (
                    item.observation.observed_at.isoformat()
                    if item.observation is not None
                    else None
                ),
                "operational_evidence_authenticated": False,
                "operational_execution_authorized": False,
            }
            for item in result.capabilities
        ],
    }
