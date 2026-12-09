"""Offline Layer 2 security telemetry reference contracts.

Supplied telemetry is not authenticated live evidence.
These contracts do not perform collection, network operations,
security enforcement, recovery, or failover.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import (
    get_security_zone,
    get_component_formation,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState,
)

from backend.app.core.layer2_tool_health import ToolIdentity


TELEMETRY_SCHEMA_VERSION = 1
MAX_TELEMETRY_SEQUENCE = 2**63-1
MAX_TELEMETRY_REFERENCE_LENGTH = 256


class TelemetryCategory(StrEnum):
    NETWORK_FLOW = "NETWORK_FLOW"
    PACKET_FILTER = "PACKET_FILTER"
    INTRUSION_ALERT = "INTRUSION_ALERT"
    INTERFACE_STATE = "INTERFACE_STATE"
    ROUTING_STATE = "ROUTING_STATE"
    POLICY_OBSERVATION = "POLICY_OBSERVATION"
    TOOL_HEALTH = "TOOL_HEALTH"
    COLLECTION_STATUS = "COLLECTION_STATUS"


class TelemetrySeverity(StrEnum):
    INFORMATIONAL = "INFORMATIONAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class TelemetrySourceKind(StrEnum):
    SYNTHETIC_FIXTURE = "SYNTHETIC_FIXTURE"
    SUPPLIED_RECORD = "SUPPLIED_RECORD"


class TelemetryAssessmentState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _reference(value, field):
    if type(value) is not str:
        raise TypeError(f"Invalid {field} type.")

    if (
        not value
        or len(value) > MAX_TELEMETRY_REFERENCE_LENGTH
        or not all(33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError(f"Invalid {field}.")

    return value


def _counter(value, field):
    if type(value) is not int:
        raise TypeError(f"Invalid {field} type.")

    if not 1 <= value <= MAX_TELEMETRY_SEQUENCE:
        raise ValueError(f"Invalid {field}.")

    return value


def _timestamp(value, field):
    if type(value) is not datetime:
        raise TypeError(f"Invalid {field} type.")

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} requires timezone information.")

    return value.astimezone(timezone.utc)


def _enum(value, expected, field):
    if type(value) is not expected:
        raise TypeError(f"Invalid {field}.")

    return value


@dataclass(frozen=True, slots=True)
class TelemetrySourceIdentity:
    source_id: str
    source_kind: TelemetrySourceKind
    tool_identity: ToolIdentity
    zone_id: str
    stream_id: str

    def __post_init__(self):
        _reference(self.source_id, "source_id")
        _reference(self.stream_id, "stream_id")
        _reference(self.zone_id, "zone_id")

        _enum(
            self.source_kind,
            TelemetrySourceKind,
            "source_kind",
        )

        if type(self.tool_identity) is not ToolIdentity:
            raise TypeError("Invalid telemetry tool identity.")

        zone = get_security_zone(self.zone_id)

        formation = get_component_formation(
            self.tool_identity.component_id
        )

        if (
            zone.formation != formation
            or formation != self.tool_identity.formation
        ):
            raise ValueError("Telemetry formation binding mismatch.")

    @property
    def formation(self):
        return self.tool_identity.formation

    @property
    def component_id(self):
        return self.tool_identity.component_id

    @property
    def source_authenticated(self):
        return False

    @property
    def collection_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class TelemetryEvent:
    event_id: str
    source: TelemetrySourceIdentity
    category: TelemetryCategory
    severity: TelemetrySeverity
    sequence: int
    source_revision: int
    observed_at: datetime
    received_at: datetime
    evidence_reference: str
    verification_state: MembershipVerificationState
    schema_version: int = TELEMETRY_SCHEMA_VERSION
    execution_authorized: bool = False

    def __post_init__(self):
        _reference(self.event_id, "event_id")

        _reference(
            self.evidence_reference,
            "evidence_reference",
        )

        if type(self.source) is not TelemetrySourceIdentity:
            raise TypeError("Invalid telemetry source.")

        _enum(self.category, TelemetryCategory, "category")
        _enum(self.severity, TelemetrySeverity, "severity")

        _enum(
            self.verification_state,
            MembershipVerificationState,
            "verification_state",
        )

        _counter(self.sequence, "sequence")
        _counter(self.source_revision, "source_revision")

        for field in ("observed_at", "received_at"):
            object.__setattr__(
                self,
                field,
                _timestamp(getattr(self, field), field),
            )

        if self.received_at < self.observed_at:
            raise ValueError("Receipt precedes observation.")

        if (
            type(self.schema_version) is not int
            or self.schema_version != TELEMETRY_SCHEMA_VERSION
        ):
            raise ValueError("Unsupported telemetry schema.")

        if self.execution_authorized is not False:
            raise ValueError("Execution authority prohibited.")

    @property
    def communication_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def live_telemetry_verified(self):
        return False


@dataclass(frozen=True, slots=True)
class TelemetryReference:
    source: TelemetrySourceIdentity
    event_id: str
    category: TelemetryCategory
    severity: TelemetrySeverity
    expected_sequence: int
    expected_source_revision: int
    expected_evidence_reference: str

    def __post_init__(self):
        if type(self.source) is not TelemetrySourceIdentity:
            raise TypeError("Invalid expected telemetry source.")

        _reference(self.event_id, "event_id")

        _enum(self.category, TelemetryCategory, "category")
        _enum(self.severity, TelemetrySeverity, "severity")

        _reference(
            self.expected_evidence_reference,
            "expected_evidence_reference",
        )

        _counter(
            self.expected_sequence,
            "expected_sequence",
        )

        _counter(
            self.expected_source_revision,
            "expected_source_revision",
        )


@dataclass(frozen=True, slots=True)
class TelemetryAssessment:
    state: TelemetryAssessmentState
    reason_codes: tuple[str, ...]

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def collection_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def live_telemetry_verified(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False

    @property
    def threat_confirmed(self):
        return False


def assess_telemetry(
    event: TelemetryEvent,
    *,
    reference: TelemetryReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> TelemetryAssessment:
    """Compare one supplied event with an independent reference."""

    if type(event) is not TelemetryEvent:
        raise TypeError("Invalid telemetry event.")

    if type(reference) is not TelemetryReference:
        raise TypeError("Invalid telemetry reference.")

    now = _timestamp(evaluated_at, "evaluated_at")

    if type(maximum_age) is not timedelta:
        raise TypeError("Invalid maximum evidence age.")

    if not timedelta(0) < maximum_age <= timedelta(days=1):
        raise ValueError("Maximum evidence age must be bounded.")

    rejected = []
    conflicts = []
    stale = []
    insufficient = []

    verification = event.verification_state

    if verification is MembershipVerificationState.REJECTED:
        rejected.append("DECLARED_REJECTED_EVIDENCE")

    if event.observed_at > now:
        rejected.append("FUTURE_OBSERVATION")

    if event.received_at > now:
        rejected.append("FUTURE_RECEIPT")

    if verification is MembershipVerificationState.CONFLICTING:
        conflicts.append("DECLARED_CONFLICTING_EVIDENCE")

    for actual, expected, reason in (
        (
            event.source,
            reference.source,
            "SOURCE_IDENTITY_MISMATCH",
        ),
        (
            event.event_id,
            reference.event_id,
            "EVENT_ID_MISMATCH",
        ),
        (
            event.category,
            reference.category,
            "EVENT_CATEGORY_MISMATCH",
        ),
        (
            event.severity,
            reference.severity,
            "EVENT_SEVERITY_MISMATCH",
        ),
        (
            event.evidence_reference,
            reference.expected_evidence_reference,
            "EVIDENCE_REFERENCE_MISMATCH",
        ),
    ):
        if actual != expected:
            conflicts.append(reason)

    for actual, expected, field in (
        (
            event.sequence,
            reference.expected_sequence,
            "SEQUENCE",
        ),
        (
            event.source_revision,
            reference.expected_source_revision,
            "SOURCE_REVISION",
        ),
    ):
        if actual > expected:
            conflicts.append(f"UNEXPECTED_FUTURE_{field}")

        elif actual < expected:
            stale.append(f"STALE_{field}")

    if now-event.observed_at > maximum_age:
        stale.append("STALE_OBSERVATION")

    if verification is MembershipVerificationState.STALE:
        stale.append("DECLARED_STALE_EVIDENCE")

    if verification is not MembershipVerificationState.VERIFIED:
        insufficient.append("EVIDENCE_NOT_VERIFIED")

    if rejected:
        state = TelemetryAssessmentState.REJECTED
        reasons = rejected+conflicts+stale+insufficient

    elif conflicts:
        state = TelemetryAssessmentState.CONFLICTING
        reasons = conflicts+stale+insufficient

    elif stale:
        state = TelemetryAssessmentState.STALE
        reasons = stale+insufficient

    elif insufficient:
        state = TelemetryAssessmentState.INSUFFICIENT_EVIDENCE
        reasons = insufficient

    else:
        state = TelemetryAssessmentState.CURRENT_REFERENCE
        reasons = ["SUPPLIED_TELEMETRY_REFERENCE_CONSISTENT"]

    return TelemetryAssessment(
        state=state,
        reason_codes=tuple(reasons),
    )
