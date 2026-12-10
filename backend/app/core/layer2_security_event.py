"""Offline Layer 2 security-event and alert reference contracts.

These contracts describe review evidence. They do not establish
authenticated event origin, confirmed compromise, durable
persistence, delivery or permission to execute a response.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision


EVENT_SCHEMA_VERSION = 1
MAX_EVENT_REVISION = 2**63-1
MAX_EVENT_IDENTITIES = 256
MAX_EVENT_REASONS = 256
MAX_EVENT_VALIDITY = timedelta(minutes=5)


class SecurityEventKind(StrEnum):
    THREAT_REVIEW = "THREAT_REVIEW"
    EVIDENCE_INSUFFICIENT = "EVIDENCE_INSUFFICIENT"
    EVIDENCE_STALE = "EVIDENCE_STALE"
    EVIDENCE_CONFLICT = "EVIDENCE_CONFLICT"
    EVIDENCE_REJECTED = "EVIDENCE_REJECTED"


class EventEvidenceState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class AlertPurpose(StrEnum):
    HUMAN_SECURITY_REVIEW = "HUMAN_SECURITY_REVIEW"
    EVIDENCE_COLLECTION = "EVIDENCE_COLLECTION"
    EVIDENCE_REFRESH = "EVIDENCE_REFRESH"
    EVIDENCE_RECONCILIATION = "EVIDENCE_RECONCILIATION"
    REJECTED_EVIDENCE_REVIEW = "REJECTED_EVIDENCE_REVIEW"


class EventReferenceState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def event_kind(state):
    if type(state) is not EventEvidenceState:
        raise ValueError("Invalid evidence state")

    return {
        EventEvidenceState.CURRENT_REFERENCE:
            SecurityEventKind.THREAT_REVIEW,
        EventEvidenceState.INSUFFICIENT_EVIDENCE:
            SecurityEventKind.EVIDENCE_INSUFFICIENT,
        EventEvidenceState.STALE:
            SecurityEventKind.EVIDENCE_STALE,
        EventEvidenceState.CONFLICTING:
            SecurityEventKind.EVIDENCE_CONFLICT,
        EventEvidenceState.REJECTED:
            SecurityEventKind.EVIDENCE_REJECTED,
    }[state]


def alert_purpose(state):
    if type(state) is not EventEvidenceState:
        raise ValueError("Invalid evidence state")

    return {
        EventEvidenceState.CURRENT_REFERENCE:
            AlertPurpose.HUMAN_SECURITY_REVIEW,
        EventEvidenceState.INSUFFICIENT_EVIDENCE:
            AlertPurpose.EVIDENCE_COLLECTION,
        EventEvidenceState.STALE:
            AlertPurpose.EVIDENCE_REFRESH,
        EventEvidenceState.CONFLICTING:
            AlertPurpose.EVIDENCE_RECONCILIATION,
        EventEvidenceState.REJECTED:
            AlertPurpose.REJECTED_EVIDENCE_REVIEW,
    }[state]


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(c) <= 126 for c in value)
    ):
        raise ValueError("Invalid event identity")


def _revision(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_EVENT_REVISION
    ):
        raise ValueError("Invalid event revision")


def _timestamp(value):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Invalid event timestamp")

    return value.astimezone(timezone.utc)


def _inventory(values, maximum, allow_empty=True):
    if (
        type(values) is not tuple
        or len(values) > maximum
        or (not allow_empty and not values)
    ):
        raise ValueError("Invalid event inventory")

    for value in values:
        _identity(value)

    if len(set(values)) != len(values):
        raise ValueError("Duplicate event inventory identity")

    return tuple(sorted(values))


def _schema(value):
    if (
        type(value) is not int
        or value != EVENT_SCHEMA_VERSION
    ):
        raise ValueError("Invalid event schema")


class _NonExecutingReference:
    __slots__ = ()

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def human_review_required(self):
        return True

    @property
    def source_authenticated(self):
        return False

    @property
    def threat_confirmed(self):
        return False

    @property
    def lateral_movement_confirmed(self):
        return False

    @property
    def execution_authorized(self):
        return False

    @property
    def automatic_response_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def quarantine_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False

    @property
    def durable_persistence_verified(self):
        return False

    @property
    def delivery_verified(self):
        return False


@dataclass(frozen=True, slots=True)
class SecurityEventRecord(_NonExecutingReference):
    event_id: str
    event_revision: int
    review_id: str
    review_revision: int
    correlation_id: str
    kind: SecurityEventKind
    evidence_state: EventEvidenceState
    observed_at: datetime
    recorded_at: datetime
    valid_until: datetime | None
    reason_codes: tuple[str, ...]
    evidence_event_ids: tuple[str, ...] = ()
    resource_ids: tuple[str, ...] = ()
    schema_version: int = EVENT_SCHEMA_VERSION

    def __post_init__(self):
        for value in (
            self.event_id,
            self.review_id,
            self.correlation_id,
        ):
            _identity(value)

        _revision(self.event_revision)
        _revision(self.review_revision)
        _schema(self.schema_version)

        if (
            type(self.kind) is not SecurityEventKind
            or type(self.evidence_state) is not EventEvidenceState
            or self.kind is not event_kind(self.evidence_state)
        ):
            raise ValueError("Event kind and evidence state mismatch")

        for field in ("observed_at", "recorded_at"):
            object.__setattr__(
                self, field,
                _timestamp(getattr(self, field)),
            )

        if self.observed_at > self.recorded_at:
            raise ValueError("Invalid event chronology")

        for field, maximum, allow_empty in (
            ("reason_codes", MAX_EVENT_REASONS, False),
            ("evidence_event_ids", MAX_EVENT_IDENTITIES, True),
            ("resource_ids", MAX_EVENT_IDENTITIES, True),
        ):
            object.__setattr__(
                self, field,
                _inventory(
                    getattr(self, field),
                    maximum,
                    allow_empty,
                ),
            )

        current = (
            self.evidence_state
            is EventEvidenceState.CURRENT_REFERENCE
        )

        if current:
            if self.valid_until is None:
                raise ValueError("Current evidence requires validity")

            expiry = _timestamp(self.valid_until)

            if not (
                self.recorded_at < expiry
                <= self.observed_at+MAX_EVENT_VALIDITY
            ):
                raise ValueError("Invalid event validity")

            if len(self.evidence_event_ids) < 2:
                raise ValueError("Insufficient correlated identities")

            if not self.resource_ids:
                raise ValueError("Missing resource identity")

            object.__setattr__(self, "valid_until", expiry)

        elif (
            self.valid_until is not None
            or self.evidence_event_ids
            or self.resource_ids
        ):
            raise ValueError(
                "Invalid evidence cannot expose accepted inventories"
            )


@dataclass(frozen=True, slots=True)
class SecurityAlertRecord(_NonExecutingReference):
    alert_id: str
    alert_revision: int
    event_id: str
    event_revision: int
    purpose: AlertPurpose
    created_at: datetime
    schema_version: int = EVENT_SCHEMA_VERSION

    def __post_init__(self):
        _identity(self.alert_id)
        _identity(self.event_id)
        _revision(self.alert_revision)
        _revision(self.event_revision)
        _schema(self.schema_version)

        if type(self.purpose) is not AlertPurpose:
            raise ValueError("Invalid alert purpose")

        object.__setattr__(
            self, "created_at",
            _timestamp(self.created_at),
        )


@dataclass(frozen=True, slots=True)
class SecurityEventReference(_NonExecutingReference):
    expected_event: SecurityEventRecord
    expected_alert: SecurityAlertRecord

    def __post_init__(self):
        if (
            type(self.expected_event) is not SecurityEventRecord
            or type(self.expected_alert) is not SecurityAlertRecord
        ):
            raise ValueError("Invalid independent event reference")


@dataclass(frozen=True, slots=True)
class SecurityEventAssessment(_NonExecutingReference):
    state: EventReferenceState
    reason_codes: tuple[str, ...]
    event_id: str | None = None
    alert_id: str | None = None

    @property
    def reference_consistent(self):
        return (
            self.state is EventReferenceState.CURRENT_REFERENCE
        )


def assess_security_event(
    event: SecurityEventRecord | None,
    alert: SecurityAlertRecord | None,
    *,
    reference: SecurityEventReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> SecurityEventAssessment:
    """Assess reference consistency, not event authenticity."""

    if type(reference) is not SecurityEventReference:
        raise TypeError("Invalid event reference")

    if event is not None and type(event) is not SecurityEventRecord:
        raise TypeError("Invalid event record")

    if alert is not None and type(alert) is not SecurityAlertRecord:
        raise TypeError("Invalid alert record")

    evaluated = _timestamp(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= timedelta(days=1)
    ):
        raise ValueError("Invalid maximum age")

    rejected = []
    conflicting = []
    stale = []
    insufficient = []

    expected_event = reference.expected_event
    expected_alert = reference.expected_alert

    def check_binding(item, notification, prefix):
        if notification.event_id != item.event_id:
            conflicting.append(prefix+"EVENT_ID_MISMATCH")

        if notification.event_revision != item.event_revision:
            conflicting.append(prefix+"EVENT_REVISION_MISMATCH")

        if notification.purpose is not alert_purpose(
            item.evidence_state
        ):
            conflicting.append(prefix+"ALERT_PURPOSE_MISMATCH")

        if notification.created_at < item.recorded_at:
            conflicting.append(prefix+"ALERT_PREDATES_EVENT")

    def check_event_time(item, prefix):
        if item.recorded_at > evaluated:
            rejected.append(prefix+"EVENT_FROM_FUTURE")

        elif evaluated-item.observed_at > maximum_age:
            stale.append(prefix+"EVENT_EXPIRED")

        if (
            item.valid_until is not None
            and evaluated >= item.valid_until
        ):
            stale.append(prefix+"REVIEW_VALIDITY_EXPIRED")

    def check_alert_time(item, prefix):
        if item.created_at > evaluated:
            rejected.append(prefix+"ALERT_FROM_FUTURE")

        elif evaluated-item.created_at > maximum_age:
            stale.append(prefix+"ALERT_EXPIRED")

    check_binding(
        expected_event,
        expected_alert,
        "REFERENCE_",
    )

    check_event_time(expected_event, "REFERENCE_")
    check_alert_time(expected_alert, "REFERENCE_")

    if event is None:
        insufficient.append("MISSING_EVENT")

    else:
        check_event_time(event, "")

        if event != expected_event:
            conflicting.append("EVENT_REFERENCE_MISMATCH")

    if alert is None:
        insufficient.append("MISSING_ALERT")

    else:
        check_alert_time(alert, "")

        if alert != expected_alert:
            conflicting.append("ALERT_REFERENCE_MISMATCH")

    if event is not None and alert is not None:
        check_binding(event, alert, "")

    if rejected:
        state = EventReferenceState.REJECTED
    elif conflicting:
        state = EventReferenceState.CONFLICTING
    elif stale:
        state = EventReferenceState.STALE
    elif insufficient:
        state = EventReferenceState.INSUFFICIENT_EVIDENCE
    else:
        state = EventReferenceState.CURRENT_REFERENCE

    current = state is EventReferenceState.CURRENT_REFERENCE

    reasons = tuple(dict.fromkeys(
        rejected+conflicting+stale+insufficient
    ))

    return SecurityEventAssessment(
        state=state,
        reason_codes=reasons or ("CURRENT_EVENT_REFERENCE",),
        event_id=event.event_id if current else None,
        alert_id=alert.alert_id if current else None,
    )
