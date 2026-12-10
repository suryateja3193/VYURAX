"""Offline alert lifecycle references.

This module reuses durable event retrieval. Lifecycle histories
are caller-supplied immutable reference records, not a durable
authenticated analyst audit trail.

No alert transition authorizes network activity, remediation,
event delivery or automatic incident response.
"""

import hashlib
import hmac

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_event_persistence import (
    SecurityEventPersistence,
    StoredSecurityEvent,
    serialize_security_event,
)


LIFECYCLE_SCHEMA_VERSION = 1
MAX_LIFECYCLE_REVISION = 2**63-1
MAX_TRANSITIONS = 3


class AlertLifecycleState(StrEnum):
    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    UNDER_REVIEW = "UNDER_REVIEW"
    CLOSED = "CLOSED"


class AlertReviewDisposition(StrEnum):
    REVIEW_COMPLETED = "REVIEW_COMPLETED"
    NO_FURTHER_REVIEW_REQUESTED = "NO_FURTHER_REVIEW_REQUESTED"
    REFERRED_FOR_EXTERNAL_REVIEW = "REFERRED_FOR_EXTERNAL_REVIEW"


class TransitionDisposition(StrEnum):
    APPLIED = "APPLIED"
    DUPLICATE = "DUPLICATE"
    CONFLICTING = "CONFLICTING"
    STALE = "STALE"
    REJECTED = "REJECTED"
    MISSING_EVENT = "MISSING_EVENT"
    SUPERSEDED_EVENT = "SUPERSEDED_EVENT"


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(c) <= 126 for c in value)
    ):
        raise ValueError("Invalid lifecycle identity")


def _revision(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_LIFECYCLE_REVISION
    ):
        raise ValueError("Invalid lifecycle revision")


def _timestamp(value):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Invalid lifecycle timestamp")

    return value.astimezone(timezone.utc)


def _fingerprint(value):
    if (
        type(value) is not str
        or len(value) != 64
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise ValueError("Invalid payload fingerprint")


def _schema(value):
    if type(value) is not int or value != LIFECYCLE_SCHEMA_VERSION:
        raise ValueError("Invalid lifecycle schema")


class _ReferenceOnly:
    __slots__ = ()

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def human_review_required(self):
        return True

    @property
    def execution_authorized(self):
        return False

    @property
    def analyst_authenticated(self):
        return False

    @property
    def threat_confirmed(self):
        return False

    @property
    def remediation_verified(self):
        return False

    @property
    def automatic_response_authorized(self):
        return False

    @property
    def lifecycle_persistence_verified(self):
        return False

    @property
    def delivery_verified(self):
        return False


@dataclass(frozen=True, slots=True)
class AlertBinding(_ReferenceOnly):
    event_id: str
    event_revision: int
    alert_id: str
    alert_revision: int
    payload_sha256: str

    def __post_init__(self):
        _identity(self.event_id)
        _identity(self.alert_id)
        _revision(self.event_revision)
        _revision(self.alert_revision)
        _fingerprint(self.payload_sha256)

        if (
            self.event_id == self.alert_id
            or self.event_revision != self.alert_revision
        ):
            raise ValueError("Invalid event-alert binding")


@dataclass(frozen=True, slots=True)
class AlertTransition(_ReferenceOnly):
    transition_id: str
    binding: AlertBinding
    expected_revision: int
    target_state: AlertLifecycleState
    reviewer_reference: str
    requested_at: datetime
    reason_code: str
    review_disposition: AlertReviewDisposition | None = None

    def __post_init__(self):
        _identity(self.transition_id)
        _identity(self.reviewer_reference)
        _identity(self.reason_code)
        _revision(self.expected_revision)

        if type(self.binding) is not AlertBinding:
            raise TypeError("Invalid transition binding")

        if type(self.target_state) is not AlertLifecycleState:
            raise ValueError("Invalid target state")

        object.__setattr__(
            self, "requested_at",
            _timestamp(self.requested_at),
        )

        if self.target_state is AlertLifecycleState.CLOSED:
            if type(self.review_disposition) is not AlertReviewDisposition:
                raise ValueError("Closure requires review disposition")

        elif self.review_disposition is not None:
            raise ValueError("Review disposition requires closure")


def _next_state(state):
    return {
        AlertLifecycleState.OPEN:
            AlertLifecycleState.ACKNOWLEDGED,
        AlertLifecycleState.ACKNOWLEDGED:
            AlertLifecycleState.UNDER_REVIEW,
        AlertLifecycleState.UNDER_REVIEW:
            AlertLifecycleState.CLOSED,
        AlertLifecycleState.CLOSED:
            None,
    }[state]


@dataclass(frozen=True, slots=True)
class AlertLifecycle(_ReferenceOnly):
    binding: AlertBinding
    opened_at: datetime
    history: tuple[AlertTransition, ...] = ()
    schema_version: int = LIFECYCLE_SCHEMA_VERSION

    def __post_init__(self):
        _schema(self.schema_version)

        if type(self.binding) is not AlertBinding:
            raise TypeError("Invalid lifecycle binding")

        object.__setattr__(
            self, "opened_at",
            _timestamp(self.opened_at),
        )

        if (
            type(self.history) is not tuple
            or len(self.history) > MAX_TRANSITIONS
        ):
            raise ValueError("Invalid lifecycle history")

        state = AlertLifecycleState.OPEN
        previous_time = self.opened_at
        identities = set()

        for revision, transition in enumerate(self.history, 1):
            if type(transition) is not AlertTransition:
                raise TypeError("Invalid historical transition")

            if (
                transition.binding != self.binding
                or transition.expected_revision != revision
                or transition.target_state is not _next_state(state)
                or transition.requested_at < previous_time
                or transition.transition_id in identities
            ):
                raise ValueError("Inconsistent lifecycle history")

            identities.add(transition.transition_id)
            state = transition.target_state
            previous_time = transition.requested_at

    @property
    def revision(self):
        return len(self.history)+1

    @property
    def state(self):
        if self.history:
            return self.history[-1].target_state

        return AlertLifecycleState.OPEN

    @property
    def updated_at(self):
        if self.history:
            return self.history[-1].requested_at

        return self.opened_at


@dataclass(frozen=True, slots=True)
class LifecycleResult(_ReferenceOnly):
    disposition: TransitionDisposition
    lifecycle: AlertLifecycle
    reason_code: str


def _binding(record):
    if type(record) is not StoredSecurityEvent:
        raise TypeError("Invalid persisted event reference")

    calculated = hashlib.sha256(
        serialize_security_event(record.event, record.alert)
    ).hexdigest()

    _fingerprint(record.payload_sha256)

    if not hmac.compare_digest(
        calculated,
        record.payload_sha256,
    ):
        raise ValueError("Stored event fingerprint mismatch")

    return AlertBinding(
        event_id=record.event.event_id,
        event_revision=record.event.event_revision,
        alert_id=record.alert.alert_id,
        alert_revision=record.alert.alert_revision,
        payload_sha256=record.payload_sha256,
    )


def open_alert(
    repository: SecurityEventPersistence,
    *,
    binding: AlertBinding,
    opened_at: datetime,
) -> AlertLifecycle:
    """Open a reference against the latest retrieved event."""

    if type(repository) is not SecurityEventPersistence:
        raise TypeError("Invalid event repository")

    if type(binding) is not AlertBinding:
        raise TypeError("Invalid independent alert binding")

    opened = _timestamp(opened_at)
    record = repository.retrieve(binding.event_id)

    if record is None:
        raise ValueError("Persisted event unavailable")

    if _binding(record) != binding:
        raise ValueError("Persisted event binding mismatch")

    if opened < record.alert.created_at:
        raise ValueError("Lifecycle predates persisted alert")

    return AlertLifecycle(
        binding=binding,
        opened_at=opened,
    )


def apply_alert_transition(
    lifecycle: AlertLifecycle,
    transition: AlertTransition,
    *,
    reference: AlertLifecycle,
    repository: SecurityEventPersistence,
    evaluated_at: datetime,
) -> LifecycleResult:
    """Produce an offline successor reference.

    Exact historical replays are idempotent within the supplied
    validated history. No durable lifecycle compare-and-swap or
    authenticated reviewer identity is established.
    """

    if type(lifecycle) is not AlertLifecycle:
        raise TypeError("Invalid lifecycle")

    if type(reference) is not AlertLifecycle:
        raise TypeError("Invalid independent lifecycle reference")

    if type(transition) is not AlertTransition:
        raise TypeError("Invalid transition")

    if type(repository) is not SecurityEventPersistence:
        raise TypeError("Invalid event repository")

    evaluated = _timestamp(evaluated_at)

    def result(disposition, reason, successor=None):
        return LifecycleResult(
            disposition=disposition,
            lifecycle=lifecycle if successor is None else successor,
            reason_code=reason,
        )

    if (
        transition.requested_at > evaluated
        or lifecycle.updated_at > evaluated
        or reference.updated_at > evaluated
    ):
        return result(
            TransitionDisposition.REJECTED,
            "FUTURE_LIFECYCLE_EVIDENCE",
        )

    if lifecycle != reference:
        return result(
            TransitionDisposition.CONFLICTING,
            "LIFECYCLE_REFERENCE_MISMATCH",
        )

    if transition.binding != lifecycle.binding:
        return result(
            TransitionDisposition.CONFLICTING,
            "TRANSITION_BINDING_MISMATCH",
        )

    record = repository.retrieve(
        lifecycle.binding.event_id,
    )

    if record is None:
        return result(
            TransitionDisposition.MISSING_EVENT,
            "PERSISTED_EVENT_MISSING",
        )

    actual_binding = _binding(record)

    if actual_binding.event_revision > lifecycle.binding.event_revision:
        return result(
            TransitionDisposition.SUPERSEDED_EVENT,
            "NEWER_EVENT_REVISION_EXISTS",
        )

    if actual_binding != lifecycle.binding:
        return result(
            TransitionDisposition.CONFLICTING,
            "PERSISTED_BINDING_MISMATCH",
        )

    if lifecycle.opened_at < record.alert.created_at:
        return result(
            TransitionDisposition.REJECTED,
            "LIFECYCLE_PREDATES_ALERT",
        )

    for historical in lifecycle.history:
        if historical.transition_id == transition.transition_id:
            if historical == transition:
                return result(
                    TransitionDisposition.DUPLICATE,
                    "EXACT_TRANSITION_REPLAY",
                )

            return result(
                TransitionDisposition.CONFLICTING,
                "TRANSITION_ID_PAYLOAD_CONFLICT",
            )

    if transition.expected_revision < lifecycle.revision:
        return result(
            TransitionDisposition.STALE,
            "STALE_LIFECYCLE_REVISION",
        )

    if transition.expected_revision > lifecycle.revision:
        return result(
            TransitionDisposition.CONFLICTING,
            "FUTURE_LIFECYCLE_REVISION",
        )

    if (
        transition.requested_at < lifecycle.updated_at
        or transition.target_state is not _next_state(lifecycle.state)
    ):
        return result(
            TransitionDisposition.REJECTED,
            "INVALID_LIFECYCLE_TRANSITION",
        )

    successor = replace(
        lifecycle,
        history=lifecycle.history+(transition,),
    )

    return result(
        TransitionDisposition.APPLIED,
        "REFERENCE_TRANSITION_APPLIED",
        successor,
    )


def binding_from_stored_event(record):
    """Derive structural binding, not an independently trusted reference."""

    return _binding(record)
