"""Offline inter-formation security-event handoff references.

This module does not sign or deliver events. It does not establish
trusted routing, authenticated origin or durable delivery authority.

Formation and component assignments are caller-supplied independent
references, not verified operational deployment observations.
"""

import hashlib
import json

from dataclasses import dataclass, fields, replace
from datetime import datetime, timedelta, timezone
from enum import Enum, StrEnum

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
)

from backend.app.core.layer2_alert_lifecycle import (
    AlertBinding,
    AlertLifecycle,
    AlertLifecycleState,
    binding_from_stored_event,
)

from backend.app.core.layer2_event_persistence import (
    SecurityEventPersistence,
)

from backend.app.core.layer2_security_event import (
    SecurityEventReference,
    EventReferenceState,
    EventEvidenceState,
    assess_security_event,
)


EXCHANGE_SCHEMA_VERSION = 1
MAX_HANDOFF_VALIDITY = timedelta(minutes=5)

EXCHANGE_EVENT_TYPE = "LAYER2_SECURITY_REVIEW_REFERENCE"


class ExchangeAssessmentState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(c) <= 126 for c in value)
    ):
        raise ValueError("Invalid exchange identity")


def _timestamp(value):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Invalid exchange timestamp")

    return value.astimezone(timezone.utc)


def _duration(value):
    if (
        type(value) is not timedelta
        or not timedelta(0) < value <= MAX_HANDOFF_VALIDITY
    ):
        raise ValueError("Invalid handoff validity")


def _canonical(value):
    if isinstance(value, Enum):
        return value.value

    if isinstance(value, datetime):
        return _timestamp(value).isoformat(
            timespec="microseconds"
        )

    if type(value) is tuple:
        return [_canonical(item) for item in value]

    if value is None or type(value) in (str, int):
        return value

    return {
        field.name: _canonical(getattr(value, field.name))
        for field in fields(value)
    }


def _fingerprint(value):
    encoded = json.dumps(
        _canonical(value),
        sort_keys=True,
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("ascii")

    return hashlib.sha256(encoded).hexdigest()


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
    def communication_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def analyst_authenticated(self):
        return False

    @property
    def threat_confirmed(self):
        return False

    @property
    def automatic_response_authorized(self):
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
    def delivery_verified(self):
        return False

    @property
    def signature_verified(self):
        return False

    @property
    def replay_protection_verified(self):
        return False

    @property
    def lifecycle_persistence_verified(self):
        return False

    @property
    def operational_route_verified(self):
        return False


@dataclass(frozen=True, slots=True)
class ExchangeRoute(_ReferenceOnly):
    source_formation: Formation
    target_formation: Formation
    source_component_id: str

    def __post_init__(self):
        if (
            type(self.source_formation) is not Formation
            or type(self.target_formation) is not Formation
        ):
            raise ValueError("Invalid formation")

        if self.source_formation is self.target_formation:
            raise ValueError("Exchange requires opposing formations")

        _identity(self.source_component_id)

        allowed = {
            f"L2-{self.source_formation.value}-ACTIVE",
            f"L2-{self.source_formation.value}-STANDBY",
        }

        if self.source_component_id not in allowed:
            raise ValueError("Source component binding mismatch")

    @property
    def exchange_source(self):
        return self.source_formation.value.lower()

    @property
    def exchange_target(self):
        return self.target_formation.value.lower()


@dataclass(frozen=True, slots=True)
class ExchangeReference(_ReferenceOnly):
    route: ExchangeRoute
    event_reference: SecurityEventReference
    lifecycle_reference: AlertLifecycle

    def __post_init__(self):
        if (
            type(self.route) is not ExchangeRoute
            or type(self.event_reference) is not SecurityEventReference
            or type(self.lifecycle_reference) is not AlertLifecycle
        ):
            raise TypeError("Invalid independent exchange reference")


@dataclass(frozen=True, slots=True)
class ExchangeHandoff(_ReferenceOnly):
    handoff_id: str
    route: ExchangeRoute
    binding: AlertBinding
    lifecycle_revision: int
    lifecycle_fingerprint: str
    prepared_at: datetime
    valid_until: datetime
    schema_version: int = EXCHANGE_SCHEMA_VERSION

    def __post_init__(self):
        _identity(self.handoff_id)

        if (
            type(self.route) is not ExchangeRoute
            or type(self.binding) is not AlertBinding
            or type(self.lifecycle_revision) is not int
            or not 1 <= self.lifecycle_revision <= 4
            or type(self.schema_version) is not int
            or self.schema_version != EXCHANGE_SCHEMA_VERSION
        ):
            raise ValueError("Invalid handoff contract")

        if (
            type(self.lifecycle_fingerprint) is not str
            or len(self.lifecycle_fingerprint) != 64
            or any(
                c not in "0123456789abcdef"
                for c in self.lifecycle_fingerprint
            )
        ):
            raise ValueError("Invalid lifecycle fingerprint")

        for name in ("prepared_at", "valid_until"):
            object.__setattr__(
                self, name,
                _timestamp(getattr(self, name)),
            )

        if not (
            self.prepared_at < self.valid_until
            <= self.prepared_at+MAX_HANDOFF_VALIDITY
        ):
            raise ValueError("Invalid handoff chronology")

    def reference_payload(self):
        """Return unsigned descriptive data, not a legacy event."""

        return {
            "event_type": EXCHANGE_EVENT_TYPE,
            "source_formation": self.route.exchange_source,
            "target_formation": self.route.exchange_target,
            "component_id": self.route.source_component_id,
            "layer_id": 2,
            "reference": _canonical(self),
            "human_review_required": True,
            "execution_authorized": False,
            "communication_authorized": False,
            "source_authenticated": False,
        }


@dataclass(frozen=True, slots=True)
class ExchangeAssessment(_ReferenceOnly):
    state: ExchangeAssessmentState
    reason_codes: tuple[str, ...]
    handoff: ExchangeHandoff | None = None

    @property
    def reference_consistent(self):
        return (
            self.state is ExchangeAssessmentState.CURRENT_REFERENCE
            and self.handoff is not None
        )


def prepare_exchange_handoff(
    repository: SecurityEventPersistence,
    *,
    route: ExchangeRoute,
    lifecycle: AlertLifecycle,
    reference: ExchangeReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
    requested_validity: timedelta = MAX_HANDOFF_VALIDITY,
) -> ExchangeAssessment:
    """Prepare a bounded reference after independent reassessment."""

    if (
        type(repository) is not SecurityEventPersistence
        or type(route) is not ExchangeRoute
        or type(lifecycle) is not AlertLifecycle
        or type(reference) is not ExchangeReference
    ):
        raise TypeError("Invalid exchange evidence")

    evaluated = _timestamp(evaluated_at)
    _duration(requested_validity)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= timedelta(days=1)
    ):
        raise ValueError("Invalid maximum age")

    rejected = []
    conflicting = []
    stale = []
    insufficient = []

    if route != reference.route:
        conflicting.append("ROUTE_REFERENCE_MISMATCH")

    if lifecycle != reference.lifecycle_reference:
        conflicting.append("LIFECYCLE_REFERENCE_MISMATCH")

    if (
        lifecycle.updated_at > evaluated
        or reference.lifecycle_reference.updated_at > evaluated
    ):
        rejected.append("FUTURE_LIFECYCLE_EVIDENCE")

    if lifecycle.state is AlertLifecycleState.CLOSED:
        rejected.append("CLOSED_ALERT")

    expected_event = reference.event_reference.expected_event
    expected_alert = reference.event_reference.expected_alert

    record = repository.retrieve(expected_event.event_id)

    if record is None:
        insufficient.append("PERSISTED_EVENT_MISSING")
        event = None
        alert = None

    else:
        event, alert = record.event, record.alert

        if event.event_revision > expected_event.event_revision:
            stale.append("SUPERSEDED_EVENT_REVISION")

        actual_binding = binding_from_stored_event(record)

        if lifecycle.binding != actual_binding:
            conflicting.append("PERSISTED_BINDING_MISMATCH")

        if reference.lifecycle_reference.binding != actual_binding:
            conflicting.append("REFERENCE_BINDING_MISMATCH")

        if (
            lifecycle.opened_at < alert.created_at
            or reference.lifecycle_reference.opened_at < alert.created_at
        ):
            rejected.append("LIFECYCLE_PREDATES_ALERT")

    assessment = assess_security_event(
        event,
        alert,
        reference=reference.event_reference,
        evaluated_at=evaluated,
        maximum_age=maximum_age,
    )

    if assessment.state is not EventReferenceState.CURRENT_REFERENCE:
        destination = {
            EventReferenceState.REJECTED: rejected,
            EventReferenceState.CONFLICTING: conflicting,
            EventReferenceState.STALE: stale,
            EventReferenceState.INSUFFICIENT_EVIDENCE: insufficient,
        }[assessment.state]

        destination.extend(
            "EVENT:"+reason
            for reason in assessment.reason_codes
        )

    # Only current reviewable evidence is exchangeable in
    # this bounded reference scope. Evidence-quality alerts
    # remain available in the local review repository.
    if expected_event.evidence_state is not (
        EventEvidenceState.CURRENT_REFERENCE
    ):
        rejected.append("NONCURRENT_THREAT_EVIDENCE")

    expiry = min(
        evaluated+requested_validity,
        expected_event.observed_at+maximum_age,
        expected_alert.created_at+maximum_age,
        expected_event.valid_until
        if expected_event.valid_until is not None
        else evaluated,
    )

    if expiry <= evaluated:
        stale.append("NO_REMAINING_HANDOFF_VALIDITY")

    reasons = tuple(dict.fromkeys(
        rejected+conflicting+stale+insufficient
    ))

    if rejected:
        state = ExchangeAssessmentState.REJECTED
    elif conflicting:
        state = ExchangeAssessmentState.CONFLICTING
    elif stale:
        state = ExchangeAssessmentState.STALE
    elif insufficient:
        state = ExchangeAssessmentState.INSUFFICIENT_EVIDENCE
    else:
        state = ExchangeAssessmentState.CURRENT_REFERENCE

    if state is not ExchangeAssessmentState.CURRENT_REFERENCE:
        return ExchangeAssessment(state, reasons)

    binding = binding_from_stored_event(record)
    lifecycle_hash = _fingerprint(lifecycle)

    identity_data = json.dumps(
        [
            "VYURAX-L2-EXCHANGE",
            EXCHANGE_SCHEMA_VERSION,
            _fingerprint(route),
            binding.event_id,
            binding.event_revision,
            binding.payload_sha256,
            lifecycle_hash,
        ],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")

    handoff = ExchangeHandoff(
        handoff_id=(
            "l2-handoff-"+
            hashlib.sha256(identity_data).hexdigest()
        ),
        route=route,
        binding=binding,
        lifecycle_revision=lifecycle.revision,
        lifecycle_fingerprint=lifecycle_hash,
        prepared_at=evaluated,
        valid_until=expiry,
    )

    return ExchangeAssessment(
        ExchangeAssessmentState.CURRENT_REFERENCE,
        ("CURRENT_EXCHANGE_REFERENCE",),
        handoff,
    )


def revalidate_exchange_handoff(
    handoff: ExchangeHandoff,
    repository: SecurityEventPersistence,
    *,
    route: ExchangeRoute,
    lifecycle: AlertLifecycle,
    reference: ExchangeReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> ExchangeAssessment:
    """Revalidate an existing handoff without extending validity."""

    if type(handoff) is not ExchangeHandoff:
        raise TypeError("Invalid handoff")

    evaluated = _timestamp(evaluated_at)

    if handoff.prepared_at > evaluated:
        return ExchangeAssessment(
            ExchangeAssessmentState.REJECTED,
            ("FUTURE_HANDOFF",),
        )

    result = prepare_exchange_handoff(
        repository,
        route=route,
        lifecycle=lifecycle,
        reference=reference,
        evaluated_at=evaluated,
        maximum_age=maximum_age,
        requested_validity=MAX_HANDOFF_VALIDITY,
    )

    if not result.reference_consistent:
        return result

    fresh = result.handoff

    if (
        handoff.handoff_id != fresh.handoff_id
        or handoff.route != fresh.route
        or handoff.binding != fresh.binding
        or handoff.lifecycle_revision != fresh.lifecycle_revision
        or handoff.lifecycle_fingerprint != fresh.lifecycle_fingerprint
    ):
        return ExchangeAssessment(
            ExchangeAssessmentState.CONFLICTING,
            ("HANDOFF_REFERENCE_MISMATCH",),
        )

    if (
        handoff.prepared_at < lifecycle.updated_at
        or handoff.prepared_at <
            reference.event_reference.expected_alert.created_at
    ):
        return ExchangeAssessment(
            ExchangeAssessmentState.REJECTED,
            ("HANDOFF_PREDATES_EVIDENCE",),
        )

    if evaluated >= handoff.valid_until:
        return ExchangeAssessment(
            ExchangeAssessmentState.STALE,
            ("HANDOFF_EXPIRED",),
        )

    if handoff.valid_until > fresh.valid_until:
        return ExchangeAssessment(
            ExchangeAssessmentState.CONFLICTING,
            ("HANDOFF_VALIDITY_EXCEEDS_EVIDENCE",),
        )

    return ExchangeAssessment(
        ExchangeAssessmentState.CURRENT_REFERENCE,
        ("REVALIDATED_EXCHANGE_REFERENCE",),
        handoff,
    )
