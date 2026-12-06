"""Non-delivering laboratory advisory authentication.

Authentication uses the existing EventManager HMAC contract.
This service does not accept events into an inbox, dispatch events,
authenticate originating sensors or authorize defensive actions.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
import hmac

from backend.app.models.threat_models import (
    normalize_timestamp,
    validate_identifier,
    validate_digest,
    fingerprint,
)

from backend.app.core.event_manager import (
    EventManager,
    SecurityEvent,
)

from backend.app.core.threat_event_integration import (
    ThreatEventIntegration,
    EventPreparationState,
    ADVISORY_EVENT_TYPE,
)

from backend.app.core.threat_evidence_store import (
    LaboratoryThreatEvidenceStore,
    ThreatEvidenceIntegrityError,
    _prepare_record,
)


MAX_ENVELOPE_AGE = timedelta(minutes=5)


class AdvisoryRoutingState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    VERIFIED_ADVISORY = "VERIFIED_ADVISORY"


@dataclass(frozen=True, slots=True)
class AdvisoryRoutingAssessment:
    state: AdvisoryRoutingState
    event_fingerprint: str | None
    record_key: str | None
    preparation_id: str
    source_formation: str
    target_formation: str
    signature_consistent: bool
    envelope_fresh: bool
    persisted_evidence_consistent: bool
    reasons: tuple[str, ...]
    evaluated_at: datetime
    received_at: datetime

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:THREAT:ADVISORY:ROUTING:V1",
            {
                "state": self.state.value,
                "event_fingerprint":
                    self.event_fingerprint,
                "record_key": self.record_key,
                "preparation_id": self.preparation_id,
                "source_formation":
                    self.source_formation,
                "target_formation":
                    self.target_formation,
                "signature_consistent":
                    self.signature_consistent,
                "envelope_fresh":
                    self.envelope_fresh,
                "persisted_evidence_consistent":
                    self.persisted_evidence_consistent,
                "reasons": list(self.reasons),
                "evaluated_at":
                    self.evaluated_at.isoformat(),
                "received_at":
                    self.received_at.isoformat(),
            },
        )

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def compromise_confirmed(self):
        return False

    @property
    def event_delivery_authorized(self):
        return False

    @property
    def defensive_execution_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def defensive_rotation_authorized(self):
        return False

    @property
    def remediation_authorized(self):
        return False

    @property
    def durable_replay_protection_established(self):
        return False


class AdvisoryRoutingService:
    """Validate advisory events against laboratory evidence."""

    @staticmethod
    def assess(
        event,
        store,
        receiver,
        observation,
        classification_policy,
        assessment_policy,
        evidence,
        *,
        expected_component_id,
        expected_formation,
        expected_component_generation,
        expected_sensor_id,
        expected_observer_id,
        evaluated_at,
        max_age,
        received_at,
        max_envelope_age=MAX_ENVELOPE_AGE,
    ):
        if type(event) is not SecurityEvent:
            raise ValueError("Invalid security event.")

        if type(store) is not LaboratoryThreatEvidenceStore:
            raise ValueError("Invalid laboratory evidence store.")

        if type(receiver) is not EventManager:
            raise ValueError("Invalid receiving EventManager.")

        if receiver.event_store is not None:
            raise ValueError(
                "Persistent EventManager is not permitted."
            )

        if (
            type(receiver.shared_secret) is not bytes
            or len(receiver.shared_secret) < 32
        ):
            raise ValueError("Invalid receiver signing key.")

        if (
            type(receiver.max_clock_skew_seconds) is not int
            or receiver.max_clock_skew_seconds <= 0
        ):
            raise ValueError("Invalid receiver clock policy.")

        if (
            type(max_envelope_age) is not timedelta
            or max_envelope_age <= timedelta(0)
            or max_envelope_age > MAX_ENVELOPE_AGE
        ):
            raise ValueError("Invalid envelope freshness policy.")

        evaluated_at = normalize_timestamp(evaluated_at)
        received_at = normalize_timestamp(received_at)

        preparation = ThreatEventIntegration.prepare(
            observation,
            classification_policy,
            assessment_policy,
            evidence,
            expected_component_id=expected_component_id,
            expected_formation=expected_formation,
            expected_component_generation=
                expected_component_generation,
            expected_sensor_id=expected_sensor_id,
            expected_observer_id=expected_observer_id,
            evaluated_at=evaluated_at,
            max_age=max_age,
        )

        blocked = []
        unknown = []

        record_key = None
        event_fingerprint = None
        signature_consistent = False
        envelope_fresh = False
        persisted_consistent = False

        if preparation.state is EventPreparationState.BLOCKED:
            blocked.append("THREAT_PREPARATION_BLOCKED")

        elif preparation.state is not EventPreparationState.PREPARED:
            unknown.append("THREAT_PREPARATION_INDETERMINATE")

        if receiver.local_formation != preparation.target_formation:
            blocked.append("RECEIVER_FORMATION_MISMATCH")

        if received_at < evaluated_at:
            blocked.append("RECEIPT_PRECEDES_ASSESSMENT")

        # Use the existing defensive snapshot contract.
        snapshot = EventManager._snapshot_event(event)

        for name, actual, expected in (
            (
                "EVENT_TYPE",
                snapshot.event_type,
                ADVISORY_EVENT_TYPE,
            ),
            (
                "SOURCE_FORMATION",
                snapshot.source_formation,
                preparation.source_formation,
            ),
            (
                "TARGET_FORMATION",
                snapshot.target_formation,
                preparation.target_formation,
            ),
            (
                "COMPONENT",
                snapshot.component_id,
                preparation.component_id,
            ),
        ):
            if type(actual) is not str or actual != expected:
                blocked.append(name + "_MISMATCH")

        if (
            type(snapshot.layer_id) is not int
            or snapshot.layer_id != 1
        ):
            blocked.append("LAYER_MISMATCH")

        try:
            validate_identifier(snapshot.event_id)

        except ValueError:
            blocked.append("INVALID_EVENT_ID")

        # Authenticate the snapshot directly. Do not invoke
        # receive_event(), which mutates accepted-event state.
        try:
            validate_digest(snapshot.signature)

            expected_signature = (
                EventManager._calculate_signature(
                    receiver,
                    snapshot,
                )
            )

            validate_digest(expected_signature)

            signature_consistent = hmac.compare_digest(
                expected_signature,
                snapshot.signature,
            )

            if not signature_consistent:
                blocked.append("SIGNATURE_VERIFICATION_FAILED")

            else:
                event_fingerprint = (
                    EventManager._event_fingerprint(
                        receiver,
                        snapshot,
                    )
                )

        except (
            ValueError,
            TypeError,
            AttributeError,
            UnicodeError,
            RecursionError,
        ):
            blocked.append("INVALID_SIGNATURE_OR_EVENT_DATA")

        # Check envelope time independently of evidence time.
        try:
            if type(snapshot.timestamp) is not str:
                raise ValueError("Invalid timestamp.")

            event_at = normalize_timestamp(
                datetime.fromisoformat(snapshot.timestamp)
            )

            effective_limit = min(
                max_envelope_age,
                timedelta(
                    seconds=receiver.max_clock_skew_seconds
                ),
            )

            if event_at > received_at:
                blocked.append("FUTURE_EVENT_ENVELOPE")

            elif event_at < evaluated_at:
                blocked.append("ENVELOPE_PRECEDES_ASSESSMENT")

            elif received_at - event_at > effective_limit:
                blocked.append("STALE_EVENT_ENVELOPE")

            else:
                envelope_fresh = True

        except (
            ValueError,
            TypeError,
            OverflowError,
        ):
            blocked.append("INVALID_EVENT_TIMESTAMP")

        if preparation.state is EventPreparationState.PREPARED:
            if (
                type(snapshot.severity) is not str
                or snapshot.severity != preparation.severity
            ):
                blocked.append("SEVERITY_MISMATCH")

            candidate = _prepare_record(preparation)
            record_key = candidate.record_key

            try:
                stored = store.get(record_key)

            except ThreatEvidenceIntegrityError:
                blocked.append("PERSISTED_EVIDENCE_CORRUPT")

            else:
                if stored is None:
                    unknown.append("PERSISTED_EVIDENCE_MISSING")

                elif stored != candidate:
                    blocked.append("PERSISTED_EVIDENCE_MISMATCH")

                else:
                    persisted_consistent = True

            if type(snapshot.payload) is not dict:
                blocked.append("INVALID_EVENT_PAYLOAD")

            else:
                try:
                    actual_digest = fingerprint(
                        b"VYURAX:ADVISORY:PAYLOAD:V1",
                        snapshot.payload,
                    )

                    expected_digest = fingerprint(
                        b"VYURAX:ADVISORY:PAYLOAD:V1",
                        candidate.payload(),
                    )

                    if not hmac.compare_digest(
                        actual_digest,
                        expected_digest,
                    ):
                        blocked.append("EVENT_PAYLOAD_MISMATCH")

                except (
                    ValueError,
                    TypeError,
                    UnicodeError,
                    RecursionError,
                ):
                    blocked.append("INVALID_EVENT_PAYLOAD")

        if blocked:
            state = AdvisoryRoutingState.BLOCKED

        elif unknown:
            state = AdvisoryRoutingState.INDETERMINATE

        else:
            state = AdvisoryRoutingState.VERIFIED_ADVISORY

        return AdvisoryRoutingAssessment(
            state=state,
            event_fingerprint=event_fingerprint,
            record_key=record_key,
            preparation_id=preparation.preparation_id,
            source_formation=preparation.source_formation,
            target_formation=preparation.target_formation,
            signature_consistent=signature_consistent,
            envelope_fresh=envelope_fresh,
            persisted_evidence_consistent=persisted_consistent,
            reasons=tuple(sorted(set(blocked + unknown))),
            evaluated_at=evaluated_at,
            received_at=received_at,
        )
