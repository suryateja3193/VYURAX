import hashlib
import hmac
import json
import uuid

from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from threading import RLock


@dataclass
class SecurityEvent:
    event_id: str
    source_formation: str
    target_formation: str
    layer_id: int
    event_type: str
    severity: str
    component_id: str
    timestamp: str
    payload: dict = field(default_factory=dict)
    signature: str = ""


class EventManager:
    """
    Authenticated security-event exchange between VYURAX formations.

    Prototype security controls:
    - HMAC-SHA256 message authentication.
    - Message integrity verification.
    - Timestamp freshness validation.
    - Idempotent duplicate-event handling.
    - Conflicting event-ID reuse rejection.
    - Formation destination validation.
    """

    VALID_FORMATIONS = {
        "primary",
        "secondary",
    }

    def __init__(
        self,
        local_formation: str,
        shared_secret: bytes,
        max_clock_skew_seconds: int = 300,
    ):
        if local_formation not in self.VALID_FORMATIONS:
            raise ValueError("Invalid local formation.")

        if not isinstance(shared_secret, bytes) or len(shared_secret) < 32:
            raise ValueError(
                "Shared secret must contain at least 32 bytes."
            )

        if (
            not isinstance(max_clock_skew_seconds, int)
            or isinstance(max_clock_skew_seconds, bool)
            or max_clock_skew_seconds <= 0
        ):
            raise ValueError(
                "Clock skew must be greater than zero."
            )

        self.local_formation = local_formation
        self.shared_secret = shared_secret
        self.max_clock_skew_seconds = max_clock_skew_seconds

        self.received_events: dict[str, SecurityEvent] = {}
        self.received_event_fingerprints: dict[str, str] = {}
        self._receive_lock = RLock()

    def _event_data(self, event: SecurityEvent) -> dict:
        """Return the canonical event fields used for authentication."""

        return {
            "event_id": event.event_id,
            "source_formation": event.source_formation,
            "target_formation": event.target_formation,
            "layer_id": event.layer_id,
            "event_type": event.event_type,
            "severity": event.severity,
            "component_id": event.component_id,
            "timestamp": event.timestamp,
            "payload": event.payload,
        }

    def _calculate_signature(self, event: SecurityEvent) -> str:
        """Calculate the HMAC-SHA256 signature."""

        canonical_data = json.dumps(
            self._event_data(event),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        return hmac.new(
            self.shared_secret,
            canonical_data,
            hashlib.sha256,
        ).hexdigest()

    def _event_fingerprint(self, event: SecurityEvent) -> str:
        """Calculate a fingerprint of the complete authenticated event."""

        canonical_data = json.dumps(
            self._event_data(event),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        return hashlib.sha256(
            canonical_data + event.signature.encode("utf-8")
        ).hexdigest()

    def create_event(
        self,
        target_formation: str,
        layer_id: int,
        event_type: str,
        severity: str,
        component_id: str,
        payload: dict | None = None,
    ) -> SecurityEvent:
        """Create and authenticate an outgoing security event."""

        if target_formation not in self.VALID_FORMATIONS:
            raise ValueError("Invalid target formation.")

        if target_formation == self.local_formation:
            raise ValueError(
                "Target formation must be different from source."
            )

        if (
            not isinstance(layer_id, int)
            or isinstance(layer_id, bool)
            or not 1 <= layer_id <= 8
        ):
            raise ValueError("Layer ID must be between 1 and 8.")

        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("Event type cannot be empty.")

        if not isinstance(severity, str) or not severity.strip():
            raise ValueError("Severity cannot be empty.")

        if not isinstance(component_id, str) or not component_id.strip():
            raise ValueError("Component ID cannot be empty.")

        if payload is not None and not isinstance(payload, dict):
            raise ValueError("Payload must be a dictionary.")

        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            source_formation=self.local_formation,
            target_formation=target_formation,
            layer_id=layer_id,
            event_type=event_type,
            severity=severity,
            component_id=component_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            payload=payload or {},
        )

        event.signature = self._calculate_signature(event)

        return event

    def receive_event(self, event: SecurityEvent) -> bool:
        """Authenticate and idempotently accept an incoming security event."""

        if not isinstance(event, SecurityEvent):
            raise ValueError("Invalid security event.")

        if event.target_formation != self.local_formation:
            raise ValueError("Event addressed to another formation.")

        if event.source_formation not in self.VALID_FORMATIONS:
            raise ValueError("Invalid source formation.")

        if event.source_formation == self.local_formation:
            raise ValueError("Source and target formations must differ.")

        if not isinstance(event.event_id, str) or not event.event_id.strip():
            raise ValueError("Event ID cannot be empty.")

        if (
            not isinstance(event.layer_id, int)
            or isinstance(event.layer_id, bool)
            or not 1 <= event.layer_id <= 8
        ):
            raise ValueError("Invalid layer ID.")

        if not all(
            isinstance(value, str) and value.strip()
            for value in (
                event.event_type,
                event.severity,
                event.component_id,
            )
        ):
            raise ValueError("Invalid event metadata.")

        if not isinstance(event.payload, dict):
            raise ValueError("Invalid event payload.")

        if not isinstance(event.timestamp, str):
            raise ValueError("Invalid event timestamp.")

        if not isinstance(event.signature, str) or not event.signature:
            raise ValueError("Invalid event signature.")

        # Validate timestamp format and freshness.
        try:
            event_time = datetime.fromisoformat(event.timestamp)

            if event_time.tzinfo is None:
                raise ValueError("Timestamp must include a timezone.")

            current_time = datetime.now(timezone.utc)

            age = abs(
                (
                    current_time
                    - event_time.astimezone(timezone.utc)
                ).total_seconds()
            )

            if age > self.max_clock_skew_seconds:
                raise ValueError("Event timestamp has expired.")

        except (TypeError, ValueError) as exc:
            raise ValueError(
                "Invalid or expired event timestamp."
            ) from exc

        # Authenticate before checking whether this is a duplicate.
        try:
            expected_signature = self._calculate_signature(event)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid event data.") from exc

        if not hmac.compare_digest(
            expected_signature,
            event.signature,
        ):
            raise ValueError("Event authentication failed.")

        try:
            fingerprint = self._event_fingerprint(event)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid event data.") from exc

        # Perform duplicate detection and storage atomically.
        with self._receive_lock:
            existing_fingerprint = self.received_event_fingerprints.get(
                event.event_id
            )

            if existing_fingerprint is not None:
                if not hmac.compare_digest(
                    existing_fingerprint,
                    fingerprint,
                ):
                    raise ValueError(
                        "Event ID already exists with different content."
                    )

                # Identical authenticated retry: acknowledge without
                # storing or processing the event again.
                return True

            self.received_events[event.event_id] = event
            self.received_event_fingerprints[event.event_id] = fingerprint

        return True
