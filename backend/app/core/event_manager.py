import copy
import hashlib
import hmac
import json
import uuid

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import RLock
from types import MappingProxyType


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


@dataclass(frozen=True)
class AcceptedSecurityEvent:
    """Immutable representation of an authenticated incoming event."""

    event_id: str
    source_formation: str
    target_formation: str
    layer_id: int
    event_type: str
    severity: str
    component_id: str
    timestamp: str
    payload: Mapping
    signature: str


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
    - Defensive event snapshots.
    - Immutable accepted event storage.
    """

    VALID_FORMATIONS = {"primary", "secondary"}


    def __init__(
        self,
        local_formation: str,
        shared_secret: bytes,
        max_clock_skew_seconds: int = 300,
        event_store=None,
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

        if event_store is not None and not all(
            callable(getattr(event_store, method, None))
            for method in (
                "store_incoming_event",
                "get_received_event",
            )
        ):
            raise ValueError("Invalid event store dependency.")

        self.local_formation = local_formation
        self.shared_secret = shared_secret
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.event_store = event_store

        self._received_events: dict[str, AcceptedSecurityEvent] = {}
        self._received_event_fingerprints: dict[str, str] = {}
        self._receive_lock = RLock()


    @property
    def received_events(self) -> Mapping[str, AcceptedSecurityEvent]:
        """Expose a read-only snapshot of accepted events."""

        with self._receive_lock:
            return MappingProxyType(dict(self._received_events))

    @property
    def received_event_fingerprints(self) -> Mapping[str, str]:
        """Expose a read-only snapshot of accepted event fingerprints."""

        with self._receive_lock:
            return MappingProxyType(dict(self._received_event_fingerprints))

    @staticmethod
    def _event_data(event: SecurityEvent) -> dict:
        """Return canonical event fields used for authentication."""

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
            payload=copy.deepcopy(payload) if payload is not None else {},
        )

        event.signature = self._calculate_signature(event)

        return event

    @staticmethod
    def _snapshot_event(event: SecurityEvent) -> SecurityEvent:
        """Create a defensive snapshot of an incoming event."""

        if not isinstance(event, SecurityEvent):
            raise ValueError("Invalid security event.")

        try:
            return SecurityEvent(
                event_id=event.event_id,
                source_formation=event.source_formation,
                target_formation=event.target_formation,
                layer_id=event.layer_id,
                event_type=event.event_type,
                severity=event.severity,
                component_id=event.component_id,
                timestamp=event.timestamp,
                payload=copy.deepcopy(event.payload),
                signature=event.signature,
            )
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValueError("Unable to snapshot security event.") from exc

    @staticmethod
    def _freeze_value(value):
        """Recursively convert supported containers to immutable forms."""

        if isinstance(value, dict):
            return MappingProxyType({
                key: EventManager._freeze_value(item)
                for key, item in value.items()
            })

        if isinstance(value, list):
            return tuple(
                EventManager._freeze_value(item)
                for item in value
            )

        if isinstance(value, tuple):
            return tuple(
                EventManager._freeze_value(item)
                for item in value
            )

        if isinstance(value, set):
            return frozenset(
                EventManager._freeze_value(item)
                for item in value
            )

        return value

    @staticmethod
    def _make_accepted_event(
        event: SecurityEvent,
    ) -> AcceptedSecurityEvent:
        """Create an immutable stored representation."""

        return AcceptedSecurityEvent(
            event_id=event.event_id,
            source_formation=event.source_formation,
            target_formation=event.target_formation,
            layer_id=event.layer_id,
            event_type=event.event_type,
            severity=event.severity,
            component_id=event.component_id,
            timestamp=event.timestamp,
            payload=EventManager._freeze_value(event.payload),
            signature=event.signature,
        )


    def receive_event(self, event: SecurityEvent) -> bool:
        """Authenticate and durably accept an incoming security event."""

        snapshot = self._snapshot_event(event)

        if snapshot.target_formation != self.local_formation:
            raise ValueError("Event addressed to another formation.")

        if snapshot.source_formation not in self.VALID_FORMATIONS:
            raise ValueError("Invalid source formation.")

        if snapshot.source_formation == self.local_formation:
            raise ValueError("Source and target formations must differ.")

        if (
            not isinstance(snapshot.event_id, str)
            or not snapshot.event_id.strip()
        ):
            raise ValueError("Event ID cannot be empty.")

        if (
            not isinstance(snapshot.layer_id, int)
            or isinstance(snapshot.layer_id, bool)
            or not 1 <= snapshot.layer_id <= 8
        ):
            raise ValueError("Invalid layer ID.")

        if not all(
            isinstance(value, str) and value.strip()
            for value in (
                snapshot.event_type,
                snapshot.severity,
                snapshot.component_id,
            )
        ):
            raise ValueError("Invalid event metadata.")

        if not isinstance(snapshot.payload, dict):
            raise ValueError("Invalid event payload.")

        if not isinstance(snapshot.timestamp, str):
            raise ValueError("Invalid event timestamp.")

        if not isinstance(snapshot.signature, str) or not snapshot.signature:
            raise ValueError("Invalid event signature.")

        # Authenticate the defensive snapshot.
        try:
            expected_signature = self._calculate_signature(snapshot)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid event data.") from exc

        if not hmac.compare_digest(
            expected_signature,
            snapshot.signature,
        ):
            raise ValueError("Event authentication failed.")

        # Calculate the fingerprint of the authenticated snapshot.
        try:
            fingerprint = self._event_fingerprint(snapshot)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid event data.") from exc

        accepted_event = self._make_accepted_event(snapshot)

        with self._receive_lock:
            existing_fingerprint = (
                self._received_event_fingerprints.get(snapshot.event_id)
            )

            # Check durable storage when configured.
            if self.event_store is not None:
                stored = self.event_store.get_received_event(
                    snapshot.event_id
                )

                if stored is not None:
                    _, stored_fingerprint = stored

                    if not hmac.compare_digest(
                        stored_fingerprint,
                        fingerprint,
                    ):
                        raise ValueError(
                            "Event ID already exists with different content."
                        )

                    self._received_events[snapshot.event_id] = accepted_event
                    self._received_event_fingerprints[
                        snapshot.event_id
                    ] = fingerprint

                    return True

            # Check in-memory idempotency.
            if existing_fingerprint is not None:
                if not hmac.compare_digest(
                    existing_fingerprint,
                    fingerprint,
                ):
                    raise ValueError(
                        "Event ID already exists with different content."
                    )

                return True

            # New events must satisfy timestamp freshness.
            try:
                event_time = datetime.fromisoformat(snapshot.timestamp)

                if event_time.tzinfo is None:
                    raise ValueError("Timestamp must include a timezone.")

                age = abs(
                    (
                        datetime.now(timezone.utc)
                        - event_time.astimezone(timezone.utc)
                    ).total_seconds()
                )

                if age > self.max_clock_skew_seconds:
                    raise ValueError("Event timestamp has expired.")

            except (TypeError, ValueError) as exc:
                raise ValueError(
                    "Invalid or expired event timestamp."
                ) from exc

            # Persist before acknowledging acceptance.
            if self.event_store is not None:
                self.event_store.store_incoming_event(
                    snapshot,
                    fingerprint,
                )

            self._received_events[snapshot.event_id] = accepted_event
            self._received_event_fingerprints[
                snapshot.event_id
            ] = fingerprint

        return True
