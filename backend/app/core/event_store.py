import hmac
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock


class EventStore:
    """
    SQLite-backed durable storage for VYURAX security events.

    Provides persistent outbox and inbox tables.
    """

    def __init__(self, database_path: str | Path):
        if not isinstance(database_path, (str, Path)):
            raise ValueError("Database path must be a string or Path.")

        if not str(database_path).strip():
            raise ValueError("Database path cannot be empty.")

        self.database_path = str(database_path)
        self._lock = RLock()

        if self.database_path != ":memory:":
            Path(self.database_path).parent.mkdir(
                parents=True,
                exist_ok=True,
            )

        self._initialize_database()

    def _connect(self) -> sqlite3.Connection:
        """Create a SQLite connection with explicit transaction control."""

        connection = sqlite3.connect(
            self.database_path,
            timeout=10,
            isolation_level=None,
        )

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")

        return connection

    def _initialize_database(self) -> None:
        """Create durable event storage tables."""

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS event_outbox (
                        event_id TEXT PRIMARY KEY,
                        event_data TEXT NOT NULL,
                        status TEXT NOT NULL
                            CHECK(status IN ('PENDING', 'DELIVERED')),
                        attempts INTEGER NOT NULL DEFAULT 0
                            CHECK(attempts >= 0),
                        next_attempt_at TEXT,
                        created_at TEXT NOT NULL,
                        delivered_at TEXT,
                        last_error TEXT
                    )
                """)

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS event_inbox (
                        event_id TEXT PRIMARY KEY,
                        event_data TEXT NOT NULL,
                        fingerprint TEXT NOT NULL,
                        accepted_at TEXT NOT NULL
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_event_outbox_pending
                    ON event_outbox(status, next_attempt_at)
                """)

                connection.commit()

            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()

    @staticmethod
    def _serialize_event(event) -> str:
        """Serialize a SecurityEvent into canonical JSON."""

        from backend.app.core.event_manager import SecurityEvent

        if not isinstance(event, SecurityEvent):
            raise ValueError("Invalid security event.")

        event_data = {
            "event_id": event.event_id,
            "source_formation": event.source_formation,
            "target_formation": event.target_formation,
            "layer_id": event.layer_id,
            "event_type": event.event_type,
            "severity": event.severity,
            "component_id": event.component_id,
            "timestamp": event.timestamp,
            "payload": event.payload,
            "signature": event.signature,
        }

        try:
            return json.dumps(
                event_data,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("Event cannot be serialized.") from exc

    @staticmethod
    def _deserialize_event(event_data: str):
        """Reconstruct a SecurityEvent from stored JSON."""

        from backend.app.core.event_manager import SecurityEvent

        try:
            data = json.loads(event_data)

            if not isinstance(data, dict):
                raise ValueError("Invalid stored event.")

            return SecurityEvent(**data)

        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("Stored event data is invalid.") from exc

    def store_outgoing_event(self, event) -> bool:
        """
        Persist an outgoing event.

        Returns True for a new event or an identical existing event.
        Rejects event-ID reuse with different content.
        """

        serialized = self._serialize_event(event)

        if not event.event_id.strip():
            raise ValueError("Event ID cannot be empty.")

        created_at = datetime.now(timezone.utc).isoformat()

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                connection.execute(
                    """
                    INSERT OR IGNORE INTO event_outbox (
                        event_id,
                        event_data,
                        status,
                        attempts,
                        next_attempt_at,
                        created_at
                    )
                    VALUES (?, ?, 'PENDING', 0, ?, ?)
                    """,
                    (
                        event.event_id,
                        serialized,
                        created_at,
                        created_at,
                    ),
                )

                existing = connection.execute(
                    """
                    SELECT event_data
                    FROM event_outbox
                    WHERE event_id = ?
                    """,
                    (event.event_id,),
                ).fetchone()

                if existing is None or existing["event_data"] != serialized:
                    raise ValueError(
                        "Event ID already exists with different content."
                    )

                connection.commit()
                return True

            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()


    def get_pending_events(
        self,
        now: datetime | None = None,
    ) -> list:
        """Retrieve pending events whose retry time has arrived."""

        if now is None:
            now = datetime.now(timezone.utc)

        if not isinstance(now, datetime) or now.tzinfo is None:
            raise ValueError("Current time must be timezone-aware.")

        current_time = now.astimezone(timezone.utc).isoformat()

        with self._lock:
            connection = self._connect()

            try:
                rows = connection.execute(
                    """
                    SELECT event_data
                    FROM event_outbox
                    WHERE status = 'PENDING'
                      AND next_attempt_at <= ?
                    ORDER BY created_at, event_id
                    """,
                    (current_time,),
                ).fetchall()

                return [
                    self._deserialize_event(row["event_data"])
                    for row in rows
                ]

            finally:
                connection.close()


    def record_delivery_failure(
        self,
        event_id: str,
        error: str,
        now: datetime | None = None,
    ) -> bool:
        """Record a failed delivery and schedule its next retry."""

        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("Event ID cannot be empty.")

        if not isinstance(error, str) or not error.strip():
            raise ValueError("Delivery error cannot be empty.")

        if now is None:
            now = datetime.now(timezone.utc)

        if not isinstance(now, datetime) or now.tzinfo is None:
            raise ValueError("Current time must be timezone-aware.")

        now = now.astimezone(timezone.utc)

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                row = connection.execute(
                    """
                    SELECT attempts
                    FROM event_outbox
                    WHERE event_id = ?
                      AND status = 'PENDING'
                    """,
                    (event_id,),
                ).fetchone()

                if row is None:
                    connection.commit()
                    return False

                attempts = row["attempts"] + 1
                delay_seconds = min(2 ** (attempts - 1), 60)
                next_attempt = (
                    now.timestamp() + delay_seconds
                )

                next_attempt_at = datetime.fromtimestamp(
                    next_attempt,
                    timezone.utc,
                ).isoformat()

                connection.execute(
                    """
                    UPDATE event_outbox
                    SET attempts = ?,
                        next_attempt_at = ?,
                        last_error = ?
                    WHERE event_id = ?
                      AND status = 'PENDING'
                    """,
                    (
                        attempts,
                        next_attempt_at,
                        error.strip(),
                        event_id,
                    ),
                )

                connection.commit()
                return True

            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()


    def store_incoming_event(
        self,
        event,
        fingerprint: str,
    ) -> bool:
        """
        Persist an authenticated incoming event and its fingerprint.

        Identical duplicates are accepted idempotently.
        Conflicting event-ID reuse is rejected.
        """

        serialized = self._serialize_event(event)

        if (
            not isinstance(event.event_id, str)
            or not event.event_id.strip()
        ):
            raise ValueError("Event ID cannot be empty.")

        if (
            not isinstance(fingerprint, str)
            or not fingerprint.strip()
        ):
            raise ValueError("Event fingerprint cannot be empty.")

        accepted_at = datetime.now(timezone.utc).isoformat()

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                connection.execute(
                    """
                    INSERT OR IGNORE INTO event_inbox (
                        event_id,
                        event_data,
                        fingerprint,
                        accepted_at
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        event.event_id,
                        serialized,
                        fingerprint,
                        accepted_at,
                    ),
                )

                existing = connection.execute(
                    """
                    SELECT event_data, fingerprint
                    FROM event_inbox
                    WHERE event_id = ?
                    """,
                    (event.event_id,),
                ).fetchone()

                if existing is None:
                    raise RuntimeError(
                        "Incoming event persistence failed."
                    )

                if (
                    existing["event_data"] != serialized
                    or not hmac.compare_digest(
                        existing["fingerprint"],
                        fingerprint,
                    )
                ):
                    raise ValueError(
                        "Event ID already exists with different content."
                    )

                connection.commit()
                return True

            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()

    def get_received_event(
        self,
        event_id: str,
    ) -> tuple | None:
        """Retrieve a persisted incoming event and its fingerprint."""

        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("Event ID cannot be empty.")

        with self._lock:
            connection = self._connect()

            try:
                row = connection.execute(
                    """
                    SELECT event_data, fingerprint
                    FROM event_inbox
                    WHERE event_id = ?
                    """,
                    (event_id,),
                ).fetchone()

                if row is None:
                    return None

                event = self._deserialize_event(row["event_data"])

                return event, row["fingerprint"]

            finally:
                connection.close()


    def acknowledge_event(self, event_id: str) -> bool:
        """
        Persist successful delivery acknowledgement.

        Returns True if the event exists.
        Repeated acknowledgements are idempotent.
        """

        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("Event ID cannot be empty.")

        delivered_at = datetime.now(timezone.utc).isoformat()

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                cursor = connection.execute(
                    """
                    UPDATE event_outbox
                    SET status = 'DELIVERED',
                        delivered_at = COALESCE(delivered_at, ?),
                        next_attempt_at = NULL,
                        last_error = NULL
                    WHERE event_id = ?
                    """,
                    (delivered_at, event_id),
                )

                connection.commit()
                return cursor.rowcount > 0

            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()
