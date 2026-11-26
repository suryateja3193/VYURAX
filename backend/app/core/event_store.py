import hmac
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock


class EventStore:
    """
    SQLite-backed durable storage for VYURAX security events.

    Provides:
    - Persistent outgoing event outbox.
    - Persistent incoming event inbox.
    - Durable recovery journal for ASLFR transitions.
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
        """Create durable event and recovery storage tables."""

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

                # Durable journal for ASLFR recovery transitions.
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS recovery_journal (
                        recovery_id TEXT PRIMARY KEY,
                        active_component_id TEXT NOT NULL,
                        standby_component_id TEXT NOT NULL,
                        formation TEXT NOT NULL
                            CHECK(formation IN ('primary', 'secondary')),
                        layer_id INTEGER NOT NULL
                            CHECK(layer_id BETWEEN 1 AND 8),
                        previous_status TEXT NOT NULL,
                        state TEXT NOT NULL
                            CHECK(state IN (
                                'PREPARED',
                                'COMPLETED',
                                'ABORTED',
                                'REQUIRES_RECONCILIATION'
                            )),
                        reason TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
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


    def create_recovery_record(
        self,
        recovery_id: str,
        active_component_id: str,
        standby_component_id: str,
        formation: str,
        layer_id: int,
        previous_status: str,
        reason: str,
    ) -> bool:
        """Persist a new recovery intent in the PREPARED state."""

        identifiers = {
            "recovery_id": recovery_id,
            "active_component_id": active_component_id,
            "standby_component_id": standby_component_id,
        }

        # Require non-empty string identifiers without surrounding whitespace.
        for field, value in identifiers.items():
            if (
                not isinstance(value, str)
                or not value
                or value != value.strip()
            ):
                raise ValueError(
                    f"{field} must be a non-empty string "
                    "without surrounding whitespace"
                )

        if active_component_id == standby_component_id:
            raise ValueError(
                "Active and standby component IDs must be different"
            )

        # Validate the type before checking the allowed formation values.
        if (
            not isinstance(formation, str)
            or formation not in ("primary", "secondary")
        ):
            raise ValueError("Invalid formation")

        if (
            not isinstance(layer_id, int)
            or isinstance(layer_id, bool)
            or not 1 <= layer_id <= 8
        ):
            raise ValueError("layer_id must be an integer between 1 and 8")

        valid_statuses = {
            "healthy",
            "degraded",
            "unavailable",
            "suspected_compromise",
            "compromised",
            "fenced",
        }

        # Validate the type before set membership to avoid TypeError.
        if (
            not isinstance(previous_status, str)
            or previous_status not in valid_statuses
        ):
            raise ValueError("Invalid previous component status")

        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason must be a non-empty string")

        timestamp = datetime.now(timezone.utc).isoformat()

        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")

            connection.execute(
                """
                INSERT INTO recovery_journal (
                    recovery_id,
                    active_component_id,
                    standby_component_id,
                    formation,
                    layer_id,
                    previous_status,
                    state,
                    reason,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    recovery_id,
                    active_component_id,
                    standby_component_id,
                    formation,
                    layer_id,
                    previous_status,
                    "PREPARED",
                    reason,
                    timestamp,
                    timestamp,
                ),
            )

            connection.commit()
            return True

        except sqlite3.IntegrityError as exc:
            connection.rollback()
            raise ValueError(
                "Recovery record already exists or violates database constraints"
            ) from exc

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()



    def get_recovery_record(
        self,
        recovery_id: str,
    ) -> dict | None:
        """Retrieve one durable recovery journal record."""

        if (
            not isinstance(recovery_id, str)
            or not recovery_id
            or recovery_id != recovery_id.strip()
        ):
            raise ValueError(
                "recovery_id must be a non-empty string "
                "without surrounding whitespace"
            )

        connection = self._connect()

        try:
            row = connection.execute(
                """
                SELECT *
                FROM recovery_journal
                WHERE recovery_id = ?
                """,
                (recovery_id,),
            ).fetchone()

            return dict(row) if row is not None else None

        finally:
            connection.close()

    def get_recovery_records(
        self,
        state: str | None = None,
    ) -> list[dict]:
        """Retrieve recovery records, optionally filtered by state."""

        valid_states = {
            "PREPARED",
            "COMPLETED",
            "ABORTED",
            "REQUIRES_RECONCILIATION",
        }

        if state is not None:
            if not isinstance(state, str) or state not in valid_states:
                raise ValueError("Invalid recovery state")

        connection = self._connect()

        try:
            if state is None:
                rows = connection.execute(
                    """
                    SELECT *
                    FROM recovery_journal
                    ORDER BY created_at ASC, recovery_id ASC
                    """
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT *
                    FROM recovery_journal
                    WHERE state = ?
                    ORDER BY created_at ASC, recovery_id ASC
                    """,
                    (state,),
                ).fetchall()

            return [dict(row) for row in rows]

        finally:
            connection.close()


    def update_recovery_state(
        self,
        recovery_id: str,
        new_state: str,
    ) -> bool:
        """Safely update a recovery journal state.

        Only PREPARED records may transition to a terminal state.
        Repeating the current state is treated as an idempotent success.
        Returns False if the recovery record does not exist.
        """

        if (
            not isinstance(recovery_id, str)
            or not recovery_id
            or recovery_id != recovery_id.strip()
        ):
            raise ValueError(
                "recovery_id must be a non-empty string "
                "without surrounding whitespace"
            )

        valid_states = {
            "PREPARED",
            "COMPLETED",
            "ABORTED",
            "REQUIRES_RECONCILIATION",
        }

        if not isinstance(new_state, str) or new_state not in valid_states:
            raise ValueError("Invalid recovery state")

        allowed_transitions = {
            "PREPARED": {
                "COMPLETED",
                "ABORTED",
                "REQUIRES_RECONCILIATION",
            }
        }

        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")

            row = connection.execute(
                """
                SELECT state
                FROM recovery_journal
                WHERE recovery_id = ?
                """,
                (recovery_id,),
            ).fetchone()

            if row is None:
                connection.commit()
                return False

            current_state = row["state"]

            # Idempotent repeat: no unnecessary database modification.
            if current_state == new_state:
                connection.commit()
                return True

            if new_state not in allowed_transitions.get(
                current_state, set()
            ):
                raise ValueError(
                    f"Invalid recovery transition: "
                    f"{current_state} -> {new_state}"
                )

            timestamp = datetime.now(timezone.utc).isoformat()

            connection.execute(
                """
                UPDATE recovery_journal
                SET state = ?, updated_at = ?
                WHERE recovery_id = ? AND state = ?
                """,
                (
                    new_state,
                    timestamp,
                    recovery_id,
                    current_state,
                ),
            )

            connection.commit()
            return True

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
                next_attempt = now.timestamp() + delay_seconds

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
