"""Isolated SQLite persistence for Layer 2 review records.

Persistence does not authenticate event origins or establish a
confirmed incident. This adapter is not wired into the production
EventStore, runtime or EventExchange.

Callers supply a dedicated SQLite connection. No runtime database
path is resolved or opened by this module.
"""

import hashlib
import hmac
import json
import sqlite3

from dataclasses import dataclass, fields
from datetime import datetime
from enum import Enum, StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_security_event import (
    SecurityEventRecord,
    SecurityAlertRecord,
    SecurityEventKind,
    EventEvidenceState,
    AlertPurpose,
    MAX_EVENT_REVISION,
    alert_purpose,
)


PERSISTENCE_SCHEMA_VERSION = 1
MAX_SERIALIZED_BYTES = 1024*1024

TABLE_NAME = "layer2_security_event_records"

TABLE_SQL = """CREATE TABLE layer2_security_event_records (
    event_id TEXT NOT NULL,
    event_revision INTEGER NOT NULL CHECK(event_revision > 0),
    alert_id TEXT NOT NULL,
    alert_revision INTEGER NOT NULL CHECK(alert_revision > 0),
    review_id TEXT NOT NULL,
    payload BLOB NOT NULL,
    payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256) = 64),
    PRIMARY KEY(event_id, event_revision),
    UNIQUE(alert_id, alert_revision),
    UNIQUE(review_id, event_revision)
) WITHOUT ROWID"""


class PersistenceDisposition(StrEnum):
    INSERTED = "INSERTED"
    DUPLICATE = "DUPLICATE"
    CONFLICTING = "CONFLICTING"
    STALE = "STALE"


class PersistenceIntegrityError(RuntimeError):
    """Stored data or persistence schema is inconsistent."""


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(c) <= 126 for c in value)
    ):
        raise ValueError("Invalid persistence identity")


def _revision(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_EVENT_REVISION
    ):
        raise ValueError("Invalid persistence revision")


def _validate_pair(event, alert):
    if type(event) is not SecurityEventRecord:
        raise TypeError("Invalid security event")

    if type(alert) is not SecurityAlertRecord:
        raise TypeError("Invalid security alert")

    if (
        alert.event_id != event.event_id
        or alert.event_revision != event.event_revision
        or alert.alert_revision != event.event_revision
        or event.review_revision != event.event_revision
        or alert.purpose is not alert_purpose(
            event.evidence_state
        )
        or alert.created_at < event.recorded_at
        or alert.alert_id == event.event_id
    ):
        raise ValueError("Inconsistent event-alert binding")


def _encode(value):
    if isinstance(value, Enum):
        return value.value

    if isinstance(value, datetime):
        return value.isoformat(timespec="microseconds")

    if type(value) is tuple:
        return [_encode(item) for item in value]

    if value is None or type(value) in (str, int):
        return value

    raise TypeError("Unsupported persistence value")


def _record_dict(record):
    return {
        field.name: _encode(getattr(record, field.name))
        for field in fields(record)
    }


def serialize_security_event(event, alert):
    """Produce canonical versioned JSON bytes."""

    _validate_pair(event, alert)

    encoded = json.dumps(
        {
            "persistence_schema": PERSISTENCE_SCHEMA_VERSION,
            "event": _record_dict(event),
            "alert": _record_dict(alert),
        },
        sort_keys=True,
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("ascii")

    if len(encoded) > MAX_SERIALIZED_BYTES:
        raise ValueError("Persistence payload exceeds bound")

    return encoded


def _strict_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")

        result[key] = value

    return result


def _reject_constant(value):
    raise ValueError("Invalid JSON constant")


def deserialize_security_event(payload):
    """Decode canonical records through the existing validators."""

    if (
        type(payload) is not bytes
        or not 1 <= len(payload) <= MAX_SERIALIZED_BYTES
    ):
        raise PersistenceIntegrityError("Invalid payload bounds")

    try:
        data = json.loads(
            payload.decode("ascii"),
            object_pairs_hook=_strict_object,
            parse_constant=_reject_constant,
        )

        if (
            type(data) is not dict
            or set(data) != {
                "persistence_schema", "event", "alert",
            }
            or type(data["persistence_schema"]) is not int
            or data["persistence_schema"] !=
                PERSISTENCE_SCHEMA_VERSION
        ):
            raise ValueError("Unexpected persistence schema")

        event_data = data["event"]
        alert_data = data["alert"]

        if (
            type(event_data) is not dict
            or type(alert_data) is not dict
            or set(event_data) != {
                field.name
                for field in fields(SecurityEventRecord)
            }
            or set(alert_data) != {
                field.name
                for field in fields(SecurityAlertRecord)
            }
        ):
            raise ValueError("Unexpected record fields")

        event_data["kind"] = SecurityEventKind(
            event_data["kind"]
        )

        event_data["evidence_state"] = EventEvidenceState(
            event_data["evidence_state"]
        )

        for key in ("observed_at", "recorded_at", "valid_until"):
            value = event_data[key]

            if value is not None:
                event_data[key] = datetime.fromisoformat(value)

        for key in (
            "reason_codes",
            "evidence_event_ids",
            "resource_ids",
        ):
            if type(event_data[key]) is not list:
                raise ValueError("Invalid serialized inventory")

            event_data[key] = tuple(event_data[key])

        alert_data["purpose"] = AlertPurpose(
            alert_data["purpose"]
        )

        alert_data["created_at"] = datetime.fromisoformat(
            alert_data["created_at"]
        )

        event = SecurityEventRecord(**event_data)
        alert = SecurityAlertRecord(**alert_data)

        _validate_pair(event, alert)

        if serialize_security_event(event, alert) != payload:
            raise ValueError("Noncanonical persistence payload")

        return event, alert

    except (
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
        RecursionError,
    ) as exc:
        raise PersistenceIntegrityError(
            "Stored security records are invalid"
        ) from exc


@dataclass(frozen=True, slots=True)
class StoredSecurityEvent:
    event: SecurityEventRecord
    alert: SecurityAlertRecord
    payload_sha256: str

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
    def source_authenticated(self):
        return False

    @property
    def threat_confirmed(self):
        return False

    @property
    def automatic_response_authorized(self):
        return False

    @property
    def delivery_verified(self):
        return False


@dataclass(frozen=True, slots=True)
class PersistenceResult:
    disposition: PersistenceDisposition
    record: StoredSecurityEvent | None = None

    @property
    def execution_authorized(self):
        return False

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def human_review_required(self):
        return True


class SecurityEventPersistence:
    """Transactional repository on a dedicated SQLite database.

    Exact replay returns DUPLICATE. Conflicting records are never
    overwritten. Revision gaps are allowed, while previously unseen
    revisions below the latest stored revision are rejected as STALE.

    This is durable duplicate detection for supplied records, not
    authenticated replay protection or trusted event issuance.
    """

    def __init__(self, connection):
        if not isinstance(connection, sqlite3.Connection):
            raise TypeError("Expected dedicated SQLite connection")

        self._connection = connection

        if connection.row_factory is not None:
            raise ValueError("Default SQLite row factory required")

        self._require_idle()

        # Refuse databases configured without normal durability.
        synchronous = connection.execute(
            "PRAGMA main.synchronous"
        ).fetchone()[0]

        journal_mode = connection.execute(
            "PRAGMA main.journal_mode"
        ).fetchone()[0]

        if synchronous < 2 or journal_mode in ("off", "memory"):
            raise ValueError("Insufficient SQLite durability")

    def _require_idle(self):
        if self._connection.in_transaction:
            raise ValueError("Caller transaction already active")

    def _schema_objects(self):
        return self._connection.execute(
            """
            SELECT type, name, sql
            FROM main.sqlite_schema
            WHERE name NOT LIKE 'sqlite_%'
            ORDER BY type, name
            """
        ).fetchall()

    def _verify_schema(self):
        expected = [("table", TABLE_NAME, TABLE_SQL)]

        if self._schema_objects() != expected:
            raise PersistenceIntegrityError(
                "Dedicated persistence schema mismatch"
            )

        version = self._connection.execute(
            "PRAGMA main.user_version"
        ).fetchone()[0]

        if version != PERSISTENCE_SCHEMA_VERSION:
            raise PersistenceIntegrityError(
                "Persistence schema version mismatch"
            )

    def initialize(self):
        """Initialize an empty dedicated database, or verify it."""

        self._require_idle()
        connection = self._connection

        connection.execute("BEGIN IMMEDIATE")

        try:
            objects = self._schema_objects()

            if not objects:
                version = connection.execute(
                    "PRAGMA main.user_version"
                ).fetchone()[0]

                if version != 0:
                    raise PersistenceIntegrityError(
                        "Unexpected empty database version"
                    )

                connection.execute(TABLE_SQL)
                connection.execute("PRAGMA main.user_version = 1")

            self._verify_schema()
            connection.execute("COMMIT")

        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise

    def _decode_row(self, row):
        if row is None:
            return None

        (
            event_id,
            event_revision,
            alert_id,
            alert_revision,
            review_id,
            payload,
            fingerprint,
        ) = row

        if (
            type(payload) is not bytes
            or len(payload) > MAX_SERIALIZED_BYTES
            or type(fingerprint) is not str
            or len(fingerprint) != 64
        ):
            raise PersistenceIntegrityError(
                "Invalid persisted payload metadata"
            )

        calculated = hashlib.sha256(payload).hexdigest()

        if not hmac.compare_digest(calculated, fingerprint):
            raise PersistenceIntegrityError(
                "Persisted payload fingerprint mismatch"
            )

        event, alert = deserialize_security_event(payload)

        if (
            event.event_id != event_id
            or event.event_revision != event_revision
            or alert.alert_id != alert_id
            or alert.alert_revision != alert_revision
            or event.review_id != review_id
        ):
            raise PersistenceIntegrityError(
                "Persisted row identity mismatch"
            )

        return StoredSecurityEvent(
            event=event,
            alert=alert,
            payload_sha256=fingerprint,
        )

    def _select(self, event_id, revision=None):
        if revision is None:
            row = self._connection.execute(
                """
                SELECT event_id, event_revision,
                       alert_id, alert_revision,
                       review_id, payload, payload_sha256
                FROM main.layer2_security_event_records
                WHERE event_id = ?
                ORDER BY event_revision DESC
                LIMIT 1
                """,
                (event_id,),
            ).fetchone()

        else:
            row = self._connection.execute(
                """
                SELECT event_id, event_revision,
                       alert_id, alert_revision,
                       review_id, payload, payload_sha256
                FROM main.layer2_security_event_records
                WHERE event_id = ? AND event_revision = ?
                """,
                (event_id, revision),
            ).fetchone()

        return self._decode_row(row)

    def retrieve(self, event_id, revision=None):
        _identity(event_id)

        if revision is not None:
            _revision(revision)

        self._require_idle()
        self._verify_schema()

        return self._select(event_id, revision)

    def store(self, event, alert):
        payload = serialize_security_event(event, alert)
        fingerprint = hashlib.sha256(payload).hexdigest()

        self._require_idle()

        connection = self._connection
        connection.execute("BEGIN IMMEDIATE")

        try:
            self._verify_schema()

            exact = self._select(
                event.event_id, event.event_revision,
            )

            if exact is not None:
                if (
                    exact.event == event
                    and exact.alert == alert
                    and exact.payload_sha256 == fingerprint
                ):
                    result = PersistenceResult(
                        PersistenceDisposition.DUPLICATE,
                        exact,
                    )

                else:
                    result = PersistenceResult(
                        PersistenceDisposition.CONFLICTING,
                    )

            else:
                latest = self._select(event.event_id)

                collisions = connection.execute(
                    """
                    SELECT DISTINCT event_id
                    FROM main.layer2_security_event_records
                    WHERE (alert_id = ? OR review_id = ?)
                      AND event_id != ?
                    LIMIT 1
                    """,
                    (
                        alert.alert_id,
                        event.review_id,
                        event.event_id,
                    ),
                ).fetchone()

                binding_conflict = (
                    latest is not None
                    and (
                        latest.event.review_id != event.review_id
                        or latest.alert.alert_id != alert.alert_id
                    )
                )

                if collisions is not None or binding_conflict:
                    result = PersistenceResult(
                        PersistenceDisposition.CONFLICTING,
                    )

                elif (
                    latest is not None
                    and event.event_revision <
                        latest.event.event_revision
                ):
                    result = PersistenceResult(
                        PersistenceDisposition.STALE,
                    )

                else:
                    connection.execute(
                        """
                        INSERT INTO
                            main.layer2_security_event_records
                        (
                            event_id, event_revision,
                            alert_id, alert_revision,
                            review_id, payload, payload_sha256
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            event.event_id,
                            event.event_revision,
                            alert.alert_id,
                            alert.alert_revision,
                            event.review_id,
                            payload,
                            fingerprint,
                        ),
                    )

                    stored = self._select(
                        event.event_id,
                        event.event_revision,
                    )

                    if (
                        stored is None
                        or stored.event != event
                        or stored.alert != alert
                    ):
                        raise PersistenceIntegrityError(
                            "Inserted record verification failed"
                        )

                    result = PersistenceResult(
                        PersistenceDisposition.INSERTED,
                        stored,
                    )

            connection.execute("COMMIT")
            return result

        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
