"""Laboratory-only durable advisory threat evidence repository.

This repository is deliberately separate from the production EventStore.
It does not enqueue, deliver or execute security events.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
import hashlib
import json
import os
import sqlite3
import stat

from backend.app.models.threat_models import (
    validate_digest,
    fingerprint,
)

from backend.app.core.threat_event_integration import (
    ThreatEventIntegration,
    EventPreparationState,
)


MAX_PAYLOAD_BYTES = 65536

TABLE = "threat_advisory_evidence"

SCHEMA = """
CREATE TABLE threat_advisory_evidence (
    record_key TEXT PRIMARY KEY NOT NULL,
    content_digest TEXT NOT NULL,
    preparation_id TEXT NOT NULL UNIQUE,
    observation_id TEXT NOT NULL,
    assessment_id TEXT NOT NULL,
    payload_json TEXT NOT NULL
) WITHOUT ROWID
"""


class PersistenceState(str, Enum):
    INSERTED = "INSERTED"
    DUPLICATE = "DUPLICATE"


class ThreatEvidenceConflict(ValueError):
    """The same evidence identity has conflicting content."""


class ThreatEvidenceIntegrityError(RuntimeError):
    """Stored evidence or database identity is inconsistent."""


@dataclass(frozen=True, slots=True)
class PersistedThreatEvidence:
    record_key: str
    content_digest: str
    preparation_id: str
    observation_id: str
    assessment_id: str
    payload_json: str

    def payload(self):
        return json.loads(self.payload_json)

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def defensive_execution_authorized(self):
        return False

    @property
    def event_delivery_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class ThreatPersistenceReceipt:
    state: PersistenceState
    record: PersistedThreatEvidence

    @property
    def defensive_execution_authorized(self):
        return False

    @property
    def event_delivery_authorized(self):
        return False


def _canonical_json(payload):
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _record_key(payload):
    return fingerprint(
        b"VYURAX:THREAT:EVIDENCE:RECORD:V1",
        {
            "sensor_id": payload["sensor_id"],
            "component_id": payload["component_id"],
            "component_generation":
                payload["component_generation"],
            "formation": payload["formation"],
            "record_digest": payload["record_digest"],
        },
    )


def _content_digest(payload):
    return fingerprint(
        b"VYURAX:THREAT:EVIDENCE:CONTENT:V1",
        payload,
    )


def _prepare_record(preparation):
    if preparation.state is not EventPreparationState.PREPARED:
        raise ValueError("Threat preparation is not accepted.")

    payload = preparation.payload()

    if type(payload) is not dict:
        raise ValueError("Invalid advisory payload.")

    payload["preparation_id"] = (
        preparation.preparation_id
    )

    encoded = _canonical_json(payload)

    if len(encoded.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise ValueError("Advisory payload exceeds size limit.")

    return PersistedThreatEvidence(
        record_key=_record_key(payload),
        content_digest=_content_digest(payload),
        preparation_id=preparation.preparation_id,
        observation_id=preparation.observation_id,
        assessment_id=preparation.assessment_id,
        payload_json=encoded,
    )


def _decode_row(row):
    if row is None:
        return None

    try:
        record = PersistedThreatEvidence(*tuple(row))

        for name in (
            "record_key",
            "content_digest",
            "preparation_id",
            "observation_id",
            "assessment_id",
        ):
            validate_digest(getattr(record, name))

        if (
            type(record.payload_json) is not str
            or len(record.payload_json.encode("utf-8"))
                > MAX_PAYLOAD_BYTES
        ):
            raise ValueError("Invalid stored payload.")

        payload = record.payload()

        if type(payload) is not dict:
            raise ValueError("Invalid stored payload type.")

        if (
            _canonical_json(payload) != record.payload_json
            or _record_key(payload) != record.record_key
            or _content_digest(payload)
                != record.content_digest
            or payload["preparation_id"]
                != record.preparation_id
            or payload["observation_id"]
                != record.observation_id
            or payload["assessment_id"]
                != record.assessment_id
            or payload["advisory_only"] is not True
        ):
            raise ValueError("Stored evidence mismatch.")

        for field in (
            "operational_evidence_authenticated",
            "compromise_confirmed",
            "defensive_execution_authorized",
            "automatic_recovery_authorized",
        ):
            if payload[field] is not False:
                raise ValueError("Invalid authority marker.")

        return record

    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        UnicodeError,
        RecursionError,
    ) as error:
        raise ThreatEvidenceIntegrityError(
            "Stored advisory evidence failed validation."
        ) from error


class LaboratoryThreatEvidenceStore:
    """Persist advisory records in dedicated laboratory databases.

    The database must reside directly inside a private directory
    beneath ~/VYURAX-pytest-tmp. Production database paths are denied.
    """

    def __init__(self, database_path):
        if not isinstance(database_path, (str, Path)):
            raise ValueError("Invalid laboratory database path.")

        path = Path(database_path)

        laboratory_root = (
            Path.home() / "VYURAX-pytest-tmp"
        )

        if (
            not laboratory_root.is_dir()
            or laboratory_root.is_symlink()
            or laboratory_root.resolve() != laboratory_root
            or laboratory_root.stat().st_uid != os.getuid()
            or laboratory_root.stat().st_mode & 0o022
        ):
            raise ValueError("Unsafe laboratory root.")

        if (
            not path.is_absolute()
            or path.name != "threat-evidence.sqlite3"
            or path.resolve() != path
            or not path.is_relative_to(laboratory_root)
            or path.parent == laboratory_root
        ):
            raise ValueError("Database outside permitted scope.")

        directory = path.parent

        if (
            not directory.is_dir()
            or directory.is_symlink()
            or directory.stat().st_uid != os.getuid()
            or directory.stat().st_mode & 0o077
        ):
            raise ValueError("Private laboratory directory required.")

        self._path = path
        self._laboratory_root = laboratory_root

        if not os.path.lexists(path):
            try:
                fd = os.open(
                    path,
                    os.O_CREAT
                    | os.O_EXCL
                    | os.O_WRONLY
                    | os.O_NOFOLLOW,
                    0o600,
                )

            except FileExistsError:
                pass

            else:
                os.close(fd)

        self._identity = self._file_identity()

        with self._transaction() as connection:
            objects = connection.execute(
                """
                SELECT type, name, sql
                FROM sqlite_master
                WHERE name NOT LIKE 'sqlite_%'
                """
            ).fetchall()

            if not objects:
                connection.execute(SCHEMA)

            self._verify_schema(connection)

    def _file_identity(self):
        path = self._path

        if (
            path.resolve() != path
            or not path.is_relative_to(
                self._laboratory_root
            )
            or path.parent.stat().st_uid != os.getuid()
            or path.parent.stat().st_mode & 0o077
        ):
            raise ThreatEvidenceIntegrityError(
                "Laboratory directory identity changed."
            )

        info = path.lstat()

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or info.st_mode & 0o077
        ):
            raise ThreatEvidenceIntegrityError(
                "Unsafe laboratory database identity."
            )

        return info.st_dev, info.st_ino

    def _verify_identity(self):
        if self._file_identity() != self._identity:
            raise ThreatEvidenceIntegrityError(
                "Laboratory database identity changed."
            )

    @staticmethod
    def _verify_schema(connection):
        objects = connection.execute(
            """
            SELECT type, name, sql
            FROM sqlite_master
            WHERE name NOT LIKE 'sqlite_%'
            ORDER BY type, name
            """
        ).fetchall()

        if (
            len(objects) != 1
            or objects[0][0] != "table"
            or objects[0][1] != TABLE
            or " ".join(objects[0][2].split())
                != " ".join(SCHEMA.split())
        ):
            raise ThreatEvidenceIntegrityError(
                "Unexpected laboratory database schema."
            )

    @contextmanager
    def _transaction(self):
        self._verify_identity()

        connection = sqlite3.connect(
            self._path.as_uri() + "?mode=rw",
            uri=True,
            timeout=5.0,
            isolation_level=None,
        )

        try:
            self._verify_identity()

            connection.execute(
                "PRAGMA trusted_schema = OFF"
            )

            connection.execute("BEGIN IMMEDIATE")

            yield connection

            self._verify_identity()

            connection.commit()

        except BaseException:
            if connection.in_transaction:
                connection.rollback()

            raise

        finally:
            connection.close()

    def persist(
        self,
        observation,
        classification_policy,
        assessment_policy,
        evidence,
        **context,
    ):
        # Recompute the assessment rather than accepting a
        # caller-constructed ThreatEventPreparation.
        preparation = ThreatEventIntegration.prepare(
            observation,
            classification_policy,
            assessment_policy,
            evidence,
            **context,
        )

        candidate = _prepare_record(preparation)

        with self._transaction() as connection:
            self._verify_schema(connection)

            existing = _decode_row(
                connection.execute(
                    """
                    SELECT record_key, content_digest,
                           preparation_id, observation_id,
                           assessment_id, payload_json
                    FROM threat_advisory_evidence
                    WHERE record_key = ?
                    """,
                    (candidate.record_key,),
                ).fetchone()
            )

            if existing is not None:
                if existing != candidate:
                    raise ThreatEvidenceConflict(
                        "Conflicting advisory evidence."
                    )

                return ThreatPersistenceReceipt(
                    PersistenceState.DUPLICATE,
                    existing,
                )

            connection.execute(
                """
                INSERT INTO threat_advisory_evidence (
                    record_key,
                    content_digest,
                    preparation_id,
                    observation_id,
                    assessment_id,
                    payload_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    candidate.record_key,
                    candidate.content_digest,
                    candidate.preparation_id,
                    candidate.observation_id,
                    candidate.assessment_id,
                    candidate.payload_json,
                ),
            )

            stored = _decode_row(
                connection.execute(
                    """
                    SELECT record_key, content_digest,
                           preparation_id, observation_id,
                           assessment_id, payload_json
                    FROM threat_advisory_evidence
                    WHERE record_key = ?
                    """,
                    (candidate.record_key,),
                ).fetchone()
            )

            if stored != candidate:
                raise ThreatEvidenceIntegrityError(
                    "Inserted evidence verification failed."
                )

            return ThreatPersistenceReceipt(
                PersistenceState.INSERTED,
                stored,
            )

    def get(self, record_key):
        validate_digest(record_key)

        with self._transaction() as connection:
            self._verify_schema(connection)

            return _decode_row(
                connection.execute(
                    """
                    SELECT record_key, content_digest,
                           preparation_id, observation_id,
                           assessment_id, payload_json
                    FROM threat_advisory_evidence
                    WHERE record_key = ?
                    """,
                    (record_key,),
                ).fetchone()
            )

    def count(self):
        with self._transaction() as connection:
            self._verify_schema(connection)

            return connection.execute(
                "SELECT COUNT(*) FROM "
                "threat_advisory_evidence"
            ).fetchone()[0]
