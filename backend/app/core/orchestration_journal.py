"""Opt-in laboratory orchestration persistence.

Only store-owned connections are used. Journal installation
must be explicitly authorized for a disposable laboratory store.

This module does not authenticate actors, authorize operational
execution, advance remediation states, release component claims,
or automatically migrate an existing runtime database.

Durable records are historical laboratory validation records.
They are not evidence of operational remediation or trust.
"""

import sqlite3

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path

from backend.app.core.event_store import EventStore

from backend.app.core.orchestration_engine import (
    LaboratoryOrchestrationEngine,
    LaboratoryOrchestrationResult,
    OrchestrationOutcome,
    _validate_dispatch_input,
    validate_durable_orchestration_intent,
)

from backend.app.core.orchestration_policy import (
    LaboratoryExecutionIntent,
    LaboratoryOrchestrationRequest,
    OrchestrationAction,
    _digest,
    _hash,
    _timestamp,
)

from backend.app.core.quarantine_policy import IsolationMode
from backend.app.models.acrr_models import RemediationState


JOURNAL_TABLE = "laboratory_orchestration_journal"

JOURNAL_DOMAIN = (
    b"VYURAX:LAB:ORCHESTRATION:JOURNAL:V1\x00"
)

MAX_JOURNAL_RECORDS = 4096


SCHEMA = """
CREATE TABLE laboratory_orchestration_journal (
    request_id TEXT PRIMARY KEY NOT NULL,
    intent_id TEXT UNIQUE NOT NULL,
    deployment_id TEXT NOT NULL,
    remediation_id TEXT NOT NULL,
    recovery_id TEXT NOT NULL,
    request_nonce TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    expected_state TEXT NOT NULL,
    expected_sequence INTEGER NOT NULL
        CHECK(expected_sequence > 0),
    policy_digest TEXT NOT NULL,
    context_digest TEXT NOT NULL,
    action TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    reserved_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    state TEXT NOT NULL CHECK(
        state IN (
            'PREPARED', 'DISPATCHING',
            'VALIDATED', 'UNCERTAIN'
        )
    ),
    artifact_id TEXT,
    result_id TEXT,
    row_digest TEXT NOT NULL,
    UNIQUE(deployment_id, request_nonce),
    UNIQUE(remediation_id, expected_sequence),
    CHECK(
        (state = 'VALIDATED'
            AND artifact_id IS NOT NULL
            AND result_id IS NOT NULL)
        OR
        (state != 'VALIDATED'
            AND artifact_id IS NULL
            AND result_id IS NULL)
    )
)
""".strip()


class JournalState(str, Enum):

    PREPARED = "PREPARED"
    DISPATCHING = "DISPATCHING"
    VALIDATED = "VALIDATED"
    UNCERTAIN = "UNCERTAIN"


@dataclass(frozen=True, slots=True)
class DurableOrchestrationEntry:

    intent: LaboratoryExecutionIntent
    state: JournalState
    reserved_at: datetime
    updated_at: datetime
    artifact_id: str | None
    result_id: str | None

    @property
    def request_id(self):
        return self.intent.request.request_id


class LaboratoryOrchestrationJournal:
    """Bounded, opt-in journal for a disposable EventStore.

    The caller must provision the laboratory database and ensure
    exclusive startup ownership before invoking restart recovery.

    The journal rejects replay within its database. It does not
    establish authenticity against a privileged database writer,
    database deletion, or restoration of an older database backup.
    """

    def __init__(
        self,
        store,
        *,
        laboratory_root,
        initialize=False,
    ):

        if type(store) is not EventStore:
            raise ValueError("Exact EventStore required.")

        if type(initialize) is not bool:
            raise ValueError("Invalid initialization flag.")

        root = Path(laboratory_root)
        path = Path(store.database_path)

        if not root.is_absolute() or not path.is_absolute():
            raise ValueError("Absolute laboratory paths required.")

        if root.resolve(strict=True) != root:
            raise PermissionError("Noncanonical laboratory root.")

        if path.resolve(strict=True) != path:
            raise PermissionError("Noncanonical database path.")

        if path.parent != root:
            raise PermissionError(
                "Database must belong to the laboratory root."
            )

        protected = Path(
            "/home/kali/VYURAX"
        ).resolve()

        if (
            path == protected
            or protected in path.parents
            or path.name == "vyurax-runtime.sqlite3"
        ):
            raise PermissionError(
                "Original runtime database is prohibited."
            )

        if not root.is_dir() or not path.is_file():
            raise ValueError("Existing laboratory store required.")

        information = path.stat()

        if information.st_nlink != 1:
            raise PermissionError("Aliased database prohibited.")

        self._store = store
        self._path = path
        self._identity = (
            information.st_dev,
            information.st_ino,
        )

        with self._transaction(check_schema=False) as connection:

            row = connection.execute(
                """
                SELECT type, sql FROM sqlite_master
                WHERE name = ?
                """,
                (JOURNAL_TABLE,),
            ).fetchone()

            if row is None:

                if not initialize:
                    raise PermissionError(
                        "Explicit journal initialization required."
                    )

                connection.execute(SCHEMA)

            elif initialize:
                raise PermissionError(
                    "Journal already initialized."
                )

            self._check_schema(connection)

    @contextmanager
    def _transaction(self, *, check_schema=True):

        path = Path(self._store.database_path)

        if (
            path != self._path
            or path.resolve(strict=True) != self._path
        ):
            raise PermissionError("EventStore path changed.")

        information = path.stat()

        if (
            information.st_dev,
            information.st_ino,
        ) != self._identity:

            raise PermissionError("Database identity changed.")

        if information.st_nlink != 1:
            raise PermissionError("Database alias detected.")

        connection = self._store._connect()

        try:

            databases = connection.execute(
                "PRAGMA database_list"
            ).fetchall()

            main = [
                row for row in databases
                if row[1] == "main"
            ]

            if (
                len(main) != 1
                or Path(main[0][2]).resolve() != self._path
            ):
                raise PermissionError("Database binding mismatch.")

            if connection.in_transaction:
                raise RuntimeError(
                    "Unexpected existing transaction."
                )

            connection.execute("PRAGMA synchronous = FULL")

            connection.execute("BEGIN IMMEDIATE")

            if connection.execute(
                "PRAGMA foreign_keys"
            ).fetchone()[0] != 1:

                raise RuntimeError("Foreign keys are disabled.")

            if check_schema:
                self._check_schema(connection)

            yield connection

            connection.commit()

        except BaseException:

            if connection.in_transaction:
                connection.rollback()

            raise

        finally:

            connection.close()

    @staticmethod
    def _check_schema(connection):

        row = connection.execute(
            """
            SELECT type, sql FROM sqlite_master
            WHERE name = ?
            """,
            (JOURNAL_TABLE,),
        ).fetchone()

        if (
            row is None
            or row["type"] != "table"
            or " ".join(row["sql"].split())
            != " ".join(SCHEMA.split())
        ):
            raise RuntimeError(
                "Orchestration journal schema mismatch."
            )

        if connection.execute(
            """
            SELECT 1 FROM sqlite_master
            WHERE type = 'trigger' AND tbl_name = ?
            """,
            (JOURNAL_TABLE,),
        ).fetchone() is not None:

            raise RuntimeError("Unexpected journal trigger.")

    @staticmethod
    def _decode(row):

        values = dict(row)

        checksum = values.pop("row_digest")

        if _hash(JOURNAL_DOMAIN, values) != checksum:
            raise RuntimeError("Journal row digest mismatch.")

        request = LaboratoryOrchestrationRequest(
            request_nonce=values["request_nonce"],
            deployment_id=values["deployment_id"],
            policy_digest=values["policy_digest"],
            remediation_id=values["remediation_id"],
            recovery_id=values["recovery_id"],
            actor_id=values["actor_id"],
            expected_state=RemediationState(
                values["expected_state"]
            ),
            expected_sequence=values["expected_sequence"],
            context_digest=values["context_digest"],
            action=OrchestrationAction(values["action"]),
            requested_at=datetime.fromisoformat(
                values["requested_at"]
            ),
            expires_at=datetime.fromisoformat(
                values["expires_at"]
            ),
        )

        intent = LaboratoryExecutionIntent(request)

        if (
            request.request_id != values["request_id"]
            or intent.intent_id != values["intent_id"]
        ):
            raise RuntimeError(
                "Journal request or intent identity mismatch."
            )

        state = JournalState(values["state"])

        reserved_at = datetime.fromisoformat(
            values["reserved_at"]
        )

        updated_at = datetime.fromisoformat(
            values["updated_at"]
        )

        _timestamp(reserved_at)
        _timestamp(updated_at)

        if not (
            request.requested_at
            <= reserved_at
            < request.expires_at
        ):
            raise RuntimeError("Invalid reservation chronology.")

        if updated_at < reserved_at:
            raise RuntimeError("Invalid journal chronology.")

        artifact_id = values["artifact_id"]
        result_id = values["result_id"]

        if state is JournalState.VALIDATED:

            result = LaboratoryOrchestrationResult(
                intent_id=intent.intent_id,
                request_id=request.request_id,
                remediation_id=request.remediation_id,
                action=request.action,
                outcome=OrchestrationOutcome.VALIDATED,
                artifact_id=artifact_id,
                assessed_at=reserved_at,
                mode=IsolationMode.SIMULATION,
            )

            if result.result_id != result_id:
                raise RuntimeError("Journal result mismatch.")

            if updated_at >= request.expires_at:
                raise RuntimeError("Expired validation result.")

        elif artifact_id is not None or result_id is not None:

            raise RuntimeError("Unexpected journal result.")

        return DurableOrchestrationEntry(
            intent=intent,
            state=state,
            reserved_at=reserved_at,
            updated_at=updated_at,
            artifact_id=artifact_id,
            result_id=result_id,
        )

    @classmethod
    def _read(cls, connection, request_id):

        _digest(request_id, "request_id")

        row = connection.execute(
            """
            SELECT * FROM laboratory_orchestration_journal
            WHERE request_id = ?
            """,
            (request_id,),
        ).fetchone()

        return None if row is None else cls._decode(row)

    def get(self, request_id):

        with self._transaction() as connection:

            return self._read(connection, request_id)

    def inventory(self):

        with self._transaction() as connection:

            rows = connection.execute(
                """
                SELECT * FROM laboratory_orchestration_journal
                ORDER BY request_id
                LIMIT ?
                """,
                (MAX_JOURNAL_RECORDS + 1,),
            ).fetchall()

            if len(rows) > MAX_JOURNAL_RECORDS:
                raise RuntimeError("Journal capacity exceeded.")

            return tuple(self._decode(row) for row in rows)

    @staticmethod
    def _reserve(connection, intent, assessment_time):

        request = intent.request

        count = connection.execute(
            """
            SELECT COUNT(*)
            FROM laboratory_orchestration_journal
            """
        ).fetchone()[0]

        if count >= MAX_JOURNAL_RECORDS:
            raise RuntimeError("Journal capacity exhausted.")

        values = {
            "request_id": request.request_id,
            "intent_id": intent.intent_id,
            "deployment_id": request.deployment_id,
            "remediation_id": request.remediation_id,
            "recovery_id": request.recovery_id,
            "request_nonce": request.request_nonce,
            "actor_id": request.actor_id,
            "expected_state": request.expected_state.value,
            "expected_sequence": request.expected_sequence,
            "policy_digest": request.policy_digest,
            "context_digest": request.context_digest,
            "action": request.action.value,
            "requested_at": _timestamp(request.requested_at),
            "expires_at": _timestamp(request.expires_at),
            "reserved_at": _timestamp(assessment_time),
            "updated_at": _timestamp(assessment_time),
            "state": JournalState.PREPARED.value,
            "artifact_id": None,
            "result_id": None,
        }

        values["row_digest"] = _hash(
            JOURNAL_DOMAIN, values
        )

        columns = ", ".join(values)
        placeholders = ", ".join("?" for _ in values)

        try:

            connection.execute(
                f"""
                INSERT INTO laboratory_orchestration_journal
                ({columns}) VALUES ({placeholders})
                """,
                tuple(values.values()),
            )

        except sqlite3.IntegrityError as error:

            raise PermissionError(
                "Durable orchestration reservation conflict."
            ) from error

    @classmethod
    def _transition(
        cls,
        connection,
        request_id,
        expected_state,
        target_state,
        assessment_time,
        result=None,
    ):

        allowed = {
            (
                JournalState.PREPARED,
                JournalState.DISPATCHING,
            ),
            (
                JournalState.PREPARED,
                JournalState.UNCERTAIN,
            ),
            (
                JournalState.DISPATCHING,
                JournalState.VALIDATED,
            ),
            (
                JournalState.DISPATCHING,
                JournalState.UNCERTAIN,
            ),
        }

        if (expected_state, target_state) not in allowed:
            raise PermissionError("Illegal journal transition.")

        current = cls._read(connection, request_id)

        if current is None or current.state is not expected_state:
            raise PermissionError("Stale journal state.")

        _timestamp(assessment_time)

        if assessment_time < current.updated_at:
            raise PermissionError("Journal clock regression.")

        row = connection.execute(
            """
            SELECT * FROM laboratory_orchestration_journal
            WHERE request_id = ?
            """,
            (request_id,),
        ).fetchone()

        values = dict(row)

        previous_digest = values.pop("row_digest")

        values["state"] = target_state.value
        values["updated_at"] = _timestamp(assessment_time)

        if target_state is JournalState.VALIDATED:

            request = current.intent.request

            if type(result) is not LaboratoryOrchestrationResult:
                raise ValueError("Exact validation result required.")

            if (
                result.request_id != request_id
                or result.intent_id != current.intent.intent_id
                or result.remediation_id != request.remediation_id
                or result.action is not request.action
                or result.outcome is not OrchestrationOutcome.VALIDATED
                or result.mode is not IsolationMode.SIMULATION
                or result.assessed_at != current.reserved_at
                or assessment_time >= request.expires_at
            ):
                raise PermissionError(
                    "Validation result binding mismatch."
                )

            values["artifact_id"] = result.artifact_id
            values["result_id"] = result.result_id

        elif result is not None:

            raise PermissionError("Unexpected validation result.")

        digest = _hash(JOURNAL_DOMAIN, values)

        updated = connection.execute(
            """
            UPDATE laboratory_orchestration_journal
            SET state = ?, updated_at = ?,
                artifact_id = ?, result_id = ?, row_digest = ?
            WHERE request_id = ?
              AND state = ?
              AND row_digest = ?
            """,
            (
                values["state"],
                values["updated_at"],
                values["artifact_id"],
                values["result_id"],
                digest,
                request_id,
                expected_state.value,
                previous_digest,
            ),
        )

        if updated.rowcount != 1:
            raise RuntimeError("Journal transition conflict.")

        return cls._read(connection, request_id)

    def execute(
        self,
        intent,
        request,
        policy,
        record,
        context,
        payload,
        *,
        lifecycle_sequence,
        assessment_time,
    ):

        common = {
            "lifecycle_sequence": lifecycle_sequence,
            "assessment_time": assessment_time,
        }

        # Persist reservation before dispatch. The original ASLFR
        # baseline and ACRR claims are verified within this transaction.

        with self._transaction() as connection:

            validated = validate_durable_orchestration_intent(
                self._store,
                connection,
                intent,
                request,
                policy,
                record,
                context,
                **common,
            )

            payload = _validate_dispatch_input(
                validated.request.action,
                payload,
                validated.request.deployment_id,
            )

            self._reserve(
                connection,
                validated,
                assessment_time,
            )

        request_id = validated.request.request_id

        try:

            with self._transaction() as connection:

                validate_durable_orchestration_intent(
                    self._store,
                    connection,
                    validated,
                    request,
                    policy,
                    record,
                    context,
                    **common,
                )

                self._transition(
                    connection,
                    request_id,
                    JournalState.PREPARED,
                    JournalState.DISPATCHING,
                    assessment_time,
                )

            # A committed dispatch reservation exists even if the
            # process terminates before the next transaction.

            with self._transaction() as connection:

                current = self._read(connection, request_id)

                if (
                    current is None
                    or current.state is not JournalState.DISPATCHING
                ):
                    raise PermissionError(
                        "Dispatch reservation unavailable."
                    )

                engine = LaboratoryOrchestrationEngine()

                result = engine.execute(
                    self._store,
                    connection,
                    validated,
                    request,
                    policy,
                    record,
                    context,
                    payload,
                    **common,
                )

                self._transition(
                    connection,
                    request_id,
                    JournalState.DISPATCHING,
                    JournalState.VALIDATED,
                    assessment_time,
                    result,
                )

            return result

        except BaseException:

            # If persistence fails here, the committed PREPARED or
            # DISPATCHING entry still prohibits replay after restart.

            with self._transaction() as connection:

                current = self._read(connection, request_id)

                if (
                    current is not None
                    and current.state in (
                        JournalState.PREPARED,
                        JournalState.DISPATCHING,
                    )
                ):

                    self._transition(
                        connection,
                        request_id,
                        current.state,
                        JournalState.UNCERTAIN,
                        assessment_time,
                    )

            raise

    def recover_interrupted(self, *, assessment_time):
        """Conservatively classify interrupted laboratory validation.

        Must be called under externally established exclusive
        startup ownership. No automatic dispatch is permitted.
        No actual remediation lifecycle mutation is performed.
        """

        _timestamp(assessment_time)

        with self._transaction() as connection:

            rows = connection.execute(
                """
                SELECT * FROM laboratory_orchestration_journal
                ORDER BY request_id
                LIMIT ?
                """,
                (MAX_JOURNAL_RECORDS + 1,),
            ).fetchall()

            if len(rows) > MAX_JOURNAL_RECORDS:
                raise RuntimeError("Journal capacity exceeded.")

            entries = tuple(
                self._decode(row) for row in rows
            )

            changed = []

            for current in entries:

                if current.state not in (
                    JournalState.PREPARED,
                    JournalState.DISPATCHING,
                ):
                    continue

                changed.append(self._transition(
                    connection,
                    current.request_id,
                    current.state,
                    JournalState.UNCERTAIN,
                    assessment_time,
                ))

            return tuple(changed)


def authorize_operational_journal_result(entry):

    if type(entry) is not DurableOrchestrationEntry:
        raise ValueError("Exact journal entry required.")

    raise PermissionError(
        "Laboratory journal entries cannot authorize "
        "operational remediation or trust restoration."
    )
