"""Bounded, read-only historical ACRR monitoring.

This module does not create or migrate databases, execute
remediation, authenticate evidence, consume approvals, release
ownership, recover interrupted requests, or restore trust.

A structurally valid historical record is not an authorization.

The supplied EventStore must already be initialized by its
authorized owner. Monitoring opens a separate read-only connection.
"""

import sqlite3

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from backend.app.core.approval_transactions import read_approval

from backend.app.core.event_store import EventStore

from backend.app.core.operation_ownership import (
    require_operation_claims,
)

from backend.app.core.orchestration_journal import (
    LaboratoryOrchestrationJournal,
    MAX_JOURNAL_RECORDS,
)

from backend.app.models.acrr_models import (
    RemediationState,
    is_terminal_remediation_state,
)


MAX_MONITORING_RECORDS = 1024
MAX_MONITORING_HISTORY = 16384
MAX_MONITORING_EVIDENCE = 8192
MAX_MONITORING_APPROVALS = 4096

LABORATORY_TABLE = "laboratory_orchestration_journal"


class MonitoringIntegrityError(RuntimeError):
    """A monitoring source cannot be safely represented."""


def _utc_now():

    return datetime.now(timezone.utc)


def _iso(value):

    return None if value is None else value.isoformat()


def _available(data):

    return {
        "status": "available",
        "data": data,
        "error": None,
    }


def _unavailable(code):

    return {
        "status": "unavailable",
        "data": None,
        "error": code,
    }


def _invalid(code):

    return {
        "status": "invalid",
        "data": None,
        "error": code,
    }


def _identity(path):

    info = path.stat()

    return info.st_dev, info.st_ino


def _table_type(connection, name):

    row = connection.execute(
        """
        SELECT type
        FROM sqlite_master
        WHERE name = ?
        """,
        (name,),
    ).fetchone()

    return None if row is None else row["type"]


def _bounded_count(connection, table, maximum):

    allowed = {
        "remediation_journal",
        "remediation_state_history",
        "remediation_verification_evidence",
        "remediation_approvals",
        "component_operation_claims",
        LABORATORY_TABLE,
    }

    if table not in allowed:

        raise ValueError("Unsupported monitoring table.")

    if _table_type(connection, table) != "table":

        raise MonitoringIntegrityError(
            "Required monitoring table unavailable."
        )

    count = connection.execute(
        f"SELECT COUNT(*) FROM {table}"
    ).fetchone()[0]

    if count > maximum:

        raise MonitoringIntegrityError(
            "Monitoring source exceeds configured capacity."
        )

    return count


def _record_metadata(record, history):

    return {
        "remediation_id": record.remediation_id,
        "recovery_id": record.recovery_id,
        "component_id": record.component_id,
        "active_component_id": record.active_component_id,
        "formation": record.formation,
        "layer_id": record.layer_id,
        "function": record.function,
        "state": record.state.value,
        "component_generation": record.component_generation,
        "active_component_generation": (
            record.active_component_generation
        ),
        "strategy_generation": record.strategy_generation,
        "policy_version": record.policy_version,
        "created_at": _iso(record.created_at),
        "updated_at": _iso(record.updated_at),
        "completed_at": _iso(record.completed_at),
        "terminal": is_terminal_remediation_state(record.state),
        "lifecycle_sequence": len(history),
        "history": [
            {
                "transition_sequence": item[
                    "transition_sequence"
                ],
                "previous_state": item["previous_state"],
                "new_state": item["new_state"],
                "created_at": item["created_at"],
            }
            for item in history
        ],
    }


def _evidence_metadata(evidence, collected_at):

    return {
        "verification_id": evidence.verification_id,
        "verification_run_id": evidence.verification_run_id,
        "remediation_id": evidence.remediation_id,
        "verification_type": evidence.verification_type.value,
        "result": evidence.result.value,
        "verified_at": _iso(evidence.verified_at),
        "expires_at": _iso(evidence.expires_at),
        "expired_at_collection": (
            collected_at >= evidence.expires_at
        ),
        "authentication_established": False,
        "authorization_established": False,
    }


def _approval_metadata(approval, collected_at):

    if approval.revoked_at is not None:

        disposition = "REVOKED"

    elif approval.consumed_at is not None:

        disposition = "CONSUMED"

    elif collected_at < approval.approved_at:

        disposition = "NOT_YET_EFFECTIVE"

    elif collected_at >= approval.expires_at:

        disposition = "EXPIRED"

    else:

        disposition = "RECORDED"

    return {
        "approval_id": approval.approval_id,
        "remediation_id": approval.remediation_id,
        "verification_run_id": approval.verification_run_id,
        "decision": approval.decision.value,
        "disposition": disposition,
        "approved_at": _iso(approval.approved_at),
        "expires_at": _iso(approval.expires_at),
        "consumed_at": _iso(approval.consumed_at),
        "revoked_at": _iso(approval.revoked_at),
        "authentication_established": False,
        "authorization_established": False,
    }


class ACRRMonitoringReader:

    def __init__(self, store, *, laboratory_root=None):

        if type(store) is not EventStore:

            raise ValueError("Exact EventStore required.")

        supplied = Path(store.database_path)

        if not supplied.is_absolute():

            raise ValueError("Absolute database path required.")

        if supplied.is_symlink():

            raise PermissionError("Database symlink denied.")

        if not supplied.is_file():

            raise FileNotFoundError(
                "Monitoring database unavailable."
            )

        if supplied.resolve(strict=True) != supplied:

            raise PermissionError(
                "Noncanonical database path denied."
            )

        self._store = store
        self._path = supplied
        self._identity = _identity(supplied)

        self._laboratory_root = None
        self._laboratory_root_identity = None

        if laboratory_root is not None:

            root = Path(laboratory_root)

            if not root.is_absolute():

                raise ValueError(
                    "Absolute laboratory root required."
                )

            if (
                root.is_symlink()
                or not root.is_dir()
                or root.resolve(strict=True) != root
            ):

                raise PermissionError(
                    "Canonical laboratory root required."
                )

            self._laboratory_root = root
            self._laboratory_root_identity = _identity(root)

            self._check_laboratory_identity()

    def _check_identity(self):

        if (
            Path(self._store.database_path) != self._path
            or self._path.is_symlink()
            or not self._path.is_file()
            or self._path.resolve(strict=True) != self._path
            or _identity(self._path) != self._identity
        ):

            raise PermissionError(
                "Monitoring database identity changed."
            )

    def _check_laboratory_identity(self):

        root = self._laboratory_root

        if root is None:

            raise PermissionError(
                "Laboratory monitoring is not configured."
            )

        self._check_identity()

        protected = Path("/home/kali/VYURAX").resolve()

        if (
            root.is_symlink()
            or not root.is_dir()
            or root.resolve(strict=True) != root
            or _identity(root) != self._laboratory_root_identity
            or self._path.parent != root
            or self._path == protected
            or protected in self._path.parents
            or self._path.name == "vyurax-runtime.sqlite3"
            or self._path.stat().st_nlink != 1
        ):

            raise PermissionError(
                "Laboratory monitoring identity rejected."
            )

    def _laboratory_source(self, connection):

        if self._laboratory_root is None:

            return _unavailable(
                "LABORATORY_JOURNAL_NOT_CONFIGURED"
            )

        try:

            self._check_laboratory_identity()

            if _table_type(
                connection,
                LABORATORY_TABLE,
            ) is None:

                return _unavailable(
                    "LABORATORY_JOURNAL_NOT_CONFIGURED"
                )

            result = self._capture(
                lambda: self._collect_orchestration(connection)
            )

            self._check_laboratory_identity()

            return result

        except (OSError, ValueError, RuntimeError):

            return _unavailable(
                "LABORATORY_IDENTITY_UNAVAILABLE"
            )

    @contextmanager
    def _transaction(self):

        self._check_identity()

        connection = sqlite3.connect(
            self._path.as_uri() + "?mode=ro",
            uri=True,
            isolation_level=None,
            timeout=5,
        )

        connection.row_factory = sqlite3.Row

        try:

            connection.execute("PRAGMA query_only = ON")
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA trusted_schema = OFF")

            if connection.execute(
                "PRAGMA query_only"
            ).fetchone()[0] != 1:

                raise MonitoringIntegrityError(
                    "Read-only monitoring guard unavailable."
                )

            connection.execute("BEGIN")

            main = [
                row
                for row in connection.execute(
                    "PRAGMA database_list"
                )
                if row[1] == "main"
            ]

            if (
                len(main) != 1
                or Path(main[0][2]).resolve() != self._path
            ):

                raise PermissionError(
                    "Monitoring database binding mismatch."
                )

            self._check_identity()

            yield connection

            self._check_identity()

        finally:

            if connection.in_transaction:

                connection.rollback()

            connection.close()

    @staticmethod
    def _capture(collector):

        try:

            return _available(collector())

        except (
            sqlite3.Error,
            RuntimeError,
            ValueError,
            TypeError,
            KeyError,
            OverflowError,
            PermissionError,
        ):

            # Never return raw SQL errors, database paths,
            # exception text, credentials or evidence payloads.

            return _invalid("SOURCE_VALIDATION_FAILED")

    def _collect_remediations(self, connection):

        expected = _bounded_count(
            connection,
            "remediation_journal",
            MAX_MONITORING_RECORDS,
        )

        expected_history = _bounded_count(
            connection,
            "remediation_state_history",
            MAX_MONITORING_HISTORY,
        )

        identities = connection.execute(
            """
            SELECT remediation_id
            FROM remediation_journal
            ORDER BY remediation_id
            """
        ).fetchall()

        records = []

        for item in identities:

            record, history = (
                self._store._read_validated_remediation(
                    connection,
                    item["remediation_id"],
                )
            )

            if record is None:

                raise MonitoringIntegrityError(
                    "Missing remediation record."
                )

            records.append(
                _record_metadata(record, history)
            )

        if (
            len(records) != expected
            or sum(
                len(record["history"])
                for record in records
            ) != expected_history
        ):

            raise MonitoringIntegrityError(
                "Remediation inventory mismatch."
            )

        counts = {
            state.value: 0
            for state in RemediationState
        }

        counts.update(Counter(
            record["state"]
            for record in records
        ))

        return {
            "total": len(records),
            "unresolved": sum(
                not record["terminal"]
                for record in records
            ),
            "state_counts": counts,
            "records": records,
        }

    def _collect_evidence(self, connection, collected_at):

        _bounded_count(
            connection,
            "remediation_state_history",
            MAX_MONITORING_HISTORY,
        )

        expected = _bounded_count(
            connection,
            "remediation_verification_evidence",
            MAX_MONITORING_EVIDENCE,
        )

        parents = connection.execute(
            """
            SELECT DISTINCT remediation_id
            FROM remediation_verification_evidence
            ORDER BY remediation_id
            """
        ).fetchall()

        evidence = []

        for parent in parents:

            records = (
                self._store._read_validated_verification_evidence(
                    connection,
                    parent["remediation_id"],
                )
            )

            evidence.extend(
                _evidence_metadata(
                    record,
                    collected_at,
                )
                for record in records
            )

        if len(evidence) != expected:

            raise MonitoringIntegrityError(
                "Verification inventory mismatch."
            )

        return {
            "total": len(evidence),
            "outcome_counts": dict(Counter(
                item["result"]
                for item in evidence
            )),
            "records": evidence,
            "classification": "HISTORICAL_METADATA",
        }

    def _collect_approvals(self, connection, collected_at):

        _bounded_count(
            connection,
            "remediation_state_history",
            MAX_MONITORING_HISTORY,
        )

        expected = _bounded_count(
            connection,
            "remediation_approvals",
            MAX_MONITORING_APPROVALS,
        )

        identities = connection.execute(
            """
            SELECT approval_id
            FROM remediation_approvals
            ORDER BY approval_id
            """
        ).fetchall()

        approvals = []

        for item in identities:

            approval = read_approval(
                self._store,
                connection,
                item["approval_id"],
            )

            if approval is None:

                raise MonitoringIntegrityError(
                    "Missing approval record."
                )

            approvals.append(
                _approval_metadata(
                    approval,
                    collected_at,
                )
            )

        if len(approvals) != expected:

            raise MonitoringIntegrityError(
                "Approval inventory mismatch."
            )

        return {
            "total": len(approvals),
            "disposition_counts": dict(Counter(
                item["disposition"]
                for item in approvals
            )),
            "records": approvals,
            "classification": "HISTORICAL_METADATA",
        }

    def _collect_ownership(self, connection):

        _bounded_count(
            connection,
            "remediation_state_history",
            MAX_MONITORING_HISTORY,
        )

        _bounded_count(
            connection,
            "component_operation_claims",
            MAX_MONITORING_RECORDS * 4,
        )

        _bounded_count(
            connection,
            "remediation_journal",
            MAX_MONITORING_RECORDS,
        )

        rows = connection.execute(
            """
            SELECT remediation_id
            FROM remediation_journal
            ORDER BY remediation_id
            """
        ).fetchall()

        unresolved = []

        expected_claims = set()

        for row in rows:

            record, _ = (
                self._store._read_validated_remediation(
                    connection,
                    row["remediation_id"],
                )
            )

            if record is None:

                raise MonitoringIntegrityError(
                    "Missing ownership parent."
                )

            if is_terminal_remediation_state(record.state):

                continue

            require_operation_claims(
                connection,
                "ACRR",
                record.remediation_id,
            )

            expected_claims.add((
                record.component_id,
                record.remediation_id,
            ))

            unresolved.append({
                "remediation_id": record.remediation_id,
                "component_id": record.component_id,
                "state": record.state.value,
                "claim_validation": "STRUCTURALLY_VALID",
            })

        actual_claims = set()

        claims = connection.execute(
            """
            SELECT component_id, operation_type,
                   recovery_id, remediation_id, claimed_at
            FROM component_operation_claims
            WHERE operation_type = 'ACRR'
               OR remediation_id IS NOT NULL
            """
        ).fetchall()

        for claim in claims:

            if (
                claim["operation_type"] != "ACRR"
                or claim["recovery_id"] is not None
                or not claim["remediation_id"]
            ):

                raise MonitoringIntegrityError(
                    "Invalid ACRR ownership binding."
                )

            timestamp = datetime.fromisoformat(
                claim["claimed_at"]
            )

            if (
                timestamp.tzinfo is None
                or timestamp.utcoffset()
                != timezone.utc.utcoffset(timestamp)
            ):

                raise MonitoringIntegrityError(
                    "Invalid ownership timestamp."
                )

            participant = connection.execute(
                """
                SELECT component_id
                FROM security_components
                WHERE component_id = ?
                """,
                (claim["component_id"],),
            ).fetchone()

            if participant is None:

                raise MonitoringIntegrityError(
                    "Missing ownership participant."
                )

            identity = (
                claim["component_id"],
                claim["remediation_id"],
            )

            if identity in actual_claims:

                raise MonitoringIntegrityError(
                    "Duplicate ACRR ownership identity."
                )

            actual_claims.add(identity)

        if actual_claims != expected_claims:

            raise MonitoringIntegrityError(
                "ACRR ownership inventory mismatch."
            )

        return {
            "unresolved_remediations": len(unresolved),
            "records": unresolved,
            "classification": "HISTORICAL_OWNERSHIP",
        }

    def _collect_orchestration(self, connection):

        _bounded_count(
            connection,
            "remediation_state_history",
            MAX_MONITORING_HISTORY,
        )

        expected = _bounded_count(
            connection,
            LABORATORY_TABLE,
            MAX_JOURNAL_RECORDS,
        )

        LaboratoryOrchestrationJournal._check_schema(
            connection
        )

        records = []

        for row in connection.execute(
            """
            SELECT *
            FROM laboratory_orchestration_journal
            ORDER BY request_id
            """
        ):

            entry = (
                LaboratoryOrchestrationJournal._decode(
                    row
                )
            )

            request = entry.intent.request

            parent, history = (
                self._store._read_validated_remediation(
                    connection,
                    request.remediation_id,
                )
            )

            if (
                parent is None
                or parent.recovery_id != request.recovery_id
                or not (
                    1 <= request.expected_sequence
                    <= len(history)
                )
            ):

                raise MonitoringIntegrityError(
                    "Invalid historical orchestration parent."
                )

            interval = history[
                request.expected_sequence - 1
            ]

            if interval["new_state"] != (
                request.expected_state.value
            ):

                raise MonitoringIntegrityError(
                    "Historical orchestration state mismatch."
                )

            if request.requested_at < datetime.fromisoformat(
                interval["created_at"]
            ):

                raise MonitoringIntegrityError(
                    "Orchestration request predates its interval."
                )

            recovery = connection.execute(
                """
                SELECT recovery_id, state
                FROM recovery_journal
                WHERE recovery_id = ?
                """,
                (parent.recovery_id,),
            ).fetchone()

            if (
                recovery is None
                or recovery["state"] != "COMPLETED"
            ):

                raise MonitoringIntegrityError(
                    "Invalid historical recovery parent."
                )

            records.append({
                "request_id": entry.request_id,
                "remediation_id": request.remediation_id,
                "action": request.action.value,
                "expected_state": request.expected_state.value,
                "expected_sequence": request.expected_sequence,
                "state": entry.state.value,
                "reserved_at": _iso(entry.reserved_at),
                "updated_at": _iso(entry.updated_at),
                "mode": "SIMULATION",
                "authorization_established": False,
            })

        if len(records) != expected:

            raise MonitoringIntegrityError(
                "Orchestration inventory mismatch."
            )

        return {
            "total": len(records),
            "state_counts": dict(Counter(
                item["state"]
                for item in records
            )),
            "records": records,
            "classification": "CONTROLLED_LABORATORY",
        }

    def snapshot(self):

        collected_at = _utc_now()

        snapshot = {
            "collected_at": _iso(collected_at),
            "read_only": True,
            "classification": "HISTORICAL_MONITORING",
            "operational_authorization": False,
            "evidence_authentication_performed": False,
            "approval_authentication_performed": False,
            "sources": {},
        }

        sources = snapshot["sources"]

        try:

            with self._transaction() as connection:

                # Every collector observes the same SQLite
                # read transaction, not independent snapshots.

                sources["remediations"] = self._capture(
                    lambda: self._collect_remediations(
                        connection
                    )
                )

                sources["verification_evidence"] = self._capture(
                    lambda: self._collect_evidence(
                        connection,
                        collected_at,
                    )
                )

                sources["approvals"] = self._capture(
                    lambda: self._collect_approvals(
                        connection,
                        collected_at,
                    )
                )

                sources["ownership"] = self._capture(
                    lambda: self._collect_ownership(
                        connection
                    )
                )

                sources["orchestration"] = (
                    self._laboratory_source(connection)
                )

        except (
            sqlite3.Error,
            OSError,
            RuntimeError,
            PermissionError,
            ValueError,
        ):

            # Discard every partial result when the database
            # transaction or identity itself cannot be trusted.

            snapshot["sources"] = {
                name: _unavailable(
                    "DATABASE_SNAPSHOT_UNAVAILABLE"
                )
                for name in (
                    "remediations",
                    "verification_evidence",
                    "approvals",
                    "ownership",
                    "orchestration",
                )
            }

        snapshot["available_sources"] = sum(
            source["status"] == "available"
            for source in snapshot["sources"].values()
        )

        snapshot["total_sources"] = len(
            snapshot["sources"]
        )

        return snapshot
