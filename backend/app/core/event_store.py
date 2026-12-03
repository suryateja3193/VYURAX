import hmac
import json
import sqlite3
import ipaddress
import uuid
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from backend.app.core.acrr_schema import (
    CURRENT_SCHEMA_VERSION,
    read_supported_schema_version,
    validate_version_one_schema,
    migrate_version_zero_to_one,
)
from backend.app.core.component_manager import SecurityComponent


class EventStore:
    """
    SQLite-backed durable storage for VYURAX security events.

    Provides:
    - Persistent outgoing event outbox.
    - Persistent incoming event inbox.
    - Durable recovery journal for ASLFR transitions.
    - Persistent security component state.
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

    @staticmethod
    def _audit_unresolved_recovery_ownership(
        connection: sqlite3.Connection,
    ) -> None:
        """Reject conflicting unresolved ASLFR ownership."""

        # Audit existing unresolved recovery records.
        # Triggers protect new writes but do not retroactively
        # validate records already present in an older database.
        unresolved_records = connection.execute("""
            SELECT
                recovery_id,
                active_component_id,
                standby_component_id
            FROM recovery_journal
            WHERE state IN (
                'PREPARED',
                'REQUIRES_RECONCILIATION'
            )
            ORDER BY recovery_id
        """).fetchall()

        claimed_components = {}

        for record in unresolved_records:
            recovery_id = record["recovery_id"]

            for component_id in (
                record["active_component_id"],
                record["standby_component_id"],
            ):
                existing_owner = claimed_components.get(component_id)

                if (
                    existing_owner is not None
                    and existing_owner != recovery_id
                ):
                    raise RuntimeError(
                        "Conflicting unresolved ASLFR recovery "
                        f"ownership detected for component "
                        f"{component_id!r}: recovery "
                        f"{existing_owner!r} and {recovery_id!r}."
                    )

                claimed_components[component_id] = recovery_id

    @staticmethod
    def _validate_legacy_protection_objects(
        connection: sqlite3.Connection,
    ) -> None:
        """Reject missing legacy protection triggers and indexes."""

        required_objects = {
            (
                "trigger",
                "trg_recovery_ownership_insert",
                "recovery_journal",
            ),
            (
                "trigger",
                "trg_recovery_ownership_update",
                "recovery_journal",
            ),
            (
                "trigger",
                "trg_firewall_audit_no_update",
                "firewall_action_audit",
            ),
            (
                "trigger",
                "trg_firewall_audit_no_delete",
                "firewall_action_audit",
            ),
            (
                "trigger",
                "trg_firewall_unique_active_removal",
                "firewall_action_audit",
            ),
            (
                "index",
                "idx_security_components_formation_layer",
                "security_components",
            ),
            (
                "index",
                "idx_firewall_audit_action",
                "firewall_action_audit",
            ),
            (
                "index",
                "idx_firewall_audit_state",
                "firewall_action_audit",
            ),
            (
                "index",
                "idx_suricata_processed_event",
                "suricata_processed_records",
            ),
            (
                "index",
                "idx_event_outbox_pending",
                "event_outbox",
            ),
        }

        existing_objects = {
            tuple(row)
            for row in connection.execute("""
                SELECT type, name, tbl_name
                FROM sqlite_master
                WHERE type IN ('trigger', 'index')
            """).fetchall()
        }

        missing_objects = required_objects - existing_objects

        if missing_objects:
            raise RuntimeError(
                "Required legacy protection objects are missing: "
                f"{sorted(missing_objects)}."
            )


    def _initialize_database(self) -> None:
        """Create durable event, recovery, component, and audit storage tables."""

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                # Reject unsupported database schema versions
                # before performing schema modifications.
                schema_version = read_supported_schema_version(
                    connection
                )

                if schema_version == CURRENT_SCHEMA_VERSION:
                    validate_version_one_schema(connection)

                    self._validate_legacy_protection_objects(
                        connection
                    )

                    self._audit_unresolved_recovery_ownership(
                        connection
                    )

                    connection.commit()
                    return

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

                # Prevent overlapping component ownership across
                # unresolved ASLFR recovery operations.
                connection.execute("""
                    CREATE TRIGGER IF NOT EXISTS
                    trg_recovery_ownership_insert
                    BEFORE INSERT ON recovery_journal
                    WHEN NEW.state IN (
                        'PREPARED',
                        'REQUIRES_RECONCILIATION'
                    )
                    AND EXISTS (
                        SELECT 1
                        FROM recovery_journal
                        WHERE state IN (
                            'PREPARED',
                            'REQUIRES_RECONCILIATION'
                        )
                        AND (
                            active_component_id IN (
                                NEW.active_component_id,
                                NEW.standby_component_id
                            )
                            OR
                            standby_component_id IN (
                                NEW.active_component_id,
                                NEW.standby_component_id
                            )
                        )
                    )
                    BEGIN
                        SELECT RAISE(
                            ABORT,
                            'Component already claimed by unresolved recovery'
                        );
                    END
                """)

                connection.execute("""
                    CREATE TRIGGER IF NOT EXISTS
                    trg_recovery_ownership_update
                    BEFORE UPDATE OF
                        active_component_id,
                        standby_component_id,
                        state
                    ON recovery_journal
                    WHEN NEW.state IN (
                        'PREPARED',
                        'REQUIRES_RECONCILIATION'
                    )
                    AND EXISTS (
                        SELECT 1
                        FROM recovery_journal
                        WHERE recovery_id != NEW.recovery_id
                        AND state IN (
                            'PREPARED',
                            'REQUIRES_RECONCILIATION'
                        )
                        AND (
                            active_component_id IN (
                                NEW.active_component_id,
                                NEW.standby_component_id
                            )
                            OR
                            standby_component_id IN (
                                NEW.active_component_id,
                                NEW.standby_component_id
                            )
                        )
                    )
                    BEGIN
                        SELECT RAISE(
                            ABORT,
                            'Component already claimed by unresolved recovery'
                        );
                    END
                """)

                self._audit_unresolved_recovery_ownership(
                    connection
                )

                # Durable component state for ASLFR recovery.
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS security_components (
                        component_id TEXT PRIMARY KEY,
                        layer_id INTEGER NOT NULL
                            CHECK(layer_id BETWEEN 1 AND 8),
                        formation TEXT NOT NULL
                            CHECK(formation IN ('primary', 'secondary')),
                        function TEXT NOT NULL
                            CHECK(length(trim(function)) > 0),
                        role TEXT NOT NULL
                            CHECK(role IN ('active', 'standby')),
                        status TEXT NOT NULL
                            CHECK(status IN (
                                'healthy',
                                'degraded',
                                'unavailable',
                                'suspected_compromise',
                                'compromised',
                                'fenced'
                            )),
                        standby_for TEXT,
                        config_verified INTEGER NOT NULL
                            CHECK(config_verified IN (0, 1)),
                        updated_at TEXT NOT NULL,
                        CHECK(
                            (role = 'active' AND standby_for IS NULL)
                            OR
                            (role = 'standby' AND standby_for IS NOT NULL)
                        )
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_security_components_formation_layer
                    ON security_components(formation, layer_id)
                """)

                # Remove old append-only triggers before a possible table rebuild.
                connection.execute("""
                    DROP TRIGGER IF EXISTS trg_firewall_audit_no_update
                """)

                connection.execute("""
                    DROP TRIGGER IF EXISTS trg_firewall_audit_no_delete
                """)

                # Inspect the existing audit table schema.
                audit_table = connection.execute("""
                    SELECT sql
                    FROM sqlite_master
                    WHERE type = 'table'
                    AND name = 'firewall_action_audit'
                """).fetchone()

                if audit_table is None:
                    connection.execute("""
                        CREATE TABLE firewall_action_audit (
                            audit_id TEXT PRIMARY KEY,
                            action_id TEXT NOT NULL,
                            state TEXT NOT NULL CHECK(state IN (
                                'PROPOSED', 'DENIED', 'APPROVED',
                                'REJECTED', 'APPLIED', 'FAILED',
                                'ROLLED_BACK'
                            )),
                            action TEXT NOT NULL CHECK(action IN (
                                'BLOCK_HOST', 'REMOVE_BLOCK'
                            )),
                            target_ip TEXT NOT NULL,
                            formation TEXT NOT NULL CHECK(
                                formation IN ('primary', 'secondary')
                            ),
                            component_id TEXT NOT NULL,
                            layer_id INTEGER NOT NULL CHECK(layer_id = 1),
                            policy_id TEXT NOT NULL,
                            operator_id TEXT,
                            details TEXT,
                            created_at TEXT NOT NULL,
                            CHECK(
                                state NOT IN ('APPROVED', 'REJECTED')
                                OR (
                                    operator_id IS NOT NULL
                                    AND length(trim(operator_id)) > 0
                                )
                            )
                        )
                    """)

                elif "'DENIED'" not in audit_table["sql"]:
                    # Migrate the existing table transactionally.
                    connection.execute("""
                        ALTER TABLE firewall_action_audit
                        RENAME TO firewall_action_audit_legacy
                    """)

                    connection.execute("""
                        CREATE TABLE firewall_action_audit (
                            audit_id TEXT PRIMARY KEY,
                            action_id TEXT NOT NULL,
                            state TEXT NOT NULL CHECK(state IN (
                                'PROPOSED', 'DENIED', 'APPROVED',
                                'REJECTED', 'APPLIED', 'FAILED',
                                'ROLLED_BACK'
                            )),
                            action TEXT NOT NULL CHECK(action IN (
                                'BLOCK_HOST', 'REMOVE_BLOCK'
                            )),
                            target_ip TEXT NOT NULL,
                            formation TEXT NOT NULL CHECK(
                                formation IN ('primary', 'secondary')
                            ),
                            component_id TEXT NOT NULL,
                            layer_id INTEGER NOT NULL CHECK(layer_id = 1),
                            policy_id TEXT NOT NULL,
                            operator_id TEXT,
                            details TEXT,
                            created_at TEXT NOT NULL,
                            CHECK(
                                state NOT IN ('APPROVED', 'REJECTED')
                                OR (
                                    operator_id IS NOT NULL
                                    AND length(trim(operator_id)) > 0
                                )
                            )
                        )
                    """)

                    connection.execute("""
                        INSERT INTO firewall_action_audit (
                            audit_id,
                            action_id,
                            state,
                            action,
                            target_ip,
                            formation,
                            component_id,
                            layer_id,
                            policy_id,
                            operator_id,
                            details,
                            created_at
                        )
                        SELECT
                            audit_id,
                            action_id,
                            state,
                            action,
                            target_ip,
                            formation,
                            component_id,
                            layer_id,
                            policy_id,
                            operator_id,
                            details,
                            created_at
                        FROM firewall_action_audit_legacy
                    """)

                    connection.execute("""
                        DROP TABLE firewall_action_audit_legacy
                    """)

                # Recreate indexes after migration.
                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_firewall_audit_action
                    ON firewall_action_audit(
                        action_id, created_at, audit_id
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_firewall_audit_state
                    ON firewall_action_audit(state, created_at)
                """)

                # Restore append-only protection.
                connection.execute("""
                    CREATE TRIGGER trg_firewall_audit_no_update
                    BEFORE UPDATE ON firewall_action_audit
                    BEGIN
                        SELECT RAISE(
                            ABORT,
                            'Firewall audit records are append-only'
                        );
                    END
                """)

                connection.execute("""
                    CREATE TRIGGER trg_firewall_audit_no_delete
                    BEFORE DELETE ON firewall_action_audit
                    BEGIN
                        SELECT RAISE(
                            ABORT,
                            'Firewall audit records are append-only'
                        );
                    END
                """)


                # Recreate the trigger so existing databases receive
                # the latest source_action_id validation.
                connection.execute("""
                    DROP TRIGGER IF EXISTS
                    trg_firewall_unique_active_removal
                """)

                connection.execute("""
                    CREATE TRIGGER trg_firewall_unique_active_removal
                    BEFORE INSERT ON firewall_action_audit
                    WHEN NEW.action = 'REMOVE_BLOCK'
                    AND NEW.state = 'PROPOSED'
                    AND (
                        CASE
                            WHEN json_valid(NEW.details)
                            THEN json_type(
                                NEW.details, '$.source_action_id'
                            )
                            ELSE NULL
                        END IS NOT 'text'
                        OR length(trim(
			    CASE
			        WHEN json_valid(NEW.details)
			        THEN json_extract(
			            NEW.details, '$.source_action_id'
			        )
			        ELSE ''
			    END,
			    char(9) || char(10) || char(11) ||
			    char(12) || char(13) || ' '
			)) = 0
                        OR EXISTS (
                            SELECT 1
                            FROM firewall_action_audit existing
                            WHERE existing.action = 'REMOVE_BLOCK'
                            AND existing.rowid = (
                                SELECT MAX(latest.rowid)
                                FROM firewall_action_audit latest
                                WHERE latest.action_id = existing.action_id
                            )
                            AND existing.state IN (
                                'PROPOSED', 'APPROVED', 'APPLIED'
                            )
                            AND CASE
                                WHEN json_valid(existing.details)
                                THEN json_type(
                                    existing.details,
                                    '$.source_action_id'
                                )
                                ELSE NULL
                            END = 'text'
                            AND json_extract(
                                existing.details, '$.source_action_id'
                            ) = json_extract(
                                NEW.details, '$.source_action_id'
                            )
                        )
                    )
                    BEGIN
                        SELECT RAISE(
                            ABORT,
                            'Invalid or already active managed block removal'
                        );
                    END
                """)



                # Durable Suricata EVE ingestion checkpoints.
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS suricata_eve_checkpoints (
                        sensor_id TEXT NOT NULL,
                        device_id INTEGER NOT NULL,
                        inode_id INTEGER NOT NULL,
                        offset INTEGER NOT NULL CHECK(offset >= 0),
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY(sensor_id, device_id, inode_id)
                    )
                """)

                # Track individual source records to prevent duplicate ingestion.
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS suricata_processed_records (
                        sensor_id TEXT NOT NULL,
                        device_id INTEGER NOT NULL,
                        inode_id INTEGER NOT NULL,
                        start_offset INTEGER NOT NULL
                            CHECK(start_offset >= 0),
                        end_offset INTEGER NOT NULL
                            CHECK(end_offset > start_offset),
                        record_hash TEXT NOT NULL
                            CHECK(length(record_hash) = 64),
                        outcome TEXT NOT NULL
                            CHECK(outcome IN (
                                'EVENT_CREATED',
                                'IGNORED',
                                'REJECTED'
                            )),
                        event_id TEXT,
                        processed_at TEXT NOT NULL,
                        PRIMARY KEY(
                            sensor_id,
                            device_id,
                            inode_id,
                            start_offset,
                            end_offset
                        )
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_suricata_processed_event
                    ON suricata_processed_records(event_id)
                """)

                # Preserve the existing event outbox index.
                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_event_outbox_pending
                    ON event_outbox(status, next_attempt_at)
                """)

                self._validate_legacy_protection_objects(
                    connection
                )

                # All legacy tables are now available.
                # Extend the schema and advance its version
                # inside this initialization transaction.
                migrate_version_zero_to_one(connection)

                connection.commit()



            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()

    def create_firewall_action_record(
        self,
        action_id: str,
        action: str,
        target_ip: str,
        formation: str,
        component_id: str,
        policy_id: str,
        details: str | None = None,
    ) -> bool:
        """Persist a new firewall action proposal."""

        identifiers = {
            "action_id": action_id,
            "component_id": component_id,
            "policy_id": policy_id,
        }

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

        if action not in ("BLOCK_HOST", "REMOVE_BLOCK"):
            raise ValueError("Invalid firewall action")

        if (
            not isinstance(target_ip, str)
            or not target_ip
            or target_ip != target_ip.strip()
        ):
            raise ValueError("Invalid target IP address")

        try:
            target_ip = str(ipaddress.ip_address(target_ip))
        except ValueError as exc:
            raise ValueError(
                "target_ip must be an individual IPv4 or IPv6 address"
            ) from exc

        if formation not in ("primary", "secondary"):
            raise ValueError("Invalid firewall formation")

        if details is not None and (
            not isinstance(details, str) or len(details) > 1000
        ):
            raise ValueError("details must be a string of at most 1000 characters")

        audit_id = uuid.uuid4().hex
        timestamp = datetime.now(timezone.utc).isoformat()

        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT 1
                FROM firewall_action_audit
                WHERE action_id = ?
                LIMIT 1
                """,
                (action_id,),
            ).fetchone()

            if existing is not None:
                raise ValueError(
                    "Firewall action ID already exists"
                )
            connection.execute(
                """
                INSERT INTO firewall_action_audit (
                    audit_id,
                    action_id,
                    state,
                    action,
                    target_ip,
                    formation,
                    component_id,
                    layer_id,
                    policy_id,
                    operator_id,
                    details,
                    created_at
                )
                VALUES (?, ?, 'PROPOSED', ?, ?, ?, ?, 1, ?, NULL, ?, ?)
                """,
                (
                    audit_id,
                    action_id,
                    action,
                    target_ip,
                    formation,
                    component_id,
                    policy_id,
                    details,
                    timestamp,
                ),
            )

            connection.commit()
            return True

        except sqlite3.IntegrityError as exc:
            connection.rollback()
            raise ValueError(
                "Firewall action proposal violates audit constraints"
            ) from exc

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def append_firewall_action_transition(
        self,
        action_id: str,
        new_state: str,
        operator_id: str | None = None,
        details: str | None = None,
    ) -> bool:
        """Append a validated, immutable firewall action transition."""

        if (
            not isinstance(action_id, str)
            or not action_id
            or action_id != action_id.strip()
        ):
            raise ValueError("Invalid firewall action ID")

        valid_states = {
            "DENIED",
            "APPROVED",
            "REJECTED",
            "APPLIED",
            "FAILED",
            "ROLLED_BACK",
        }

        if not isinstance(new_state, str) or new_state not in valid_states:
            raise ValueError("Invalid firewall action state")

        if new_state in ("APPROVED", "REJECTED"):
            if (
                not isinstance(operator_id, str)
                or not operator_id
                or operator_id != operator_id.strip()
            ):
                raise ValueError(
                    "An identified human operator is required"
                )
        elif operator_id is not None:
            if (
                not isinstance(operator_id, str)
                or not operator_id
                or operator_id != operator_id.strip()
            ):
                raise ValueError("Invalid operator ID")

        if details is not None and (
            not isinstance(details, str) or len(details) > 1000
        ):
            raise ValueError(
                "details must be a string of at most 1000 characters"
            )

        allowed_transitions = {
            "PROPOSED": {"DENIED", "APPROVED", "REJECTED"},
            "APPROVED": {"APPLIED", "FAILED"},
            "APPLIED": {"ROLLED_BACK"},
        }

        connection = self._connect()

        try:
            connection.execute("BEGIN IMMEDIATE")

            current = connection.execute(
                """
                SELECT *
                FROM firewall_action_audit
                WHERE action_id = ?
                ORDER BY rowid DESC
                LIMIT 1
                """,
                (action_id,),
            ).fetchone()

            if current is None:
                raise ValueError("Firewall action proposal does not exist")

            current_state = current["state"]

            if new_state not in allowed_transitions.get(
                current_state, set()
            ):
                raise ValueError(
                    f"Invalid firewall action transition: "
                    f"{current_state} -> {new_state}"
                )

            audit_id = uuid.uuid4().hex
            timestamp = datetime.now(timezone.utc).isoformat()

            connection.execute(
                """
                INSERT INTO firewall_action_audit (
                    audit_id,
                    action_id,
                    state,
                    action,
                    target_ip,
                    formation,
                    component_id,
                    layer_id,
                    policy_id,
                    operator_id,
                    details,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    action_id,
                    new_state,
                    current["action"],
                    current["target_ip"],
                    current["formation"],
                    current["component_id"],
                    current["layer_id"],
                    current["policy_id"],
                    operator_id,
                    details,
                    timestamp,
                ),
            )

            connection.commit()
            return True

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    def get_firewall_action_history(
        self,
        action_id: str,
    ) -> list[dict]:
        """Retrieve the complete immutable history of one firewall action."""

        if (
            not isinstance(action_id, str)
            or not action_id
            or action_id != action_id.strip()
        ):
            raise ValueError("Invalid firewall action ID")

        connection = self._connect()

        try:
            rows = connection.execute(
                """
                SELECT *
                FROM firewall_action_audit
                WHERE action_id = ?
                ORDER BY rowid ASC
                """,
                (action_id,),
            ).fetchall()

            return [dict(row) for row in rows]

        finally:
            connection.close()

    def get_firewall_action_records(
        self,
        action_id: str | None = None,
        state: str | None = None,
    ) -> list[dict]:
        """Retrieve firewall audit records with optional filters."""

        valid_states = {
            "PROPOSED",
            "DENIED",
            "APPROVED",
            "REJECTED",
            "APPLIED",
            "FAILED",
            "ROLLED_BACK",
        }

        if action_id is not None and (
            not isinstance(action_id, str)
            or not action_id
            or action_id != action_id.strip()
        ):
            raise ValueError("Invalid firewall action ID")

        if state is not None and (
            not isinstance(state, str) or state not in valid_states
        ):
            raise ValueError("Invalid firewall action state")

        conditions = []
        parameters = []

        if action_id is not None:
            conditions.append("action_id = ?")
            parameters.append(action_id)

        if state is not None:
            conditions.append("state = ?")
            parameters.append(state)

        query = "SELECT * FROM firewall_action_audit"

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY rowid ASC"

        connection = self._connect()

        try:
            rows = connection.execute(
                query,
                parameters,
            ).fetchall()

            return [dict(row) for row in rows]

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
        """Serialize a validated SecurityEvent into canonical JSON."""

        from backend.app.core.event_manager import SecurityEvent

        if not isinstance(event, SecurityEvent):
            raise ValueError("Invalid security event.")

        if (
            not isinstance(event.event_id, str)
            or not event.event_id.strip()
            or event.event_id != event.event_id.strip()
        ):
            raise ValueError("Invalid event ID.")

        if (
            not isinstance(event.layer_id, int)
            or isinstance(event.layer_id, bool)
            or not 1 <= event.layer_id <= 8
        ):
            raise ValueError("Invalid event layer.")

        for field, value in (
            ("source formation", event.source_formation),
            ("target formation", event.target_formation),
            ("event type", event.event_type),
            ("severity", event.severity),
            ("component ID", event.component_id),
            ("timestamp", event.timestamp),
            ("signature", event.signature),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Invalid event {field}.")

        if not isinstance(event.payload, dict):
            raise ValueError("Invalid event payload.")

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
        """Reconstruct a SecurityEvent from strict stored JSON."""

        from backend.app.core.event_manager import SecurityEvent

        def reject_constant(value):
            raise ValueError(
                f"Non-standard JSON constant: {value}"
            )

        def reject_duplicate_keys(pairs):
            result = {}

            for key, value in pairs:
                if key in result:
                    raise ValueError(
                        f"Duplicate JSON key: {key}"
                    )
                result[key] = value

            return result

        try:
            if not isinstance(event_data, str):
                raise ValueError("Stored event data must be a string.")

            data = json.loads(
                event_data,
                parse_constant=reject_constant,
                object_pairs_hook=reject_duplicate_keys,
            )

            if not isinstance(data, dict):
                raise ValueError("Invalid stored event.")

            return SecurityEvent(**data)

        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError(
                "Stored event data is invalid."
            ) from exc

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

    def get_suricata_checkpoint(
        self,
        sensor_id: str,
        device_id: int,
        inode_id: int,
    ) -> int:
        """Return the last committed byte offset for a Suricata log."""

        if not isinstance(sensor_id, str) or not sensor_id.strip():
            raise ValueError("Sensor ID cannot be empty.")

        for name, value in (
            ("Device ID", device_id),
            ("Inode ID", inode_id),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer.")

        with self._lock:
            connection = self._connect()
            try:
                row = connection.execute(
                    """
                    SELECT offset
                    FROM suricata_eve_checkpoints
                    WHERE sensor_id = ?
                      AND device_id = ?
                      AND inode_id = ?
                    """,
                    (sensor_id, device_id, inode_id),
                ).fetchone()

                return 0 if row is None else row["offset"]
            finally:
                connection.close()

    def process_suricata_record(
        self,
        *,
        sensor_id: str,
        device_id: int,
        inode_id: int,
        start_offset: int,
        end_offset: int,
        record_hash: str,
        outcome: str,
        event=None,
    ) -> bool:
        """
        Atomically persist a Suricata record outcome and advance its checkpoint.

        Returns False for an identical record already processed.
        """

        if not isinstance(sensor_id, str) or not sensor_id.strip():
            raise ValueError("Sensor ID cannot be empty.")

        if len(sensor_id) > 128:
            raise ValueError("Sensor ID is too long.")

        for name, value in (
            ("Device ID", device_id),
            ("Inode ID", inode_id),
            ("Start offset", start_offset),
            ("End offset", end_offset),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer.")

        if end_offset <= start_offset:
            raise ValueError("End offset must be greater than start offset.")

        if (
            not isinstance(record_hash, str)
            or len(record_hash) != 64
            or any(character not in "0123456789abcdefABCDEF" for character in record_hash)
        ):
            raise ValueError("Record hash must be a 64-character SHA-256 digest.")

        record_hash = record_hash.lower()

        if outcome not in ("EVENT_CREATED", "IGNORED", "REJECTED"):
            raise ValueError("Invalid Suricata record outcome.")

        serialized = None
        event_id = None

        if outcome == "EVENT_CREATED":
            if event is None:
                raise ValueError("EVENT_CREATED requires a security event.")

            serialized = self._serialize_event(event)
            event_id = event.event_id

            if not event_id.strip():
                raise ValueError("Event ID cannot be empty.")
        elif event is not None:
            raise ValueError("Only EVENT_CREATED may include an event.")

        processed_at = datetime.now(timezone.utc).isoformat()

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                existing = connection.execute(
                    """
                    SELECT record_hash, outcome, event_id
                    FROM suricata_processed_records
                    WHERE sensor_id = ?
                      AND device_id = ?
                      AND inode_id = ?
                      AND start_offset = ?
                      AND end_offset = ?
                    """,
                    (
                        sensor_id,
                        device_id,
                        inode_id,
                        start_offset,
                        end_offset,
                    ),
                ).fetchone()

                if existing is not None:
                    if (
                        existing["record_hash"] != record_hash
                        or existing["outcome"] != outcome
                        or existing["event_id"] != event_id
                    ):
                        raise ValueError(
                            "Source record position was reused with different content."
                        )

                    if outcome == "EVENT_CREATED":
                        stored_event = connection.execute(
                            """
                            SELECT event_data
                            FROM event_outbox
                            WHERE event_id = ?
                            """,
                            (event_id,),
                        ).fetchone()

                        if (
                            stored_event is None
                            or stored_event["event_data"] != serialized
                        ):
                            raise ValueError(
                                "Replayed source record has conflicting event content."
                            )

                    connection.commit()
                    return False

                checkpoint = connection.execute(
                    """
                    SELECT offset
                    FROM suricata_eve_checkpoints
                    WHERE sensor_id = ?
                      AND device_id = ?
                      AND inode_id = ?
                    """,
                    (sensor_id, device_id, inode_id),
                ).fetchone()

                current_offset = 0 if checkpoint is None else checkpoint["offset"]

                if start_offset != current_offset:
                    raise ValueError(
                        "Suricata record does not begin at the current checkpoint."
                    )

                if serialized is not None:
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
                        (event_id, serialized, processed_at, processed_at),
                    )

                    stored_event = connection.execute(
                        """
                        SELECT event_data
                        FROM event_outbox
                        WHERE event_id = ?
                        """,
                        (event_id,),
                    ).fetchone()

                    if (
                        stored_event is None
                        or stored_event["event_data"] != serialized
                    ):
                        raise ValueError(
                            "Event ID already exists with different content."
                        )

                connection.execute(
                    """
                    INSERT INTO suricata_processed_records (
                        sensor_id,
                        device_id,
                        inode_id,
                        start_offset,
                        end_offset,
                        record_hash,
                        outcome,
                        event_id,
                        processed_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sensor_id,
                        device_id,
                        inode_id,
                        start_offset,
                        end_offset,
                        record_hash.lower(),
                        outcome,
                        event_id,
                        processed_at,
                    ),
                )

                connection.execute(
                    """
                    INSERT INTO suricata_eve_checkpoints (
                        sensor_id,
                        device_id,
                        inode_id,
                        offset,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(sensor_id, device_id, inode_id)
                    DO UPDATE SET
                        offset = excluded.offset,
                        updated_at = excluded.updated_at
                    """,
                    (
                        sensor_id,
                        device_id,
                        inode_id,
                        end_offset,
                        processed_at,
                    ),
                )

                connection.commit()
                return True

            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()

    def get_suricata_processed_records(
        self,
        sensor_id: str,
        device_id: int,
        inode_id: int,
    ) -> list[dict]:
        """Return ordered durable source-record fingerprints for one file."""

        if not isinstance(sensor_id, str) or not sensor_id.strip():
            raise ValueError("Sensor ID cannot be empty.")

        for name, value in (("Device ID", device_id), ("Inode ID", inode_id)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer.")

        with self._lock:
            connection = self._connect()
            try:
                rows = connection.execute(
                    """
                    SELECT start_offset, end_offset, record_hash, outcome
                    FROM suricata_processed_records
                    WHERE sensor_id = ?
                      AND device_id = ?
                      AND inode_id = ?
                    ORDER BY start_offset, end_offset
                    """,
                    (sensor_id, device_id, inode_id),
                ).fetchall()

                return [dict(row) for row in rows]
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

    def get_outbox_status(self) -> dict[str, int]:
        """Return durable counts of pending and delivered events."""

        with self._lock:
            connection = self._connect()

            try:
                rows = connection.execute(
                    """
                    SELECT status, COUNT(*) AS event_count
                    FROM event_outbox
                    GROUP BY status
                    """
                ).fetchall()

                status = {
                    "pending": 0,
                    "delivered": 0,
                }

                for row in rows:
                    if row["status"] == "PENDING":
                        status["pending"] = row["event_count"]

                    elif row["status"] == "DELIVERED":
                        status["delivered"] = row["event_count"]

                return status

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
            or len(fingerprint) != 64
            or any(
                character not in "0123456789abcdef"
                for character in fingerprint
            )
        ):
            raise ValueError(
                "Event fingerprint must be a 64-character "
                "lowercase SHA-256 digest."
            )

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


    @staticmethod
    def _component_value(value):
        """Return the string value of an enum or an existing string."""
        return value.value if hasattr(value, "value") else value


    def store_component(
        self,
        component,
        *,
        allow_update: bool = True,
    ) -> bool:
        """
        Persist a SecurityComponent snapshot.

        Existing component records are updated when allow_update is True.
        Insert-only mode rejects an existing component ID.
        """

        component_id = component.component_id
        layer_id = component.layer_id
        formation = self._component_value(component.formation)
        function = component.function
        role = self._component_value(component.role)
        status = self._component_value(component.status)
        standby_for = component.standby_for
        config_verified = component.config_verified

        if not isinstance(component_id, str) or not component_id.strip():
            raise ValueError("Component ID cannot be empty.")

        if component_id != component_id.strip():
            raise ValueError("Component ID cannot have surrounding whitespace.")

        if (
            isinstance(layer_id, bool)
            or not isinstance(layer_id, int)
            or not 1 <= layer_id <= 8
        ):
            raise ValueError("Layer ID must be an integer between 1 and 8.")

        if formation not in ("primary", "secondary"):
            raise ValueError("Invalid component formation.")

        if not isinstance(function, str) or not function.strip():
            raise ValueError("Component function cannot be empty.")

        if role not in ("active", "standby"):
            raise ValueError("Invalid component role.")

        if status not in (
            "healthy",
            "degraded",
            "unavailable",
            "suspected_compromise",
            "compromised",
            "fenced",
        ):
            raise ValueError("Invalid component status.")

        if role == "active" and standby_for is not None:
            raise ValueError("Active components cannot have standby_for.")

        if role == "standby":
            if not isinstance(standby_for, str) or not standby_for.strip():
                raise ValueError("Standby components require standby_for.")

        if not isinstance(config_verified, bool):
            raise ValueError("config_verified must be a boolean.")

        updated_at = datetime.now(timezone.utc).isoformat()

        conflict_clause = (
            """
            ON CONFLICT(component_id) DO UPDATE SET
                layer_id = excluded.layer_id,
                formation = excluded.formation,
                function = excluded.function,
                role = excluded.role,
                status = excluded.status,
                standby_for = excluded.standby_for,
                config_verified = excluded.config_verified,
                updated_at = excluded.updated_at
            """
            if allow_update
            else ""
        )

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                connection.execute(
                    f"""
                    INSERT INTO security_components (
                        component_id,
                        layer_id,
                        formation,
                        function,
                        role,
                        status,
                        standby_for,
                        config_verified,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    {conflict_clause}
                    """,
                    (
                        component_id,
                        layer_id,
                        formation,
                        function,
                        role,
                        status,
                        standby_for,
                        int(config_verified),
                        updated_at,
                    ),
                )

                connection.commit()
                return True

            except sqlite3.IntegrityError as exc:
                connection.rollback()

                if (
                    not allow_update
                    and "UNIQUE constraint failed: "
                    "security_components.component_id" in str(exc)
                ):
                    raise ValueError(
                        f"Component already registered: {component_id}"
                    ) from exc

                raise

            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()


    def store_components(
        self,
        components,
        *,
        allow_update: bool = False,
    ) -> bool:
        """
        Persist multiple SecurityComponent snapshots atomically.

        All records are committed in one SQLite transaction.
        Any validation or database failure rolls back the entire batch.
        """

        if not isinstance(components, (list, tuple)) or not components:
            raise ValueError(
                "Components must be a non-empty list or tuple."
            )

        if not isinstance(allow_update, bool):
            raise ValueError("allow_update must be a boolean.")

        prepared = []
        component_ids = set()

        for component in components:
            if not isinstance(component, SecurityComponent):
                raise TypeError(
                    "Expected SecurityComponent instances."
                )

            component_id = component.component_id
            layer_id = component.layer_id
            formation = self._component_value(component.formation)
            function = component.function
            role = self._component_value(component.role)
            status = self._component_value(component.status)
            standby_for = component.standby_for
            config_verified = component.config_verified

            if (
                not isinstance(component_id, str)
                or not component_id.strip()
                or component_id != component_id.strip()
            ):
                raise ValueError("Invalid component ID.")

            if component_id in component_ids:
                raise ValueError(
                    f"Duplicate component ID in batch: {component_id}"
                )

            component_ids.add(component_id)

            if (
                isinstance(layer_id, bool)
                or not isinstance(layer_id, int)
                or not 1 <= layer_id <= 8
            ):
                raise ValueError("Layer ID must be between 1 and 8.")

            if formation not in ("primary", "secondary"):
                raise ValueError("Invalid component formation.")

            if not isinstance(function, str) or not function.strip():
                raise ValueError("Component function cannot be empty.")

            if role not in ("active", "standby"):
                raise ValueError("Invalid component role.")

            if status not in (
                "healthy",
                "degraded",
                "unavailable",
                "suspected_compromise",
                "compromised",
                "fenced",
            ):
                raise ValueError("Invalid component status.")

            if role == "active" and standby_for is not None:
                raise ValueError(
                    "Active components cannot have standby_for."
                )

            if role == "standby":
                if (
                    not isinstance(standby_for, str)
                    or not standby_for.strip()
                ):
                    raise ValueError(
                        "Standby components require standby_for."
                    )

            if not isinstance(config_verified, bool):
                raise ValueError(
                    "config_verified must be a boolean."
                )

            prepared.append((
                component_id,
                layer_id,
                formation,
                function,
                role,
                status,
                standby_for,
                int(config_verified),
            ))

        updated_at = datetime.now(timezone.utc).isoformat()

        conflict_clause = (
            """
            ON CONFLICT(component_id) DO UPDATE SET
                layer_id = excluded.layer_id,
                formation = excluded.formation,
                function = excluded.function,
                role = excluded.role,
                status = excluded.status,
                standby_for = excluded.standby_for,
                config_verified = excluded.config_verified,
                updated_at = excluded.updated_at
            """
            if allow_update
            else ""
        )

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                connection.executemany(
                    f"""
                    INSERT INTO security_components (
                        component_id,
                        layer_id,
                        formation,
                        function,
                        role,
                        status,
                        standby_for,
                        config_verified,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    {conflict_clause}
                    """,
                    [
                        (*record, updated_at)
                        for record in prepared
                    ],
                )

                connection.commit()
                return True

            except sqlite3.IntegrityError as exc:
                connection.rollback()

                if (
                    not allow_update
                    and "UNIQUE constraint failed: "
                    "security_components.component_id" in str(exc)
                ):
                    raise ValueError(
                        "A component in the batch is already registered."
                    ) from exc

                raise

            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()


    def get_components(self, component_id: str | None = None) -> list[dict]:
        """
        Retrieve persisted component snapshots.

        If component_id is supplied, return that component only.
        Otherwise, return all persisted components.
        """

        if component_id is not None:
            if not isinstance(component_id, str) or not component_id.strip():
                raise ValueError("Component ID cannot be empty.")

        with self._lock:
            connection = self._connect()

            try:
                if component_id is not None:
                    rows = connection.execute(
                        """
                        SELECT *
                        FROM security_components
                        WHERE component_id = ?
                        """,
                        (component_id,),
                    ).fetchall()
                else:
                    rows = connection.execute(
                        """
                        SELECT *
                        FROM security_components
                        ORDER BY formation, layer_id, component_id
                        """
                    ).fetchall()

                return [
                    {
                        "component_id": row["component_id"],
                        "layer_id": row["layer_id"],
                        "formation": row["formation"],
                        "function": row["function"],
                        "role": row["role"],
                        "status": row["status"],
                        "standby_for": row["standby_for"],
                        "config_verified": bool(row["config_verified"]),
                        "updated_at": row["updated_at"],
                    }
                    for row in rows
                ]

            finally:
                connection.close()



    def persist_component_transition(
        self,
        recovery_id: str,
        components: tuple,
        new_state: str,
    ) -> bool:
        """
        Atomically persist component snapshots and their recovery outcome.

        Both component records and the recovery journal transition
        are committed in one SQLite transaction.
        """

        if (
            not isinstance(recovery_id, str)
            or not recovery_id
            or recovery_id != recovery_id.strip()
        ):
            raise ValueError("Invalid recovery ID.")

        if (
            not isinstance(new_state, str)
            or new_state not in ("COMPLETED", "ABORTED")
        ):
            raise ValueError(
                "Component transition must be COMPLETED or ABORTED."
            )

        if not isinstance(components, (tuple, list)) or len(components) != 2:
            raise ValueError("Exactly two components are required.")

        if any(
            not isinstance(component, SecurityComponent)
            for component in components
        ):
            raise TypeError(
                "All transition entries must be SecurityComponent instances."
            )

        first, second = components

        component_ids = (
            first.component_id,
            second.component_id,
        )

        for component_id in component_ids:
            if (
                not isinstance(component_id, str)
                or not component_id
                or component_id != component_id.strip()
            ):
                raise ValueError("Invalid component ID.")

        if component_ids[0] == component_ids[1]:
            raise ValueError("Component IDs must be different.")

        timestamp = datetime.now(timezone.utc).isoformat()

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                journal = connection.execute(
                    """
                    SELECT
                        state,
                        active_component_id,
                        standby_component_id,
                        formation,
                        layer_id
                    FROM recovery_journal
                    WHERE recovery_id = ?
                    """,
                    (recovery_id,),
                ).fetchone()

                if journal is None:
                    connection.commit()
                    return False

                # Ensure the supplied components belong to this recovery.
                expected_ids = {
                    journal["active_component_id"],
                    journal["standby_component_id"],
                }

                if set(component_ids) != expected_ids:
                    raise ValueError(
                        "Components do not match the recovery record."
                    )

                # Validate component types before comparing values.
                # bool is a subclass of int in Python, so explicitly
                # reject Boolean values for layer_id.
                for component in components:
                    if (
                        isinstance(component.layer_id, bool)
                        or not isinstance(component.layer_id, int)
                        or not 1 <= component.layer_id <= 8
                    ):
                        raise ValueError("Invalid component layer.")

                    if not isinstance(component.config_verified, bool):
                        raise ValueError(
                            "config_verified must be a boolean."
                        )

                    formation = self._component_value(
                        component.formation
                    )

                    if (
                        formation != journal["formation"]
                        or component.layer_id != journal["layer_id"]
                    ):
                        raise ValueError(
                            "Component formation or layer "
                            "does not match the recovery record."
                        )

                # Both components must represent the same function.
                if (
                    not isinstance(first.function, str)
                    or not isinstance(second.function, str)
                    or first.function != second.function
                ):
                    raise ValueError(
                        "Recovery components must have the same function."
                    )

                current_state = journal["state"]

                if current_state not in ("PREPARED", new_state):
                    raise ValueError(
                        f"Invalid recovery transition: "
                        f"{current_state} -> {new_state}"
                    )

                components_by_id = {
                    component.component_id: component
                    for component in components
                }

                original_active = components_by_id[
                    journal["active_component_id"]
                ]

                original_standby = components_by_id[
                    journal["standby_component_id"]
                ]

                original_active_role = self._component_value(
                    original_active.role
                )

                original_standby_role = self._component_value(
                    original_standby.role
                )

                # Validate the recovery outcome and component roles.
                if new_state == "COMPLETED":

                    # Only a healthy, configuration-verified standby
                    # is authorized to become the new active component.
                    if (
                        self._component_value(
                            original_standby.status
                        ) != "healthy"
                        or original_standby.config_verified is not True
                    ):
                        raise ValueError(
                            "Standby must be healthy and have "
                            "verified configuration before promotion."
                        )

                    if (
                        original_active_role != "standby"
                        or original_active.standby_for
                        != original_standby.component_id
                        or original_standby_role != "active"
                        or original_standby.standby_for is not None
                    ):
                        raise ValueError(
                            "Invalid component roles for completed recovery."
                        )

                elif new_state == "ABORTED":
                    if (
                        original_active_role != "active"
                        or original_active.standby_for is not None
                        or original_standby_role != "standby"
                        or original_standby.standby_for
                        != original_active.component_id
                    ):
                        raise ValueError(
                            "Invalid component roles for aborted recovery."
                        )

                # A repeated terminal transition must not overwrite
                # component state that may have changed since recovery.
                if current_state == new_state:
                    for component in components:
                        existing = connection.execute(
                            """
                            SELECT
                                layer_id,
                                formation,
                                function,
                                role,
                                status,
                                standby_for,
                                config_verified
                            FROM security_components
                            WHERE component_id = ?
                            """,
                            (component.component_id,),
                        ).fetchone()

                        if existing is None:
                            raise ValueError(
                                "Persisted component snapshot is missing."
                            )

                        expected = (
                            component.layer_id,
                            self._component_value(component.formation),
                            component.function,
                            self._component_value(component.role),
                            self._component_value(component.status),
                            component.standby_for,
                            int(component.config_verified),
                        )

                        actual = (
                            existing["layer_id"],
                            existing["formation"],
                            existing["function"],
                            existing["role"],
                            existing["status"],
                            existing["standby_for"],
                            existing["config_verified"],
                        )

                        if actual != expected:
                            raise ValueError(
                                "Repeated recovery transition does not "
                                "match persisted component state."
                            )

                    connection.commit()
                    return True

                # Validate and persist both component snapshots.
                for component in components:
                    component_id = component.component_id
                    layer_id = component.layer_id
                    formation = self._component_value(
                        component.formation
                    )
                    function = component.function
                    role = self._component_value(component.role)
                    status = self._component_value(component.status)
                    standby_for = component.standby_for
                    config_verified = component.config_verified

                    if (
                        not isinstance(component_id, str)
                        or not component_id
                        or component_id != component_id.strip()
                    ):
                        raise ValueError("Invalid component ID.")

                    if (
                        isinstance(layer_id, bool)
                        or not isinstance(layer_id, int)
                        or not 1 <= layer_id <= 8
                    ):
                        raise ValueError("Invalid component layer.")

                    if formation not in ("primary", "secondary"):
                        raise ValueError("Invalid component formation.")

                    if (
                        not isinstance(function, str)
                        or not function.strip()
                    ):
                        raise ValueError("Invalid component function.")

                    if role not in ("active", "standby"):
                        raise ValueError("Invalid component role.")

                    if status not in (
                        "healthy",
                        "degraded",
                        "unavailable",
                        "suspected_compromise",
                        "compromised",
                        "fenced",
                    ):
                        raise ValueError("Invalid component status.")

                    if role == "active" and standby_for is not None:
                        raise ValueError(
                            "Active component cannot have standby_for."
                        )

                    if role == "standby" and (
                        not isinstance(standby_for, str)
                        or not standby_for.strip()
                    ):
                        raise ValueError(
                            "Standby component requires standby_for."
                        )

                    if not isinstance(config_verified, bool):
                        raise ValueError(
                            "config_verified must be a boolean."
                        )

                    connection.execute(
                        """
                        INSERT INTO security_components (
                            component_id,
                            layer_id,
                            formation,
                            function,
                            role,
                            status,
                            standby_for,
                            config_verified,
                            updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(component_id) DO UPDATE SET
                            layer_id = excluded.layer_id,
                            formation = excluded.formation,
                            function = excluded.function,
                            role = excluded.role,
                            status = excluded.status,
                            standby_for = excluded.standby_for,
                            config_verified = excluded.config_verified,
                            updated_at = excluded.updated_at
                        """,
                        (
                            component_id,
                            layer_id,
                            formation,
                            function,
                            role,
                            status,
                            standby_for,
                            int(config_verified),
                            timestamp,
                        ),
                    )

                # Atomically transition the journal after both snapshots
                # have been successfully written.
                if current_state == "PREPARED":
                    cursor = connection.execute(
                        """
                        UPDATE recovery_journal
                        SET state = ?, updated_at = ?
                        WHERE recovery_id = ?
                          AND state = 'PREPARED'
                        """,
                        (new_state, timestamp, recovery_id),
                    )

                    if cursor.rowcount != 1:
                        raise RuntimeError(
                            "Recovery journal transition was not applied."
                        )

                connection.commit()
                return True

            except Exception:
                connection.rollback()
                raise

            finally:
                connection.close()
