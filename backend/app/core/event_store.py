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
from backend.app.core.component_manager import (
    MAX_COMPONENT_GENERATION,
    SecurityComponent,
)
from backend.app.core.component_manager import (
    ComponentManager,
    ComponentStatus,
    validate_ordinary_status_transition,
)


MAX_STRATEGY_GENERATION = (1 << 63) - 1


from backend.app.core.operation_ownership import (
    acquire_operation_claims,
    require_operation_claims,
    release_operation_claims,
    restricted_operation_components,
    check_operation_conflicts,
)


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



    @staticmethod
    def _validate_acrr_preparation_baseline(connection, record, context):
        """Validate durable recovery, component and strategy bindings."""

        recovery = connection.execute(
            "SELECT * FROM recovery_journal WHERE recovery_id = ?",
            (record.recovery_id,),
        ).fetchone()

        if recovery is None or any(
            recovery[key] != value
            for key, value in {
                "state": "COMPLETED",
                "active_component_id": record.component_id,
                "standby_component_id": record.active_component_id,
                "formation": record.formation,
                "layer_id": record.layer_id,
            }.items()
        ):
            raise PermissionError("Invalid completed recovery binding.")

        if recovery["previous_status"] not in ("compromised", "fenced"):
            raise PermissionError("Recovery is not eligible for remediation.")

        expected_components = (
            {
                "component_id": record.component_id,
                "role": "standby",
                "status": "fenced",
                "standby_for": record.active_component_id,
                "config_verified": 0,
                "component_generation": record.component_generation,
            },
            {
                "component_id": record.active_component_id,
                "role": "active",
                "status": "healthy",
                "standby_for": None,
                "config_verified": 1,
                "component_generation": record.active_component_generation,
            },
        )

        for expected in expected_components:
            expected.update({
                "formation": record.formation,
                "layer_id": record.layer_id,
                "function": record.function,
            })

            row = connection.execute(
                "SELECT * FROM security_components WHERE component_id = ?",
                (expected["component_id"],),
            ).fetchone()

            if row is None or any(
                row[key] != value for key, value in expected.items()
            ):
                raise PermissionError("Remediation component baseline mismatch.")

        revision = connection.execute(
            """
            SELECT strategy_generation, active_strategy_id,
                   configuration_digest
            FROM defensive_strategy_revisions
            WHERE formation = ? AND layer_id = ?
            """,
            (record.formation, record.layer_id),
        ).fetchone()

        if revision is None or tuple(revision) != (
            context.strategy_generation,
            context.active_strategy_id,
            context.strategy_configuration_digest,
        ):
            raise PermissionError("Remediation strategy baseline mismatch.")

        if restricted_operation_components(
            connection, (record.active_component_id,)
        ):
            raise PermissionError("Active partner has unresolved ownership.")

    def create_remediation_record(
        self, record, context, *, actor_id
    ):
        """Atomically prepare remediation using an owned transaction."""

        with self._lock:

            connection = self._connect()

            try:

                connection.execute("BEGIN IMMEDIATE")

                result = self._create_remediation_record_in_transaction(
                    connection,
                    record,
                    context,
                    actor_id=actor_id,
                )

                connection.commit()

                return result

            except BaseException:

                connection.rollback()

                raise

            finally:

                connection.close()

    def _create_remediation_record_in_transaction(
        self, connection, record, context, *, actor_id
    ):
        """Atomically create a PREPARED remediation and exclusive claim.

        This is a persistence contract, not remediation execution,
        operator authentication or permission to restore trust.
        """
        from backend.app.models.acrr_models import (
            RemediationRecord, RemediationState,
        )
        from backend.app.core.trust_generation import (
            validate_remediation_generation,
            require_operational_generation_capacity,
        )

        if type(record) is not RemediationRecord:
            raise ValueError("Expected a RemediationRecord.")

        validate_remediation_generation(record, context)
        require_operational_generation_capacity(context)

        if record.state is not RemediationState.PREPARED:
            raise ValueError("New remediation must be PREPARED.")

        if record.created_at != record.updated_at:
            raise ValueError("Initial remediation timestamps must match.")

        if record.completed_at is not None or record.failure_reason is not None:
            raise ValueError("Invalid initial remediation outcome.")

        for value in (record.recovery_id, actor_id):
            if (
                type(value) is not str
                or not value
                or value != value.strip()
                or chr(0) in value
            ):
                raise ValueError("Invalid ownership identifier.")

            value.encode("utf-8")

        fields = {
            "remediation_id": record.remediation_id,
            "recovery_id": record.recovery_id,
            "component_id": record.component_id,
            "active_component_id": record.active_component_id,
            "formation": record.formation,
            "layer_id": record.layer_id,
            "function": record.function,
            "state": record.state.value,
            "component_generation": record.component_generation,
            "active_component_generation": record.active_component_generation,
            "strategy_generation": record.strategy_generation,
            "policy_version": record.policy_version,
            "reason": record.reason,
            "created_at": record.created_at.isoformat(),
            "updated_at": record.updated_at.isoformat(),
            "completed_at": None,
            "failure_reason": None,
        }

        history = {
            "remediation_id": record.remediation_id,
            "transition_sequence": 1,
            "previous_state": None,
            "new_state": "PREPARED",
            "reason": record.reason,
            "actor_id": actor_id,
            "created_at": fields["created_at"],
        }

        if not connection.in_transaction:
            raise RuntimeError(
                "Active remediation preparation transaction required."
            )

        if connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] != 1:
            raise RuntimeError(
                "Foreign keys required for remediation preparation."
            )

        main = [
            row for row in connection.execute(
                "PRAGMA database_list"
            )
            if row[1] == "main"
        ]

        if (
            len(main) != 1
            or not main[0][2]
            or Path(main[0][2]).resolve()
            != Path(self.database_path).resolve()
        ):
            raise PermissionError(
                "Remediation preparation database binding mismatch."
            )

        self._validate_acrr_preparation_baseline(
            connection, record, context
        )

        if restricted_operation_components(
            connection, (record.component_id,)
        ):
            raise PermissionError("Remediation target already owned.")

        for table, values in (
            ("remediation_journal", fields),
            ("remediation_state_history", history),
        ):
            columns = ", ".join(values)
            placeholders = ", ".join("?" for _ in values)

            cursor = connection.execute(
                f"INSERT INTO {table} ({columns}) "
                f"VALUES ({placeholders})",
                tuple(values.values()),
            )

            if cursor.rowcount != 1:
                raise RuntimeError("Remediation preparation write failed.")

        acquire_operation_claims(
            connection, "ACRR", record.remediation_id
        )

        require_operation_claims(
            connection, "ACRR", record.remediation_id
        )

        for table, expected in (
            ("remediation_journal", fields),
            ("remediation_state_history", history),
        ):
            rows = connection.execute(
                f"SELECT * FROM {table} WHERE remediation_id = ?",
                (record.remediation_id,),
            ).fetchall()

            if len(rows) != 1 or any(
                rows[0][key] != value
                for key, value in expected.items()
            ):
                raise RuntimeError("Remediation preparation readback failed.")

        self._validate_acrr_preparation_baseline(
            connection, record, context
        )

        return True

    @staticmethod
    def _read_validated_remediation(connection, remediation_id):
        """Read and validate a journal and its complete history.

        This is a read-only persistence contract. It does not
        authenticate actors or authorize operational transitions.
        """
        from backend.app.models.acrr_models import (
            RemediationRecord,
            RemediationState,
            validate_remediation_transition,
        )

        if (
            type(remediation_id) is not str
            or not remediation_id
            or remediation_id != remediation_id.strip()
            or chr(0) in remediation_id
        ):
            raise ValueError("Invalid remediation identifier.")

        remediation_id.encode("utf-8")

        if not connection.in_transaction:
            raise RuntimeError(
                "Active remediation read transaction required."
            )

        row = connection.execute(
            "SELECT * FROM remediation_journal "
            "WHERE remediation_id = ?",
            (remediation_id,),
        ).fetchone()

        history = connection.execute(
            "SELECT * FROM remediation_state_history "
            "WHERE remediation_id = ? "
            "ORDER BY transition_sequence",
            (remediation_id,),
        ).fetchall()

        if row is None:
            if history:
                raise RuntimeError(
                    "Remediation history has no parent."
                )
            return None, ()

        def timestamp(value):
            if type(value) is not str:
                raise ValueError("Invalid persisted timestamp.")

            parsed = datetime.fromisoformat(value)

            if (
                parsed.tzinfo is None
                or parsed.utcoffset()
                != timezone.utc.utcoffset(parsed)
            ):
                raise ValueError("Expected UTC timestamp.")

            return parsed

        try:
            fields = dict(row)

            fields["state"] = RemediationState(fields["state"])

            for name in ("created_at", "updated_at"):
                fields[name] = timestamp(fields[name])

            if fields["completed_at"] is not None:
                fields["completed_at"] = timestamp(
                    fields["completed_at"]
                )

            record = RemediationRecord(**fields)

            if not history:
                raise ValueError("Missing remediation history.")

            previous_state = None
            previous_timestamp = record.created_at
            validated_history = []

            for sequence, item in enumerate(history, 1):
                entry = dict(item)

                if entry["remediation_id"] != remediation_id:
                    raise ValueError("History identity mismatch.")

                if entry["transition_sequence"] != sequence:
                    raise ValueError("History sequence mismatch.")

                state = RemediationState(entry["new_state"])
                created_at = timestamp(entry["created_at"])

                if not (
                    previous_timestamp
                    <= created_at
                    <= record.updated_at
                ):
                    raise ValueError("History timestamp mismatch.")

                for name in ("actor_id", "reason"):
                    value = entry[name]

                    if (
                        type(value) is not str
                        or not value.strip()
                        or chr(0) in value
                    ):
                        raise ValueError("Invalid history metadata.")

                    value.encode("utf-8")

                if entry["actor_id"] != entry["actor_id"].strip():
                    raise ValueError("Invalid history actor identity.")

                if sequence == 1:
                    if (
                        entry["previous_state"] is not None
                        or state is not RemediationState.PREPARED
                        or created_at != record.created_at
                        or entry["reason"] != record.reason
                    ):
                        raise ValueError("Invalid initial history.")

                else:
                    if entry["previous_state"] != previous_state.value:
                        raise ValueError("History continuity mismatch.")

                    validate_remediation_transition(
                        previous_state, state
                    )

                previous_state = state
                previous_timestamp = created_at
                validated_history.append(entry)

            if previous_state is not record.state:
                raise ValueError("Journal and history state mismatch.")

            if previous_timestamp != record.updated_at:
                raise ValueError("Journal and history timestamp mismatch.")

            if record.state in (
                RemediationState.FAILED,
                RemediationState.REQUIRES_RECONCILIATION,
            ):
                if (
                    record.failure_reason
                    != validated_history[-1]["reason"]
                ):
                    raise ValueError(
                        "Journal and history failure reason mismatch."
                    )

            return record, tuple(validated_history)

        except (TypeError, ValueError, KeyError, OverflowError) as exc:
            raise RuntimeError(
                "Invalid durable remediation journal or history."
            ) from exc

    def get_remediation_record(self, remediation_id):
        """Return a validated immutable record, or None."""
        connection = self._connect()

        try:
            connection.execute("BEGIN")

            record, _ = self._read_validated_remediation(
                connection, remediation_id
            )

            connection.commit()
            return record

        except BaseException:
            connection.rollback()
            raise

        finally:
            connection.close()

    def get_remediation_history(self, remediation_id):
        """Return detached, validated history in sequence order."""
        connection = self._connect()

        try:
            connection.execute("BEGIN")

            _, history = self._read_validated_remediation(
                connection, remediation_id
            )

            connection.commit()
            return history

        except BaseException:
            connection.rollback()
            raise

        finally:
            connection.close()

    def _persist_remediation_transition(
        self,
        connection,
        *,
        expected_record,
        expected_sequence,
        context,
        target_state,
        actor_id,
        reason,
    ):
        """Persist an early lifecycle transition in a caller transaction.

        The caller must own a BEGIN IMMEDIATE transaction and establish
        operational authorization separately.

        This private persistence primitive does not execute quarantine,
        preserve evidence, perform remediation, verify trust, authenticate
        actors or authorize reintegration.

        It never commits the caller transaction.
        """
        from dataclasses import replace
        from backend.app.models.acrr_models import (
            RemediationRecord,
            RemediationState,
            validate_remediation_transition,
        )
        from backend.app.core.trust_generation import (
            validate_remediation_generation,
            require_operational_generation_capacity,
        )

        if not connection.in_transaction:
            raise RuntimeError(
                "Active remediation write transaction required."
            )

        if connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] != 1:
            raise RuntimeError("Foreign-key enforcement required.")

        if type(expected_record) is not RemediationRecord:
            raise ValueError("Expected a remediation record snapshot.")

        if (
            type(expected_sequence) is not int
            or not 1 <= expected_sequence < (1 << 63) - 1
        ):
            raise ValueError("Invalid expected history sequence.")

        if type(target_state) is not RemediationState:
            raise ValueError("Invalid target lifecycle state.")

        if (
            type(actor_id) is not str
            or not actor_id
            or actor_id != actor_id.strip()
            or chr(0) in actor_id
        ):
            raise ValueError("Invalid lifecycle actor identity.")

        actor_id.encode("utf-8")

        if (
            type(reason) is not str
            or not reason.strip()
            or chr(0) in reason
        ):
            raise ValueError("Invalid lifecycle transition reason.")

        reason.encode("utf-8")

        allowed = {
            RemediationState.PREPARED:
                RemediationState.QUARANTINED,
            RemediationState.QUARANTINED:
                RemediationState.EVIDENCE_PRESERVED,
            RemediationState.EVIDENCE_PRESERVED:
                RemediationState.REMEDIATING,
            RemediationState.REMEDIATING:
                RemediationState.VERIFYING,
        }

        if allowed.get(expected_record.state) is not target_state:
            raise PermissionError(
                "Transition outside early persistence scope."
            )

        validate_remediation_transition(
            expected_record.state,
            target_state,
        )

        savepoint = "remediation_transition_" + uuid.uuid4().hex

        connection.execute(f"SAVEPOINT {savepoint}")

        try:
            current, history = self._read_validated_remediation(
                connection,
                expected_record.remediation_id,
            )

            if current is None:
                raise PermissionError("Remediation record is missing.")

            if current != expected_record:
                raise PermissionError("Stale remediation record.")

            if len(history) != expected_sequence:
                raise PermissionError("Stale remediation history sequence.")

            validate_remediation_generation(current, context)
            require_operational_generation_capacity(context)

            require_operation_claims(
                connection,
                "ACRR",
                current.remediation_id,
            )

            self._validate_acrr_preparation_baseline(
                connection, current, context
            )

            timestamp = datetime.now(timezone.utc)

            if timestamp < current.updated_at:
                raise RuntimeError(
                    "Remediation transaction clock regression."
                )

            updated = replace(
                current,
                state=target_state,
                updated_at=timestamp,
            )

            timestamp_text = timestamp.isoformat()

            next_entry = {
                "remediation_id": current.remediation_id,
                "transition_sequence": expected_sequence + 1,
                "previous_state": current.state.value,
                "new_state": target_state.value,
                "reason": reason,
                "actor_id": actor_id,
                "created_at": timestamp_text,
            }

            cursor = connection.execute(
                """
                UPDATE remediation_journal
                SET state = ?, updated_at = ?
                WHERE remediation_id = ?
                  AND state = ?
                """,
                (
                    target_state.value,
                    timestamp_text,
                    current.remediation_id,
                    current.state.value,
                ),
            )

            if cursor.rowcount != 1:
                raise RuntimeError(
                    "Remediation journal transition failed."
                )

            columns = ", ".join(next_entry)
            placeholders = ", ".join("?" for _ in next_entry)

            cursor = connection.execute(
                f"INSERT INTO remediation_state_history ({columns}) "
                f"VALUES ({placeholders})",
                tuple(next_entry.values()),
            )

            if cursor.rowcount != 1:
                raise RuntimeError(
                    "Remediation history transition failed."
                )

            persisted, persisted_history = (
                self._read_validated_remediation(
                    connection,
                    current.remediation_id,
                )
            )

            if persisted != updated:
                raise RuntimeError(
                    "Remediation journal readback mismatch."
                )

            if persisted_history != history + (next_entry,):
                raise RuntimeError(
                    "Remediation history readback mismatch."
                )

            require_operation_claims(
                connection,
                "ACRR",
                current.remediation_id,
            )

            self._validate_acrr_preparation_baseline(
                connection, persisted, context
            )

            connection.execute(f"RELEASE SAVEPOINT {savepoint}")

            return persisted

        except BaseException:
            connection.execute(
                f"ROLLBACK TO SAVEPOINT {savepoint}"
            )
            connection.execute(
                f"RELEASE SAVEPOINT {savepoint}"
            )
            raise

    def _persist_remediation_reconciliation(
        self,
        connection,
        *,
        expected_record,
        expected_sequence,
        actor_id,
        reason,
    ):
        """Conservatively record an uncertain remediation outcome.

        The caller must own a BEGIN IMMEDIATE transaction and
        independently establish authority to record uncertainty.

        Historical generation bindings are preserved. Current
        generation drift does not prevent reconciliation marking.

        This method never restores trust, modifies component
        snapshots, releases ownership, retries remediation,
        authorizes recovery, or commits the caller transaction.
        """
        from dataclasses import replace
        from backend.app.models.acrr_models import (
            RemediationRecord,
            RemediationState,
            validate_remediation_transition,
        )

        if not connection.in_transaction:
            raise RuntimeError(
                "Active remediation write transaction required."
            )

        if connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] != 1:
            raise RuntimeError("Foreign-key enforcement required.")

        if type(expected_record) is not RemediationRecord:
            raise ValueError("Expected a remediation record snapshot.")

        if (
            type(expected_sequence) is not int
            or not 1 <= expected_sequence < (1 << 63) - 1
        ):
            raise ValueError("Invalid expected history sequence.")

        if (
            type(actor_id) is not str
            or not actor_id
            or actor_id != actor_id.strip()
            or chr(0) in actor_id
        ):
            raise ValueError("Invalid reconciliation actor identity.")

        actor_id.encode("utf-8")

        if (
            type(reason) is not str
            or not reason.strip()
            or chr(0) in reason
        ):
            raise ValueError("Invalid reconciliation reason.")

        reason.encode("utf-8")

        target_state = RemediationState.REQUIRES_RECONCILIATION

        if expected_record.state in (
            RemediationState.COMPLETED,
            RemediationState.FAILED,
        ):
            raise PermissionError(
                "Terminal remediation cannot require reconciliation."
            )

        savepoint = "remediation_reconciliation_" + uuid.uuid4().hex

        connection.execute(f"SAVEPOINT {savepoint}")

        try:
            current, history = self._read_validated_remediation(
                connection,
                expected_record.remediation_id,
            )

            if current is None:
                raise PermissionError("Remediation record is missing.")

            if current != expected_record:
                raise PermissionError("Stale remediation record.")

            if len(history) != expected_sequence:
                raise PermissionError("Stale remediation history sequence.")

            require_operation_claims(
                connection, "ACRR", current.remediation_id
            )

            def ownership_snapshot():
                return tuple(
                    tuple(row)
                    for row in connection.execute(
                        """
                        SELECT component_id, operation_type,
                               recovery_id, remediation_id, claimed_at
                        FROM component_operation_claims
                        WHERE remediation_id = ?
                        ORDER BY component_id
                        """,
                        (current.remediation_id,),
                    )
                )

            def participant_snapshot():
                rows = connection.execute(
                    """
                    SELECT * FROM security_components
                    WHERE component_id IN (?, ?)
                    ORDER BY component_id
                    """,
                    (
                        current.component_id,
                        current.active_component_id,
                    ),
                ).fetchall()

                if len(rows) != 2:
                    raise RuntimeError(
                        "Missing remediation participant."
                    )

                return tuple(tuple(row) for row in rows)

            claims_before = ownership_snapshot()
            components_before = participant_snapshot()

            if current.state is target_state:
                if current.failure_reason != reason:
                    raise PermissionError(
                        "Existing reconciliation reason must be preserved."
                    )

                connection.execute(
                    f"RELEASE SAVEPOINT {savepoint}"
                )

                return current

            validate_remediation_transition(
                current.state, target_state
            )

            timestamp = datetime.now(timezone.utc)

            if timestamp < current.updated_at:
                raise RuntimeError(
                    "Remediation transaction clock regression."
                )

            updated = replace(
                current,
                state=target_state,
                updated_at=timestamp,
                failure_reason=reason,
            )

            timestamp_text = timestamp.isoformat()

            next_entry = {
                "remediation_id": current.remediation_id,
                "transition_sequence": expected_sequence + 1,
                "previous_state": current.state.value,
                "new_state": target_state.value,
                "reason": reason,
                "actor_id": actor_id,
                "created_at": timestamp_text,
            }

            cursor = connection.execute(
                """
                UPDATE remediation_journal
                SET state = ?,
                    updated_at = ?,
                    failure_reason = ?
                WHERE remediation_id = ?
                  AND state = ?
                """,
                (
                    target_state.value,
                    timestamp_text,
                    reason,
                    current.remediation_id,
                    current.state.value,
                ),
            )

            if cursor.rowcount != 1:
                raise RuntimeError(
                    "Remediation reconciliation journal write failed."
                )

            columns = ", ".join(next_entry)
            placeholders = ", ".join("?" for _ in next_entry)

            cursor = connection.execute(
                f"INSERT INTO remediation_state_history ({columns}) "
                f"VALUES ({placeholders})",
                tuple(next_entry.values()),
            )

            if cursor.rowcount != 1:
                raise RuntimeError(
                    "Remediation reconciliation history write failed."
                )

            persisted, persisted_history = (
                self._read_validated_remediation(
                    connection, current.remediation_id
                )
            )

            if persisted != updated:
                raise RuntimeError(
                    "Remediation reconciliation readback mismatch."
                )

            if persisted_history != history + (next_entry,):
                raise RuntimeError(
                    "Remediation reconciliation history mismatch."
                )

            require_operation_claims(
                connection, "ACRR", current.remediation_id
            )

            if ownership_snapshot() != claims_before:
                raise RuntimeError(
                    "Remediation ownership changed during reconciliation."
                )

            if participant_snapshot() != components_before:
                raise RuntimeError(
                    "Component state changed during reconciliation."
                )

            if current.component_id not in (
                restricted_operation_components(
                    connection, (current.component_id,)
                )
            ):
                raise RuntimeError(
                    "Remediation restriction was not preserved."
                )

            connection.execute(f"RELEASE SAVEPOINT {savepoint}")

            return persisted

        except BaseException:
            connection.execute(
                f"ROLLBACK TO SAVEPOINT {savepoint}"
            )
            connection.execute(
                f"RELEASE SAVEPOINT {savepoint}"
            )
            raise

    def _persist_remediation_failure(
        self,
        connection,
        *,
        expected_record,
        expected_sequence,
        context,
        actor_id,
        reason,
    ):
        """Persist a definitive early remediation failure atomically.

        The caller must own a BEGIN IMMEDIATE transaction and
        independently establish authority, definitive failure and
        absence of outstanding unsafe operational side effects.

        Durable component and strategy validation is necessary
        but is not proof of physical or network isolation.

        This private primitive never restores trust, promotes
        components, authorizes retries or commits the transaction.
        """
        from dataclasses import replace
        from backend.app.models.acrr_models import (
            RemediationRecord,
            RemediationState,
            validate_remediation_transition,
        )
        from backend.app.core.trust_generation import (
            validate_remediation_generation,
            require_operational_generation_capacity,
        )

        if not connection.in_transaction:
            raise RuntimeError(
                "Active remediation write transaction required."
            )

        if connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] != 1:
            raise RuntimeError("Foreign-key enforcement required.")

        if type(expected_record) is not RemediationRecord:
            raise ValueError("Expected a remediation record snapshot.")

        if (
            type(expected_sequence) is not int
            or not 1 <= expected_sequence < (1 << 63) - 1
        ):
            raise ValueError("Invalid expected history sequence.")

        if (
            type(actor_id) is not str
            or not actor_id
            or actor_id != actor_id.strip()
            or chr(0) in actor_id
        ):
            raise ValueError("Invalid failure actor identity.")

        actor_id.encode("utf-8")

        if (
            type(reason) is not str
            or not reason.strip()
            or chr(0) in reason
        ):
            raise ValueError("Invalid remediation failure reason.")

        reason.encode("utf-8")

        allowed = {
            RemediationState.PREPARED,
            RemediationState.QUARANTINED,
            RemediationState.EVIDENCE_PRESERVED,
            RemediationState.REMEDIATING,
            RemediationState.VERIFYING,
            RemediationState.REQUIRES_RECONCILIATION,
        }

        if expected_record.state not in allowed:
            raise PermissionError(
                "Transition outside terminal failure scope."
            )

        target_state = RemediationState.FAILED

        validate_remediation_transition(
            expected_record.state, target_state
        )

        savepoint = "remediation_failure_" + uuid.uuid4().hex

        connection.execute(f"SAVEPOINT {savepoint}")

        try:
            current, history = self._read_validated_remediation(
                connection, expected_record.remediation_id
            )

            if current is None:
                raise PermissionError("Remediation record is missing.")

            if current != expected_record:
                raise PermissionError("Stale remediation record.")

            if len(history) != expected_sequence:
                raise PermissionError("Stale remediation history sequence.")

            # No terminal release after approval or reintegration
            # has occurred anywhere in the operation history.
            if any(
                RemediationState(entry["new_state"]) not in allowed
                for entry in history
            ):
                raise PermissionError(
                    "Remediation history exceeds terminal failure scope."
                )

            validate_remediation_generation(current, context)
            require_operational_generation_capacity(context)

            require_operation_claims(
                connection, "ACRR", current.remediation_id
            )

            self._validate_acrr_preparation_baseline(
                connection, current, context
            )

            def protected_snapshot():
                result = {}

                for table, sql, parameters in (
                    (
                        "components",
                        "SELECT * FROM security_components "
                        "WHERE component_id IN (?, ?) "
                        "ORDER BY component_id",
                        (
                            current.component_id,
                            current.active_component_id,
                        ),
                    ),
                    (
                        "recovery",
                        "SELECT * FROM recovery_journal "
                        "WHERE recovery_id = ?",
                        (current.recovery_id,),
                    ),
                    (
                        "strategy",
                        "SELECT * FROM defensive_strategy_revisions "
                        "WHERE formation = ? AND layer_id = ?",
                        (current.formation, current.layer_id),
                    ),
                ):
                    result[table] = tuple(
                        tuple(row)
                        for row in connection.execute(
                            sql, parameters
                        ).fetchall()
                    )

                return result

            protected_before = protected_snapshot()

            timestamp = datetime.now(timezone.utc)

            if timestamp < current.updated_at:
                raise RuntimeError(
                    "Remediation transaction clock regression."
                )

            updated = replace(
                current,
                state=target_state,
                updated_at=timestamp,
                failure_reason=reason,
            )

            timestamp_text = timestamp.isoformat()

            next_entry = {
                "remediation_id": current.remediation_id,
                "transition_sequence": expected_sequence + 1,
                "previous_state": current.state.value,
                "new_state": target_state.value,
                "reason": reason,
                "actor_id": actor_id,
                "created_at": timestamp_text,
            }

            cursor = connection.execute(
                """
                UPDATE remediation_journal
                SET state = ?,
                    updated_at = ?,
                    failure_reason = ?
                WHERE remediation_id = ?
                  AND state = ?
                """,
                (
                    target_state.value,
                    timestamp_text,
                    reason,
                    current.remediation_id,
                    current.state.value,
                ),
            )

            if cursor.rowcount != 1:
                raise RuntimeError(
                    "Remediation failure journal write failed."
                )

            columns = ", ".join(next_entry)
            placeholders = ", ".join("?" for _ in next_entry)

            cursor = connection.execute(
                f"INSERT INTO remediation_state_history ({columns}) "
                f"VALUES ({placeholders})",
                tuple(next_entry.values()),
            )

            if cursor.rowcount != 1:
                raise RuntimeError(
                    "Remediation failure history write failed."
                )

            if release_operation_claims(
                connection, "ACRR", current.remediation_id
            ) is not True:
                raise RuntimeError(
                    "Remediation failure ownership release failed."
                )

            persisted, persisted_history = (
                self._read_validated_remediation(
                    connection, current.remediation_id
                )
            )

            if persisted != updated:
                raise RuntimeError(
                    "Remediation failure readback mismatch."
                )

            if persisted_history != history + (next_entry,):
                raise RuntimeError(
                    "Remediation failure history mismatch."
                )

            self._validate_acrr_preparation_baseline(
                connection, persisted, context
            )

            if protected_snapshot() != protected_before:
                raise RuntimeError(
                    "Protected remediation baseline changed."
                )

            if restricted_operation_components(
                connection, (current.component_id,)
            ):
                raise RuntimeError(
                    "Unexpected residual operation restriction."
                )

            connection.execute(f"RELEASE SAVEPOINT {savepoint}")

            return persisted

        except BaseException:
            connection.execute(
                f"ROLLBACK TO SAVEPOINT {savepoint}"
            )
            connection.execute(
                f"RELEASE SAVEPOINT {savepoint}"
            )
            raise

    def _persist_verification_evidence(
        self,
        connection,
        *,
        expected_record,
        expected_sequence,
        evidence,
        context,
        expected_verification_run_id,
        expected_configuration_digest,
    ):
        """Persist structurally validated verification evidence.

        The caller must own a BEGIN IMMEDIATE transaction and
        independently authenticate the verifier and evidence,
        authorize submission, and establish the expected run,
        configuration digest and applicable policy.

        This private persistence primitive does not authenticate
        attestations or verify the underlying evidence contents.
        It does not advance lifecycle state, grant authorization,
        restore trust, release ownership or commit transactions.
        """
        from dataclasses import fields, replace
        from backend.app.models.acrr_models import (
            RemediationRecord,
            RemediationState,
            TrustVerificationResult,
        )
        from backend.app.core.trust_generation import (
            validate_evidence_generation,
            require_operational_generation_capacity,
        )

        if not connection.in_transaction:
            raise RuntimeError(
                "Active verification write transaction required."
            )

        if connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] != 1:
            raise RuntimeError("Foreign-key enforcement required.")

        if type(expected_record) is not RemediationRecord:
            raise ValueError("Expected a remediation record snapshot.")

        if type(evidence) is not TrustVerificationResult:
            raise ValueError("Expected a TrustVerificationResult.")

        if (
            type(expected_sequence) is not int
            or not 1 <= expected_sequence <= (1 << 63) - 1
        ):
            raise ValueError("Invalid expected history sequence.")

        # Revalidate the supplied immutable model and reject
        # noncanonical text before crossing the SQLite boundary.
        evidence = replace(evidence)

        identifiers = (
            "verification_id",
            "verification_run_id",
            "remediation_id",
            "component_id",
            "active_component_id",
            "verifier_id",
            "attestation_key_id",
            "attestation",
            "policy_version",
        )

        for name in identifiers:
            value = getattr(evidence, name)

            if (
                type(value) is not str
                or not value
                or value != value.strip()
                or chr(0) in value
            ):
                raise ValueError(
                    f"Invalid evidence identifier: {name}."
                )

            value.encode("utf-8")

        if (
            type(evidence.details) is not str
            or chr(0) in evidence.details
        ):
            raise ValueError("Invalid verification details.")

        evidence.details.encode("utf-8")

        for name in ("configuration_digest", "evidence_digest"):
            if type(getattr(evidence, name)) is not str:
                raise ValueError(
                    f"Invalid evidence digest: {name}."
                )

        savepoint = "verification_evidence_" + uuid.uuid4().hex

        connection.execute(f"SAVEPOINT {savepoint}")

        try:
            current, history = self._read_validated_remediation(
                connection,
                expected_record.remediation_id,
            )

            if current is None:
                raise PermissionError("Remediation record is missing.")

            if current != expected_record:
                raise PermissionError("Stale remediation record.")

            if len(history) != expected_sequence:
                raise PermissionError("Stale remediation history sequence.")

            if current.state is not RemediationState.VERIFYING:
                raise PermissionError(
                    "Evidence persistence requires VERIFYING state."
                )

            validate_evidence_generation(
                current,
                evidence,
                context,
                expected_verification_run_id=(
                    expected_verification_run_id
                ),
                expected_configuration_digest=(
                    expected_configuration_digest
                ),
            )

            require_operational_generation_capacity(context)

            require_operation_claims(
                connection, "ACRR", current.remediation_id
            )

            self._validate_acrr_preparation_baseline(
                connection, current, context
            )

            timestamp = datetime.now(timezone.utc)

            if timestamp < current.updated_at:
                raise RuntimeError(
                    "Verification transaction clock regression."
                )

            if not (
                current.updated_at
                <= evidence.verified_at
                <= timestamp
                < evidence.expires_at
            ):
                raise PermissionError(
                    "Evidence is outside its permitted time window."
                )

            table = "remediation_verification_evidence"

            duplicate = connection.execute(
                f"""
                SELECT 1 FROM {table}
                WHERE verification_id = ?
                OR (
                    remediation_id = ?
                    AND verification_run_id = ?
                    AND verification_type = ?
                )
                """,
                (
                    evidence.verification_id,
                    evidence.remediation_id,
                    evidence.verification_run_id,
                    evidence.verification_type.value,
                ),
            ).fetchone()

            if duplicate is not None:
                raise PermissionError(
                    "Verification evidence already exists."
                )

            # Preserve every existing evidence record and all
            # operation state owned by this persistence boundary.
            def protected_snapshot():
                tables = (
                    "security_components",
                    "recovery_journal",
                    "remediation_journal",
                    "remediation_state_history",
                    "component_operation_claims",
                    "defensive_strategy_revisions",
                    "remediation_approvals",
                )

                return {
                    name: tuple(sorted(
                        (
                            tuple(row)
                            for row in connection.execute(
                                f"SELECT * FROM {name}"
                            )
                        ),
                        key=repr,
                    ))
                    for name in tables
                }

            def existing_evidence_snapshot():
                return tuple(
                    tuple(row)
                    for row in connection.execute(
                        f"""
                        SELECT * FROM {table}
                        WHERE verification_id != ?
                        ORDER BY verification_id
                        """,
                        (evidence.verification_id,),
                    )
                )

            protected_before = protected_snapshot()
            existing_before = existing_evidence_snapshot()

            values = {
                field.name: getattr(evidence, field.name)
                for field in fields(TrustVerificationResult)
            }

            values["verification_type"] = evidence.verification_type.value
            values["result"] = evidence.result.value
            values["verified_at"] = evidence.verified_at.isoformat()
            values["expires_at"] = evidence.expires_at.isoformat()

            columns = ", ".join(values)
            placeholders = ", ".join("?" for _ in values)

            cursor = connection.execute(
                f"INSERT INTO {table} ({columns}) "
                f"VALUES ({placeholders})",
                tuple(values.values()),
            )

            if cursor.rowcount != 1:
                raise RuntimeError(
                    "Verification evidence insertion failed."
                )

            persisted = connection.execute(
                f"SELECT * FROM {table} WHERE verification_id = ?",
                (evidence.verification_id,),
            ).fetchone()

            if persisted is None or dict(persisted) != values:
                raise RuntimeError(
                    "Verification evidence readback mismatch."
                )

            persisted_record, persisted_history = (
                self._read_validated_remediation(
                    connection, current.remediation_id
                )
            )

            if (
                persisted_record != current
                or persisted_history != history
            ):
                raise RuntimeError(
                    "Remediation changed during evidence persistence."
                )

            require_operation_claims(
                connection, "ACRR", current.remediation_id
            )

            self._validate_acrr_preparation_baseline(
                connection, current, context
            )

            if protected_snapshot() != protected_before:
                raise RuntimeError(
                    "Protected state changed during evidence persistence."
                )

            if existing_evidence_snapshot() != existing_before:
                raise RuntimeError(
                    "Existing verification evidence changed."
                )

            if datetime.now(timezone.utc) >= evidence.expires_at:
                raise PermissionError(
                    "Evidence expired during persistence."
                )

            connection.execute(f"RELEASE SAVEPOINT {savepoint}")

            return evidence

        except BaseException:
            connection.execute(
                f"ROLLBACK TO SAVEPOINT {savepoint}"
            )
            connection.execute(
                f"RELEASE SAVEPOINT {savepoint}"
            )
            raise

    def _read_validated_verification_evidence(
        self,
        connection,
        remediation_id,
        *,
        verification_run_id=None,
    ):
        """Read historical evidence inside a caller transaction.

        This method validates structural integrity and historical
        remediation bindings. It does not establish current
        evidence eligibility, authenticate attestations, or
        authorize any operational security action.

        Expired and unsuccessful evidence remains retrievable.
        """
        from backend.app.models.acrr_models import (
            TrustVerificationResult,
            VerificationType,
            VerificationOutcome,
        )

        def validate_identifier(value):
            if (
                type(value) is not str
                or not value
                or value != value.strip()
                or chr(0) in value
            ):
                raise ValueError("Invalid verification retrieval identity.")

            value.encode("utf-8")

        validate_identifier(remediation_id)

        if verification_run_id is not None:
            validate_identifier(verification_run_id)

        if not connection.in_transaction:
            raise RuntimeError(
                "Active verification read transaction required."
            )

        record, _ = self._read_validated_remediation(
            connection, remediation_id
        )

        rows = connection.execute(
            """
            SELECT * FROM remediation_verification_evidence
            WHERE remediation_id = ?
            ORDER BY verification_run_id,
                     verification_type,
                     verification_id
            """,
            (remediation_id,),
        ).fetchall()

        if record is None:
            if rows:
                raise RuntimeError(
                    "Verification evidence has no parent remediation."
                )

            return ()

        def timestamp(value):
            if type(value) is not str:
                raise ValueError("Invalid persisted evidence timestamp.")

            parsed = datetime.fromisoformat(value)

            if (
                parsed.tzinfo is None
                or parsed.utcoffset()
                != timezone.utc.utcoffset(parsed)
            ):
                raise ValueError("Expected UTC evidence timestamp.")

            return parsed

        identifiers = (
            "verification_id",
            "verification_run_id",
            "remediation_id",
            "component_id",
            "active_component_id",
            "verifier_id",
            "attestation_key_id",
            "attestation",
            "policy_version",
        )

        binding_fields = (
            "remediation_id",
            "component_id",
            "active_component_id",
            "component_generation",
            "active_component_generation",
            "strategy_generation",
            "policy_version",
        )

        validated = []
        seen_ids = set()
        seen_categories = set()

        try:
            for row in rows:
                fields = dict(row)

                for name in identifiers:
                    validate_identifier(fields[name])

                if (
                    type(fields["details"]) is not str
                    or chr(0) in fields["details"]
                ):
                    raise ValueError("Invalid persisted evidence details.")

                fields["details"].encode("utf-8")

                for name in (
                    "configuration_digest",
                    "evidence_digest",
                ):
                    if type(fields[name]) is not str:
                        raise ValueError("Invalid persisted evidence digest.")

                fields["verification_type"] = VerificationType(
                    fields["verification_type"]
                )

                fields["result"] = VerificationOutcome(
                    fields["result"]
                )

                fields["verified_at"] = timestamp(
                    fields["verified_at"]
                )

                fields["expires_at"] = timestamp(
                    fields["expires_at"]
                )

                evidence = TrustVerificationResult(**fields)

                for name in binding_fields:
                    if getattr(evidence, name) != getattr(record, name):
                        raise ValueError(
                            f"Historical evidence binding mismatch: {name}."
                        )

                if evidence.verified_at < record.created_at:
                    raise ValueError(
                        "Evidence predates its remediation operation."
                    )

                category_key = (
                    evidence.verification_run_id,
                    evidence.verification_type,
                )

                if (
                    evidence.verification_id in seen_ids
                    or category_key in seen_categories
                ):
                    raise ValueError("Duplicate durable evidence identity.")

                seen_ids.add(evidence.verification_id)
                seen_categories.add(category_key)

                if (
                    verification_run_id is None
                    or evidence.verification_run_id
                    == verification_run_id
                ):
                    validated.append(evidence)

            return tuple(validated)

        except (
            TypeError,
            ValueError,
            KeyError,
            OverflowError,
        ) as exc:
            raise RuntimeError(
                "Invalid durable verification evidence."
            ) from exc

    def get_verification_evidence(
        self,
        remediation_id,
        *,
        verification_run_id=None,
    ):
        """Return detached, structurally validated historical evidence.

        The returned tuple is not an authorization or an assertion
        that any result is currently eligible for reintegration.
        """
        connection = self._connect()

        try:
            connection.execute("BEGIN")

            evidence = self._read_validated_verification_evidence(
                connection,
                remediation_id,
                verification_run_id=verification_run_id,
            )

            connection.commit()

            return evidence

        except BaseException:
            connection.rollback()
            raise

        finally:
            connection.close()

    def _validate_current_verification_evidence(
        self,
        connection,
        *,
        expected_record,
        expected_sequence,
        context,
        expected_verification_run_id,
        expected_configuration_digest,
    ):
        """Validate current evidence metadata in a caller transaction.

        The caller must establish authoritative policy, configuration
        and verification-run expectations independently.

        This method does not authenticate attestations, establish
        verifier independence, require complete category coverage,
        authorize approval or restore component trust.

        A successful result is valid only for the checked transaction
        snapshot and time. Operational callers must revalidate all
        security conditions within the final authorization transaction.

        The method never writes, commits or rolls back the caller
        transaction.
        """
        from dataclasses import replace
        from backend.app.models.acrr_models import (
            RemediationRecord,
            RemediationState,
            VerificationOutcome,
        )
        from backend.app.core.trust_generation import (
            TrustGenerationContext,
            validate_remediation_generation,
            validate_evidence_generation,
            require_operational_generation_capacity,
            _require_canonical_identifier,
            _require_canonical_digest,
        )

        if not connection.in_transaction:
            raise RuntimeError(
                "Active evidence validation transaction required."
            )

        if connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0] != 1:
            raise RuntimeError("Foreign-key enforcement required.")

        if type(expected_record) is not RemediationRecord:
            raise ValueError("Expected a remediation record snapshot.")

        if type(context) is not TrustGenerationContext:
            raise ValueError("Expected a TrustGenerationContext.")

        if (
            type(expected_sequence) is not int
            or not 1 <= expected_sequence <= (1 << 63) - 1
        ):
            raise ValueError("Invalid expected history sequence.")

        _require_canonical_identifier(
            expected_verification_run_id,
            "expected_verification_run_id",
        )

        _require_canonical_digest(
            expected_configuration_digest,
            "expected_configuration_digest",
        )

        # Revalidate immutable supplied snapshots before use.
        expected_record = replace(expected_record)
        context = replace(context)

        current, history = self._read_validated_remediation(
            connection, expected_record.remediation_id
        )

        if current is None:
            raise PermissionError("Remediation record is missing.")

        if current != expected_record:
            raise PermissionError("Stale remediation record.")

        if len(history) != expected_sequence:
            raise PermissionError("Stale remediation history sequence.")

        if current.state is not RemediationState.VERIFYING:
            raise PermissionError(
                "Current evidence validation requires VERIFYING state."
            )

        validate_remediation_generation(current, context)

        require_operational_generation_capacity(context)

        require_operation_claims(
            connection, "ACRR", current.remediation_id
        )

        self._validate_acrr_preparation_baseline(
            connection, current, context
        )

        evidence_records = (
            self._read_validated_verification_evidence(
                connection,
                current.remediation_id,
                verification_run_id=expected_verification_run_id,
            )
        )

        if not evidence_records:
            raise PermissionError(
                "Expected verification run has no evidence."
            )

        assessment_time = datetime.now(timezone.utc)

        if assessment_time < current.updated_at:
            raise RuntimeError("Evidence validation clock regression.")

        for evidence in evidence_records:
            validate_evidence_generation(
                current,
                evidence,
                context,
                expected_verification_run_id=(
                    expected_verification_run_id
                ),
                expected_configuration_digest=(
                    expected_configuration_digest
                ),
            )

            if not (
                current.updated_at
                <= evidence.verified_at
                <= assessment_time
                < evidence.expires_at
            ):
                raise PermissionError(
                    "Evidence is outside the current verification interval."
                )

            if evidence.result is not VerificationOutcome.PASSED:
                raise PermissionError(
                    "Current verification evidence is not successful."
                )

        # Recheck durable operation bindings before returning.
        persisted, persisted_history = (
            self._read_validated_remediation(
                connection, current.remediation_id
            )
        )

        if persisted != current or persisted_history != history:
            raise RuntimeError(
                "Remediation changed during evidence validation."
            )

        require_operation_claims(
            connection, "ACRR", current.remediation_id
        )

        self._validate_acrr_preparation_baseline(
            connection, current, context
        )

        final_time = datetime.now(timezone.utc)

        if final_time < assessment_time:
            raise RuntimeError("Evidence validation clock regression.")

        if any(
            final_time >= evidence.expires_at
            for evidence in evidence_records
        ):
            raise PermissionError(
                "Evidence expired during current validation."
            )

        return evidence_records

    def _validate_complete_verification_run(
        self,
        connection,
        *,
        expected_record,
        expected_sequence,
        context,
        expected_verification_run_id,
        expected_configuration_digest,
    ):
        """Validate complete current verification metadata.

        All six prototype verification categories are mandatory.
        Callers cannot reduce the required category set.

        The caller must independently establish authoritative
        policy, configuration and verification-run expectations,
        authenticate attestations and establish verifier authority.

        This method does not authorize approval, reintegration,
        lifecycle progression or trust restoration.

        It never writes, commits or rolls back the caller
        transaction.
        """
        from backend.app.models.acrr_models import (
            VerificationType,
            VerificationOutcome,
        )

        required_categories = frozenset({
            VerificationType.CONFIGURATION_INTEGRITY,
            VerificationType.SOFTWARE_INTEGRITY,
            VerificationType.CREDENTIAL_SECURITY,
            VerificationType.ISOLATION_VERIFICATION,
            VerificationType.FUNCTIONAL_HEALTH,
            VerificationType.SECURITY_ASSESSMENT,
        })

        evidence_records = (
            self._validate_current_verification_evidence(
                connection,
                expected_record=expected_record,
                expected_sequence=expected_sequence,
                context=context,
                expected_verification_run_id=(
                    expected_verification_run_id
                ),
                expected_configuration_digest=(
                    expected_configuration_digest
                ),
            )
        )

        actual_categories = frozenset(
            item.verification_type
            for item in evidence_records
        )

        if (
            len(evidence_records) != len(required_categories)
            or actual_categories != required_categories
        ):
            raise PermissionError(
                "Verification run is incomplete or inconsistent."
            )

        if len({
            item.verification_id for item in evidence_records
        }) != len(required_categories):
            raise PermissionError(
                "Duplicate verification evidence identity."
            )

        if any(
            item.verification_run_id
            != expected_verification_run_id
            for item in evidence_records
        ):
            raise PermissionError(
                "Verification run identity mismatch."
            )

        if any(
            item.result is not VerificationOutcome.PASSED
            for item in evidence_records
        ):
            raise PermissionError(
                "Verification run contains unsuccessful evidence."
            )

        final_time = datetime.now(timezone.utc)

        if final_time < expected_record.updated_at:
            raise RuntimeError(
                "Verification completeness clock regression."
            )

        if any(
            not (
                expected_record.updated_at
                <= item.verified_at
                <= final_time
                < item.expires_at
            )
            for item in evidence_records
        ):
            raise PermissionError(
                "Evidence is outside the current verification interval."
            )

        return evidence_records

    def get_operation_restrictions(self, *component_ids):
        """Return components restricted by durable operation ownership."""
        connection = self._connect()

        try:
            connection.execute("BEGIN")
            restricted = restricted_operation_components(
                connection, component_ids
            )
            connection.commit()
            return restricted
        except BaseException:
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
        *,
        expected_snapshots=None,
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

            if expected_snapshots is not None:
                if (
                    not isinstance(expected_snapshots, tuple)
                    or len(expected_snapshots) != 2
                ):
                    raise ValueError("Two recovery baselines required.")

                active, standby = expected_snapshots

                for baseline in expected_snapshots:
                    ComponentManager._validate_component(baseline)

                if (
                    active.component_id != active_component_id
                    or standby.component_id != standby_component_id
                    or active.role.value != "active"
                    or standby.role.value != "standby"
                    or active.standby_for is not None
                    or standby.standby_for != active_component_id
                    or active.status.value != previous_status
                    or previous_status not in (
                        "unavailable", "compromised", "fenced"
                    )
                    or standby.status.value != "healthy"
                    or standby.config_verified is not True
                    or active.function != standby.function
                    or any(
                        baseline.formation.value != formation
                        or baseline.layer_id != layer_id
                        or baseline.component_generation
                        >= (1 << 63) - 1
                        for baseline in expected_snapshots
                    )
                ):
                    raise ValueError("Invalid recovery intent baseline.")

                for baseline in expected_snapshots:
                    self._verify_transaction_row(
                        connection, "security_components",
                        "component_id", baseline.component_id,
                        self._transaction_component_fields(baseline),
                    )

            cursor = connection.execute(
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

            if cursor.rowcount != 1:
                raise RuntimeError("Recovery intent insertion failed.")

            participants = connection.execute(
                """
                SELECT COUNT(*) FROM security_components
                WHERE component_id IN (?, ?)
                """,
                (active_component_id, standby_component_id),
            ).fetchone()[0]

            if participants == 2:
                acquire_operation_claims(
                    connection, "ASLFR", recovery_id
                )
            else:
                # Compatibility for non-operational legacy journals.
                # Such records cannot authorize component transitions.
                if expected_snapshots is not None:
                    raise PermissionError(
                        "Recovery participants are not persisted."
                    )

                check_operation_conflicts(
                    connection, "ASLFR", recovery_id
                )

            self._verify_transaction_row(
                connection, "recovery_journal",
                "recovery_id", recovery_id,
                {
                    "recovery_id": recovery_id,
                    "active_component_id": active_component_id,
                    "standby_component_id": standby_component_id,
                    "formation": formation,
                    "layer_id": layer_id,
                    "previous_status": previous_status,
                    "state": "PREPARED",
                    "reason": reason,
                    "created_at": timestamp,
                    "updated_at": timestamp,
                },
            )

            connection.commit()
            return True

        except sqlite3.IntegrityError as exc:
            connection.rollback()
            raise ValueError(
                "Recovery record already exists or violates database constraints"
            ) from exc

        except BaseException:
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

    def mark_recovery_requires_reconciliation(
        self,
        recovery_id: str,
        *,
        active_component_id: str,
        standby_component_id: str,
        formation: str,
        layer_id: int,
        previous_status: str,
    ) -> str:
        """Classify and conservatively mark uncertain recovery.

        Classification and any PREPARED-to-reconciliation
        transition occur within one SQLite transaction.

        The supplied recovery identity, participant ownership,
        formation, layer and previous status must match the
        durable recovery intent.

        Returns:
            REQUIRES_RECONCILIATION:
                The unresolved intent was marked or already
                required reconciliation.

            COMPLETED or ABORTED:
                The existing terminal journal was preserved.

            MISSING:
                No matching recovery ID exists. No journal
                record was fabricated.

        A terminal classification does not establish current
        component consistency or authorize restriction clearance.

        This operation never retries recovery, modifies component
        snapshots, advances generations, restores configuration
        trust, or clears component restrictions.
        """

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
                    "without surrounding whitespace."
                )

        if active_component_id == standby_component_id:

            raise ValueError(
                "Recovery participant IDs must be different."
            )

        if (
            not isinstance(formation, str)
            or formation not in ("primary", "secondary")
        ):

            raise ValueError(
                "Invalid recovery formation."
            )

        if (
            not isinstance(layer_id, int)
            or isinstance(layer_id, bool)
            or not 1 <= layer_id <= 8
        ):

            raise ValueError(
                "Recovery layer must be an integer between 1 and 8."
            )

        if (
            not isinstance(previous_status, str)
            or previous_status not in (
                "unavailable",
                "compromised",
                "fenced",
            )
        ):

            raise ValueError(
                "Invalid ASLFR previous component status."
            )

        expected_identity = {
            "recovery_id": recovery_id,
            "active_component_id": active_component_id,
            "standby_component_id": standby_component_id,
            "formation": formation,
            "layer_id": layer_id,
            "previous_status": previous_status,
        }

        with self._lock:

            connection = self._connect()

            try:

                connection.execute("BEGIN IMMEDIATE")

                journal = connection.execute(
                    """
                    SELECT
                        recovery_id,
                        active_component_id,
                        standby_component_id,
                        formation,
                        layer_id,
                        previous_status,
                        state
                    FROM recovery_journal
                    WHERE recovery_id = ?
                    """,
                    (recovery_id,),
                ).fetchone()

                if journal is None:

                    connection.commit()

                    return "MISSING"

                mismatched_fields = [
                    field
                    for field, expected_value
                    in expected_identity.items()
                    if journal[field] != expected_value
                ]

                if mismatched_fields:

                    raise ValueError(
                        "Recovery reconciliation identity mismatch: "
                        + ", ".join(mismatched_fields)
                    )

                current_state = journal["state"]

                # Preserve terminal records exactly.
                # Repeated reconciliation marking is read-only.

                if current_state in (
                    "COMPLETED",
                    "ABORTED",
                    "REQUIRES_RECONCILIATION",
                ):

                    connection.commit()

                    return current_state

                if current_state != "PREPARED":

                    raise ValueError(
                        "Invalid recovery journal state "
                        "for reconciliation."
                    )

                timestamp = datetime.now(
                    timezone.utc
                ).isoformat()

                cursor = connection.execute(
                    """
                    UPDATE recovery_journal
                    SET state = ?, updated_at = ?
                    WHERE recovery_id = ?
                      AND state = 'PREPARED'
                    """,
                    (
                        "REQUIRES_RECONCILIATION",
                        timestamp,
                        recovery_id,
                    ),
                )

                if cursor.rowcount != 1:

                    raise RuntimeError(
                        "Recovery reconciliation transition "
                        "was not applied."
                    )

                self._verify_transaction_row(
                    connection, "recovery_journal",
                    "recovery_id", recovery_id,
                    {
                        **expected_identity,
                        "state": "REQUIRES_RECONCILIATION",
                        "updated_at": timestamp,
                    },
                )

                connection.commit()

                return "REQUIRES_RECONCILIATION"

            except BaseException:

                connection.rollback()

                raise

            finally:

                connection.close()


    def update_recovery_state(
        self,
        recovery_id: str,
        new_state: str,
    ) -> bool:
        """Safely update a recovery journal state.

        Terminal outcomes require an atomic component transition.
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

            cursor = connection.execute(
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

            if cursor.rowcount != 1:
                raise RuntimeError("Recovery journal update failed.")

            self._verify_transaction_row(
                connection, "recovery_journal",
                "recovery_id", recovery_id,
                {"state": new_state, "updated_at": timestamp},
            )

            connection.commit()
            return True

        except BaseException:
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
    def _validate_strategy_revision_identity(
        formation: str,
        layer_id: int,
    ) -> None:
        """Validate an independent formation-layer revision identity."""

        if (
            type(formation) is not str
            or formation not in ("primary", "secondary")
        ):
            raise ValueError(
                "Strategy revision formation must be "
                "'primary' or 'secondary'."
            )

        if (
            type(layer_id) is not int
            or not 1 <= layer_id <= 8
        ):
            raise ValueError(
                "Strategy revision layer_id must be "
                "an integer between 1 and 8."
            )

    @staticmethod
    def _validate_strategy_generation(
        generation: int,
    ) -> None:
        """Validate a SQLite-compatible strategy generation."""

        if (
            type(generation) is not int
            or not 0 <= generation <= MAX_STRATEGY_GENERATION
        ):
            raise ValueError(
                "strategy_generation must be a non-negative "
                "SQLite-compatible integer."
            )

    @staticmethod
    def _next_strategy_generation(
        generation: int,
    ) -> int:
        """Advance a strategy generation without integer overflow."""

        EventStore._validate_strategy_generation(generation)

        if generation == MAX_STRATEGY_GENERATION:
            raise OverflowError(
                "Strategy generation has reached its maximum value."
            )

        return generation + 1

    @staticmethod
    def _validate_strategy_binding(
        active_strategy_id: str | None,
        configuration_digest: str | None,
    ) -> None:
        """Validate a complete strategy binding or an unknown binding.

        A valid binding identifies a revision configuration.
        It does not independently establish operational trust.
        """

        if (
            active_strategy_id is None
            and configuration_digest is None
        ):
            return

        if (
            active_strategy_id is None
            or configuration_digest is None
        ):
            raise ValueError(
                "Strategy identity and configuration digest "
                "must either both be present or both be absent."
            )

        if (
            type(active_strategy_id) is not str
            or not active_strategy_id.strip()
            or active_strategy_id != active_strategy_id.strip()
            or "\x00" in active_strategy_id
        ):
            raise ValueError(
                "active_strategy_id must be a non-empty canonical "
                "string without surrounding whitespace or NUL characters."
            )

        if (
            type(configuration_digest) is not str
            or len(configuration_digest) != 64
            or any(
                character not in "0123456789abcdef"
                for character in configuration_digest
            )
        ):
            raise ValueError(
                "configuration_digest must contain exactly "
                "64 lowercase hexadecimal characters."
            )


    @staticmethod
    def _decode_strategy_revision(
        row: sqlite3.Row,
    ) -> dict:
        """Validate and return a detached strategy revision snapshot.

        A persisted revision identifies a configuration binding.
        It does not establish operational readiness or trust.
        """

        revision = dict(row)

        expected_fields = {
            "formation",
            "layer_id",
            "strategy_generation",
            "active_strategy_id",
            "configuration_digest",
            "updated_at",
        }

        if set(revision) != expected_fields:
            raise ValueError(
                "Invalid persisted strategy revision fields."
            )

        EventStore._validate_strategy_revision_identity(
            revision["formation"],
            revision["layer_id"],
        )

        EventStore._validate_strategy_generation(
            revision["strategy_generation"]
        )

        EventStore._validate_strategy_binding(
            revision["active_strategy_id"],
            revision["configuration_digest"],
        )

        if (
            revision["strategy_generation"] == 0
            and revision["active_strategy_id"] is not None
        ):
            raise ValueError(
                "Strategy generation zero cannot contain "
                "an established strategy binding."
            )

        updated_at = revision["updated_at"]

        if (
            type(updated_at) is not str
            or not updated_at.strip()
            or updated_at != updated_at.strip()
        ):
            raise ValueError(
                "Invalid persisted strategy revision timestamp."
            )

        try:
            timestamp = datetime.fromisoformat(updated_at)

        except ValueError as exc:
            raise ValueError(
                "Invalid persisted strategy revision timestamp."
            ) from exc

        if (
            timestamp.tzinfo is None
            or timestamp.utcoffset()
            != timezone.utc.utcoffset(None)
        ):
            raise ValueError(
                "Strategy revision timestamp must be "
                "timezone-aware UTC."
            )

        return revision

    def require_operational_strategy_revision(
        self,
        formation: str,
        layer_id: int,
        *,
        expected_generation: int,
        active_strategy_id: str,
        configuration_digest: str,
    ) -> dict:
        """Require a matching, established, non-exhausted revision.

        Read the current durable strategy revision rather than
        authorizing a caller-supplied historical snapshot.

        This is a point-in-time eligibility check. It does not
        reserve operation ownership, establish strategy readiness,
        authenticate configuration provenance, or replace a final
        transactional generation comparison.
        """

        self._validate_strategy_revision_identity(
            formation,
            layer_id,
        )

        self._validate_strategy_generation(
            expected_generation
        )

        self._validate_strategy_binding(
            active_strategy_id,
            configuration_digest,
        )

        if active_strategy_id is None:
            raise ValueError(
                "Operational strategy binding must be established."
            )

        try:
            revision = self.get_strategy_revision(
                formation,
                layer_id,
            )

            if revision is not None:
                if type(revision) is not dict:
                    raise ValueError(
                        "Invalid durable strategy revision result."
                    )

                revision = self._decode_strategy_revision(
                    revision
                )

                if (
                    revision["formation"] != formation
                    or revision["layer_id"] != layer_id
                ):
                    raise ValueError(
                        "Durable strategy revision identity mismatch."
                    )

        except Exception as exc:
            raise PermissionError(
                "Strategy eligibility could not be "
                "established from durable state."
            ) from exc

        if revision is None:
            raise PermissionError(
                "Operational strategy revision is missing."
            )

        if (
            revision["strategy_generation"]
            == MAX_STRATEGY_GENERATION
        ):
            raise PermissionError(
                "Strategy generation exhausted."
            )

        if revision["active_strategy_id"] is None:
            raise PermissionError(
                "Operational strategy binding is unknown."
            )

        if (
            revision["strategy_generation"]
            != expected_generation
        ):
            raise PermissionError(
                "Operational strategy generation mismatch."
            )

        if (
            revision["active_strategy_id"] != active_strategy_id
            or revision["configuration_digest"]
            != configuration_digest
        ):
            raise PermissionError(
                "Operational strategy binding mismatch."
            )

        return revision

    def get_strategy_revision(
        self,
        formation: str,
        layer_id: int,
    ) -> dict | None:
        """Retrieve one authoritative strategy revision.

        Return None when no durable revision exists.
        Never initialize, advance, or modify a revision.
        """

        self._validate_strategy_revision_identity(
            formation,
            layer_id,
        )

        with self._lock:

            connection = self._connect()

            try:

                row = connection.execute("""
                    SELECT
                        formation,
                        layer_id,
                        strategy_generation,
                        active_strategy_id,
                        configuration_digest,
                        updated_at
                    FROM defensive_strategy_revisions
                    WHERE formation = ?
                    AND layer_id = ?
                """, (
                    formation,
                    layer_id,
                )).fetchone()

                if row is None:
                    return None

                return self._decode_strategy_revision(row)

            finally:

                connection.close()

    def get_strategy_revisions(self) -> list[dict]:
        """Retrieve all existing strategy revisions.

        Return detached snapshots ordered by formation and layer.
        Missing revision identities are not synthesized.
        """

        with self._lock:

            connection = self._connect()

            try:

                rows = connection.execute("""
                    SELECT
                        formation,
                        layer_id,
                        strategy_generation,
                        active_strategy_id,
                        configuration_digest,
                        updated_at
                    FROM defensive_strategy_revisions
                    ORDER BY formation, layer_id
                """).fetchall()

                return [
                    self._decode_strategy_revision(row)
                    for row in rows
                ]

            finally:

                connection.close()


    def initialize_strategy_revision(
        self,
        formation: str,
        layer_id: int,
    ) -> dict:
        """Establish a durable generation-zero strategy revision.

        Initialization is idempotent. An existing revision,
        including an established or invalidated binding,
        is validated and returned without modification.

        An initialized revision does not establish operational
        readiness, configuration integrity, or strategy trust.
        """

        self._validate_strategy_revision_identity(
            formation,
            layer_id,
        )

        with self._lock:

            connection = self._connect()

            try:

                connection.execute("BEGIN IMMEDIATE")

                row = connection.execute("""
                    SELECT
                        formation,
                        layer_id,
                        strategy_generation,
                        active_strategy_id,
                        configuration_digest,
                        updated_at
                    FROM defensive_strategy_revisions
                    WHERE formation = ?
                    AND layer_id = ?
                """, (
                    formation,
                    layer_id,
                )).fetchone()

                if row is not None:

                    revision = self._decode_strategy_revision(
                        row
                    )

                    connection.commit()

                    return revision

                updated_at = datetime.now(
                    timezone.utc
                ).isoformat()

                cursor = connection.execute("""
                    INSERT INTO defensive_strategy_revisions (
                        formation,
                        layer_id,
                        strategy_generation,
                        active_strategy_id,
                        configuration_digest,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    formation,
                    layer_id,
                    0,
                    None,
                    None,
                    updated_at,
                ))

                if cursor.rowcount != 1:
                    raise RuntimeError(
                        "Strategy revision initialization "
                        "was not applied."
                    )

                inserted_row = connection.execute("""
                    SELECT
                        formation,
                        layer_id,
                        strategy_generation,
                        active_strategy_id,
                        configuration_digest,
                        updated_at
                    FROM defensive_strategy_revisions
                    WHERE formation = ?
                    AND layer_id = ?
                """, (
                    formation,
                    layer_id,
                )).fetchone()

                if inserted_row is None:
                    raise RuntimeError(
                        "Initialized strategy revision "
                        "could not be retrieved."
                    )

                revision = self._decode_strategy_revision(
                    inserted_row
                )

                expected_revision = {
                    "formation": formation,
                    "layer_id": layer_id,
                    "strategy_generation": 0,
                    "active_strategy_id": None,
                    "configuration_digest": None,
                    "updated_at": updated_at,
                }

                if revision != expected_revision:
                    raise RuntimeError(
                        "Initialized strategy revision "
                        "differs from the expected baseline."
                    )

                connection.commit()

                return revision

            except Exception:

                connection.rollback()

                raise

            finally:

                connection.close()


    def advance_strategy_revision(
        self,
        formation: str,
        layer_id: int,
        *,
        expected_generation: int,
        active_strategy_id: str | None,
        configuration_digest: str | None,
        force_advance: bool = False,
    ) -> dict:
        """Advance an existing durable strategy revision.

        Changes to the strategy identity or configuration digest
        advance the generation exactly once. Identical bindings
        preserve the existing revision unless advancement is
        explicitly forced.

        Missing revisions and stale generations are rejected.
        This method does not execute defensive strategies or
        independently establish operational configuration trust.
        """

        self._validate_strategy_revision_identity(
            formation,
            layer_id,
        )

        self._validate_strategy_generation(
            expected_generation
        )

        self._validate_strategy_binding(
            active_strategy_id,
            configuration_digest,
        )

        if type(force_advance) is not bool:
            raise ValueError(
                "force_advance must be a Boolean."
            )

        with self._lock:

            connection = self._connect()

            try:

                connection.execute("BEGIN IMMEDIATE")

                row = connection.execute("""
                    SELECT
                        formation,
                        layer_id,
                        strategy_generation,
                        active_strategy_id,
                        configuration_digest,
                        updated_at
                    FROM defensive_strategy_revisions
                    WHERE formation = ?
                    AND layer_id = ?
                """, (
                    formation,
                    layer_id,
                )).fetchone()

                if row is None:
                    raise ValueError(
                        "Strategy revision does not exist. "
                        "Initialize the revision before advancement."
                    )

                current = self._decode_strategy_revision(
                    row
                )

                current_generation = current[
                    "strategy_generation"
                ]

                if current_generation != expected_generation:
                    raise ValueError(
                        "Strategy generation mismatch: "
                        f"expected {expected_generation}, "
                        f"persisted {current_generation}."
                    )

                binding_changed = (
                    current["active_strategy_id"]
                    != active_strategy_id
                    or current["configuration_digest"]
                    != configuration_digest
                )

                if not binding_changed and not force_advance:

                    connection.commit()

                    return current

                next_generation = (
                    self._next_strategy_generation(
                        current_generation
                    )
                )

                updated_at = datetime.now(
                    timezone.utc
                ).isoformat()

                cursor = connection.execute("""
                    UPDATE defensive_strategy_revisions
                    SET
                        strategy_generation = ?,
                        active_strategy_id = ?,
                        configuration_digest = ?,
                        updated_at = ?
                    WHERE formation = ?
                    AND layer_id = ?
                    AND strategy_generation = ?
                """, (
                    next_generation,
                    active_strategy_id,
                    configuration_digest,
                    updated_at,
                    formation,
                    layer_id,
                    expected_generation,
                ))

                if cursor.rowcount != 1:
                    raise RuntimeError(
                        "Strategy revision advancement "
                        "was not applied."
                    )

                updated_row = connection.execute("""
                    SELECT
                        formation,
                        layer_id,
                        strategy_generation,
                        active_strategy_id,
                        configuration_digest,
                        updated_at
                    FROM defensive_strategy_revisions
                    WHERE formation = ?
                    AND layer_id = ?
                """, (
                    formation,
                    layer_id,
                )).fetchone()

                if updated_row is None:
                    raise RuntimeError(
                        "Advanced strategy revision "
                        "could not be retrieved."
                    )

                revision = self._decode_strategy_revision(
                    updated_row
                )

                expected_revision = {
                    "formation": formation,
                    "layer_id": layer_id,
                    "strategy_generation": next_generation,
                    "active_strategy_id": active_strategy_id,
                    "configuration_digest": configuration_digest,
                    "updated_at": updated_at,
                }

                if revision != expected_revision:
                    raise RuntimeError(
                        "Advanced strategy revision "
                        "differs from the expected snapshot."
                    )

                connection.commit()

                return revision

            except Exception:

                connection.rollback()

                raise

            finally:

                connection.close()


    @staticmethod
    def _component_value(value):
        """Return the string value of an enum or an existing string."""
        return value.value if hasattr(value, "value") else value


    @staticmethod
    def _validate_component_generation(generation: int) -> None:
        """Validate a SQLite-compatible component generation."""

        if (
            type(generation) is not int
            or not 0 <= generation <= MAX_COMPONENT_GENERATION
        ):
            raise ValueError(
                "component_generation must be a non-negative "
                "SQLite-compatible integer."
            )

    @staticmethod
    def _next_component_generation(generation: int) -> int:
        """Advance a generation without permitting integer overflow."""

        EventStore._validate_component_generation(generation)

        if generation == MAX_COMPONENT_GENERATION:
            raise OverflowError(
                "Component generation has reached its maximum value."
            )

        return generation + 1

    @staticmethod
    def _resolve_component_generation(
        expected_generation: int,
        persisted_generation: int,
        *,
        state_changed: bool,
        force_advance: bool = False,
    ) -> int:
        """Validate the expected revision and calculate its successor."""

        EventStore._validate_component_generation(expected_generation)
        EventStore._validate_component_generation(persisted_generation)

        if not isinstance(state_changed, bool):
            raise ValueError("state_changed must be a boolean.")

        if not isinstance(force_advance, bool):
            raise ValueError("force_advance must be a boolean.")

        if expected_generation != persisted_generation:
            raise ValueError(
                "Component generation mismatch: "
                f"expected {expected_generation}, "
                f"persisted {persisted_generation}."
            )

        if state_changed or force_advance:
            return EventStore._next_component_generation(
                persisted_generation
            )

        return persisted_generation



    @staticmethod
    def _verify_transaction_row(connection, table, key, value, expected):
        """Verify the authoritative row inside the current transaction."""
        if table not in ("security_components", "recovery_journal"):
            raise ValueError("Invalid verification table.")
        if key not in ("component_id", "recovery_id"):
            raise ValueError("Invalid verification key.")

        row = connection.execute(
            f"SELECT * FROM {table} WHERE {key} = ?",
            (value,),
        ).fetchone()

        if row is None or any(
            row[field] != desired
            for field, desired in expected.items()
        ):
            raise RuntimeError(
                f"Authoritative {table} readback mismatch."
            )

    def _transaction_component_fields(self, component):
        return {
            "component_id": component.component_id,
            "formation": self._component_value(component.formation),
            "layer_id": component.layer_id,
            "function": component.function,
            "role": self._component_value(component.role),
            "status": self._component_value(component.status),
            "standby_for": component.standby_for,
            "config_verified": int(component.config_verified),
            "component_generation": component.component_generation,
        }

    def _persist_component_snapshot(
        self,
        connection: sqlite3.Connection,
        component: SecurityComponent,
        *,
        allow_update: bool,
        invalidate_trust: bool = False,
        require_existing: bool = False,
        expected_snapshot: SecurityComponent | None = None,
    ) -> tuple[int, bool]:
        """Persist one snapshot inside a caller-owned transaction.

        Return the resulting generation and configuration trust.
        Do not commit, roll back, or modify the supplied component.
        """

        if not connection.in_transaction:
            raise RuntimeError(
                "Component persistence requires an active transaction."
            )

        if not isinstance(component, SecurityComponent):
            raise ValueError("Invalid security component.")

        if not isinstance(allow_update, bool):
            raise ValueError("allow_update must be a boolean.")

        if not isinstance(invalidate_trust, bool):
            raise ValueError("invalidate_trust must be a boolean.")

        if not isinstance(require_existing, bool):
            raise ValueError(
                "require_existing must be a boolean."
            )

        if require_existing and not allow_update:
            raise ValueError(
                "Update-only persistence requires allow_update."
            )

        if expected_snapshot is not None:

            if not require_existing:
                raise ValueError(
                    "Expected-snapshot validation requires "
                    "update-only persistence."
                )

            ComponentManager._validate_component(
                expected_snapshot
            )

            if (
                expected_snapshot.component_id
                != component.component_id
            ):
                raise ValueError(
                    "Expected snapshot component identity mismatch."
                )

            if (
                expected_snapshot.component_generation
                != component.component_generation
            ):
                raise ValueError(
                    "Expected snapshot generation mismatch."
                )

        expected_generation = component.component_generation
        self._validate_component_generation(expected_generation)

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
            type(layer_id) is not int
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

        ComponentManager._require_canonical_component_text(
            component_id, "component_id"
        )

        ComponentManager._require_canonical_component_text(
            function, "function"
        )

        if role == "standby":
            ComponentManager._require_canonical_component_text(
                standby_for, "standby_for"
            )

        unsafe_statuses = {
            "suspected_compromise",
            "compromised",
            "fenced",
        }

        if status in unsafe_statuses or invalidate_trust:
            config_verified = False

        existing = connection.execute(
            """
            SELECT *
            FROM security_components
            WHERE component_id = ?
            """,
            (component_id,),
        ).fetchone()

        if existing is None:
            if require_existing:
                raise ValueError(
                    "Persisted component snapshot is missing."
                )

            if expected_generation != 0:
                raise ValueError(
                    "New components must start at generation zero."
                )

            if invalidate_trust:
                raise ValueError(
                    "Trust invalidation requires an existing component."
                )

            committed_generation = 0
            updated_at = datetime.now(timezone.utc).isoformat()

            cursor = connection.execute(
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
                    updated_at,
                    component_generation
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    committed_generation,
                ),
            )

            if cursor.rowcount != 1:
                raise RuntimeError(
                    "Component insertion failed."
                )

        else:
            if not allow_update:
                raise ValueError(
                    f"Component already registered: {component_id}"
                )

            persisted_generation = existing[
                "component_generation"
            ]

            self._resolve_component_generation(
                expected_generation,
                persisted_generation,
                state_changed=False,
            )

            if expected_snapshot is not None:

                expected_fields = {
                    "component_id":
                        expected_snapshot.component_id,
                    "layer_id":
                        expected_snapshot.layer_id,
                    "formation":
                        expected_snapshot.formation.value,
                    "function":
                        expected_snapshot.function,
                    "role":
                        expected_snapshot.role.value,
                    "status":
                        expected_snapshot.status.value,
                    "standby_for":
                        expected_snapshot.standby_for,
                    "config_verified":
                        int(expected_snapshot.config_verified),
                    "component_generation":
                        expected_snapshot.component_generation,
                }

                mismatched_fields = [
                    field
                    for field, expected_value
                    in expected_fields.items()
                    if existing[field] != expected_value
                ]

                if mismatched_fields:
                    raise ValueError(
                        "Persisted component snapshot mismatch: "
                        + ", ".join(mismatched_fields)
                    )

            if (
                existing["layer_id"] != layer_id
                or existing["formation"] != formation
                or existing["function"] != function
            ):
                raise ValueError(
                    "Component topology cannot be modified "
                    "through an ordinary state update."
                )

            if (
                existing["role"] != role
                or existing["standby_for"] != standby_for
            ):
                raise ValueError(
                    "Role and standby ownership changes require "
                    "a controlled component transition."
                )

            validate_ordinary_status_transition(
                ComponentStatus(existing["status"]),
                ComponentStatus(status),
            )

            if existing["status"] in unsafe_statuses:
                config_verified = False

            if (
                config_verified
                and not existing["config_verified"]
            ):
                raise ValueError(
                    "Configuration trust restoration requires "
                    "an authorized trust-restoration operation."
                )

            state_changed = (
                existing["status"] != status
                or existing["config_verified"]
                != int(config_verified)
            )

            emergency = (
                invalidate_trust
                or status in unsafe_statuses
                or (
                    existing["status"] == status
                    and existing["config_verified"] == 1
                    and not config_verified
                )
            )

            if state_changed and not emergency:
                if restricted_operation_components(
                    connection, (component.component_id,)
                ):
                    raise PermissionError(
                        "Component has unresolved operation ownership."
                    )

                owner = connection.execute(
                    """
                    SELECT recovery_id FROM recovery_journal
                    WHERE state IN (
                        'PREPARED', 'REQUIRES_RECONCILIATION'
                    )
                    AND (
                        active_component_id = ?
                        OR standby_component_id = ?
                    )
                    LIMIT 1
                    """,
                    (component_id, component_id),
                ).fetchone()

                if owner is not None:
                    raise PermissionError(
                        "Ordinary mutation conflicts with "
                        "unresolved recovery ownership."
                    )

            updated_at = existing["updated_at"]

            committed_generation = (
                self._resolve_component_generation(
                    expected_generation,
                    persisted_generation,
                    state_changed=state_changed,
                    force_advance=invalidate_trust,
                )
            )

            if committed_generation != persisted_generation:
                updated_at = (
                    datetime.now(timezone.utc).isoformat()
                )

                cursor = connection.execute(
                    """
                    UPDATE security_components
                    SET status = ?,
                        config_verified = ?,
                        updated_at = ?,
                        component_generation = ?
                    WHERE component_id = ?
                      AND component_generation = ?
                    """,
                    (
                        status,
                        int(config_verified),
                        updated_at,
                        committed_generation,
                        component_id,
                        expected_generation,
                    ),
                )

                if cursor.rowcount != 1:
                    raise RuntimeError(
                        "Component generation comparison failed "
                        "during persistence."
                    )

        expected = self._transaction_component_fields(component)
        expected.update(
            component_generation=committed_generation,
            config_verified=int(config_verified),
            updated_at=updated_at,
        )

        self._verify_transaction_row(
            connection, "security_components",
            "component_id", component_id, expected,
        )

        return committed_generation, config_verified


    def store_component(
        self,
        component: SecurityComponent,
        *,
        allow_update: bool = True,
        invalidate_trust: bool = False,
        require_existing: bool = False,
        expected_snapshot: SecurityComponent | None = None,
    ) -> bool:
        """Persist one generation-aware component snapshot.

        When require_existing is True, reject missing records
        instead of implicitly registering a new component.

        When expected_snapshot is supplied, require the
        authoritative persisted state to match it before
        applying the requested mutation.
        """

        with self._lock:
            connection = self._connect()

            try:
                connection.execute("BEGIN IMMEDIATE")

                generation, verified = (
                    self._persist_component_snapshot(
                        connection,
                        component,
                        allow_update=allow_update,
                        invalidate_trust=invalidate_trust,
                        require_existing=require_existing,
                        expected_snapshot=expected_snapshot,
                    )
                )

                connection.commit()

            except BaseException:
                connection.rollback()
                raise

            finally:
                connection.close()

            component.component_generation = generation
            component.config_verified = verified

            return True


    def store_components(
        self,
        components,
        *,
        allow_update: bool = False,
    ) -> bool:
        """Persist generation-aware component snapshots atomically.

        All components share one transaction. Generations and trust
        values are published only after the entire batch commits.
        """

        if not isinstance(components, (list, tuple)) or not components:
            raise ValueError(
                "Components must be a non-empty list or tuple."
            )

        if not isinstance(allow_update, bool):
            raise ValueError("allow_update must be a boolean.")

        components = tuple(components)
        component_ids = set()

        for component in components:
            if not isinstance(component, SecurityComponent):
                raise TypeError(
                    "Expected SecurityComponent instances."
                )

            component_id = component.component_id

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

        with self._lock:
            connection = self._connect()
            committed_results = []

            try:
                connection.execute("BEGIN IMMEDIATE")

                for component in components:
                    generation, verified = (
                        self._persist_component_snapshot(
                            connection,
                            component,
                            allow_update=allow_update,
                        )
                    )

                    committed_results.append(
                        (component, generation, verified)
                    )

                connection.commit()

            except BaseException:
                connection.rollback()
                raise

            finally:
                connection.close()

            for component, generation, verified in committed_results:
                component.component_generation = generation
                component.config_verified = verified

            return True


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

                for row in rows:
                    self._validate_component_generation(
                        row["component_generation"]
                    )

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
                        "component_generation": row["component_generation"],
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
        *,
        expected_snapshots: tuple[SecurityComponent, SecurityComponent] | None = None,
    ) -> bool:
        """
        Atomically persist component snapshots and their recovery outcome.

        Both component records and the recovery journal transition
        are committed in one SQLite transaction.

        When expected_snapshots is supplied, require both
        authoritative pre-recovery snapshots to match the
        original component baselines before applying a
        PREPARED recovery transition.

        Terminal replay uses its existing validation contract
        and must not supply pre-recovery snapshots.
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

        expected_baselines = None

        if expected_snapshots is not None:

            if (
                not isinstance(expected_snapshots, (tuple, list))
                or len(expected_snapshots) != 2
            ):
                raise ValueError(
                    "Exactly two expected recovery snapshots are required."
                )

            expected_baselines = {}

            for baseline in expected_snapshots:

                ComponentManager._validate_component(baseline)

                baseline_id = baseline.component_id

                if baseline_id in expected_baselines:
                    raise ValueError(
                        "Duplicate expected recovery snapshot identity."
                    )

                expected_baselines[baseline_id] = {
                    "component_id": baseline_id,
                    "layer_id": baseline.layer_id,
                    "formation": baseline.formation.value,
                    "function": baseline.function,
                    "role": baseline.role.value,
                    "status": baseline.status.value,
                    "standby_for": baseline.standby_for,
                    "config_verified": int(baseline.config_verified),
                    "component_generation":
                        baseline.component_generation,
                }

            if set(expected_baselines) != set(component_ids):
                raise ValueError(
                    "Expected recovery snapshots do not match "
                    "transition component identities."
                )

            for component in components:

                ComponentManager._validate_component(component)

                if (
                    expected_baselines[component.component_id][
                        "component_generation"
                    ]
                    != component.component_generation
                ):
                    raise ValueError(
                        "Expected recovery snapshot generation "
                        "does not match candidate generation."
                    )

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
                        layer_id,
                        previous_status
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

                if (
                    expected_baselines is not None
                    and current_state != "PREPARED"
                ):
                    raise ValueError(
                        "Expected recovery snapshots require "
                        "a PREPARED recovery record."
                    )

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

                # Load and validate both authoritative snapshots.
                persisted = {}
                proposed = {}

                unsafe_statuses = {
                    "suspected_compromise",
                    "compromised",
                    "fenced",
                }

                valid_statuses = unsafe_statuses | {
                    "healthy",
                    "degraded",
                    "unavailable",
                }

                state_fields = (
                    "role",
                    "status",
                    "standby_for",
                    "config_verified",
                )

                for component in components:
                    component_id = component.component_id

                    self._validate_component_generation(
                        component.component_generation
                    )

                    existing = connection.execute(
                        """
                        SELECT *
                        FROM security_components
                        WHERE component_id = ?
                        """,
                        (component_id,),
                    ).fetchone()

                    if existing is None:
                        raise ValueError(
                            "Persisted component snapshot is missing."
                        )

                    self._resolve_component_generation(
                        component.component_generation,
                        existing["component_generation"],
                        state_changed=False,
                    )

                    if expected_baselines is not None:

                        expected_fields = (
                            expected_baselines[component_id]
                        )

                        mismatched_fields = [
                            field
                            for field, expected_value
                            in expected_fields.items()
                            if existing[field] != expected_value
                        ]

                        if mismatched_fields:
                            raise ValueError(
                                "Persisted recovery baseline mismatch "
                                f"for {component_id}: "
                                + ", ".join(mismatched_fields)
                            )

                    formation = self._component_value(
                        component.formation
                    )

                    if (
                        existing["layer_id"] != component.layer_id
                        or existing["formation"] != formation
                        or existing["function"] != component.function
                    ):
                        raise ValueError(
                            "Recovery cannot modify component topology."
                        )

                    if (
                        not isinstance(component.function, str)
                        or not component.function.strip()
                    ):
                        raise ValueError(
                            "Invalid component function."
                        )

                    status = self._component_value(
                        component.status
                    )

                    if (
                        not isinstance(status, str)
                        or status not in valid_statuses
                    ):
                        raise ValueError(
                            "Invalid component status."
                        )

                    persisted[component_id] = existing

                    proposed[component_id] = {
                        "role": self._component_value(
                            component.role
                        ),
                        "status": status,
                        "standby_for": component.standby_for,
                        "config_verified": component.config_verified,
                    }

                # Terminal replays must match the current durable
                # snapshots exactly, including their generations.
                if current_state == new_state:
                    for component in components:
                        component_id = component.component_id

                        existing = persisted[component_id]
                        desired = proposed[component_id]

                        if any(
                            existing[field] != desired[field]
                            for field in state_fields
                        ):
                            raise ValueError(
                                "Repeated recovery transition does not "
                                "match persisted component state."
                            )

                        if (
                            desired["status"] in unsafe_statuses
                            and desired["config_verified"]
                        ):
                            raise ValueError(
                                "Unsafe component retains configuration trust."
                            )

                    connection.commit()
                    return True

                active_id = journal["active_component_id"]
                standby_id = journal["standby_component_id"]

                active_before = persisted[active_id]
                standby_before = persisted[standby_id]

                # Recovery must start from an established durable pair.
                if (
                    active_before["role"] != "active"
                    or active_before["standby_for"] is not None
                    or standby_before["role"] != "standby"
                    or standby_before["standby_for"] != active_id
                ):
                    raise ValueError(
                        "Invalid persisted pre-recovery component pair."
                    )

                previous_status = journal["previous_status"]

                if (
                    previous_status not in (
                        "unavailable",
                        "compromised",
                        "fenced",
                    )
                    or active_before["status"] != previous_status
                ):
                    raise ValueError(
                        "Persisted active status does not match "
                        "the recovery intent."
                    )

                if (
                    standby_before["status"] != "healthy"
                    or standby_before["config_verified"] != 1
                ):
                    raise ValueError(
                        "Persisted standby is not healthy and "
                        "configuration-verified."
                    )

                # Compromised components must remain fenced even when
                # recovery is aborted.
                required_active_status = (
                    "fenced"
                    if previous_status == "compromised"
                    else previous_status
                )

                if (
                    proposed[active_id]["status"]
                    != required_active_status
                ):
                    raise ValueError(
                        "Invalid former active status for recovery."
                    )

                if (
                    proposed[standby_id]["status"]
                    != standby_before["status"]
                ):
                    raise ValueError(
                        "Recovery cannot silently modify "
                        "standby health status."
                    )

                committed_results = []

                # Calculate every transition before performing writes.
                for component in components:
                    component_id = component.component_id

                    existing = persisted[component_id]
                    desired = proposed[component_id]

                    if (
                        existing["status"] in unsafe_statuses
                        or desired["status"] in unsafe_statuses
                    ):
                        desired["config_verified"] = False

                    if (
                        desired["config_verified"]
                        and not existing["config_verified"]
                    ):
                        raise ValueError(
                            "Recovery cannot restore configuration trust."
                        )

                    state_changed = any(
                        existing[field] != desired[field]
                        for field in state_fields
                    )

                    generation = self._resolve_component_generation(
                        component.component_generation,
                        existing["component_generation"],
                        state_changed=state_changed,
                    )

                    committed_results.append(
                        (component, generation, desired)
                    )

                require_operation_claims(
                    connection, "ASLFR", recovery_id
                )

                # Persist only modified component states.
                for component, generation, desired in committed_results:
                    expected = component.component_generation

                    if generation == expected:
                        continue

                    cursor = connection.execute(
                        """
                        UPDATE security_components
                        SET role = ?,
                            status = ?,
                            standby_for = ?,
                            config_verified = ?,
                            updated_at = ?,
                            component_generation = ?
                        WHERE component_id = ?
                          AND component_generation = ?
                        """,
                        (
                            desired["role"],
                            desired["status"],
                            desired["standby_for"],
                            int(desired["config_verified"]),
                            timestamp,
                            generation,
                            component.component_id,
                            expected,
                        ),
                    )

                    if cursor.rowcount != 1:
                        raise RuntimeError(
                            "Recovery component generation comparison failed."
                        )

                # Commit the recovery outcome with both component states.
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

                if release_operation_claims(
                    connection, "ASLFR", recovery_id
                ) is not True:
                    raise RuntimeError("Recovery ownership release failed.")

                for component, generation, desired in committed_results:
                    expected = self._transaction_component_fields(component)
                    expected.update(desired)
                    expected["component_generation"] = generation

                    self._verify_transaction_row(
                        connection, "security_components",
                        "component_id", component.component_id, expected,
                    )

                self._verify_transaction_row(
                    connection, "recovery_journal",
                    "recovery_id", recovery_id,
                    {
                        "state": new_state,
                        "active_component_id": active_id,
                        "standby_component_id": standby_id,
                        "formation": journal["formation"],
                        "layer_id": journal["layer_id"],
                        "previous_status": journal["previous_status"],
                        "updated_at": timestamp,
                    },
                )

                connection.commit()

            except BaseException:
                connection.rollback()
                raise

            finally:
                connection.close()

            # Publish generation and trust only after durable commit.
            for component, generation, desired in committed_results:
                component.component_generation = generation
                component.config_verified = desired["config_verified"]

            return True
