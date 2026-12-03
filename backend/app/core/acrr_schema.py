"""Transactional schema management for VYURAX ACRR.

Migration functions operate on a caller-owned SQLite transaction.
They must not independently commit or roll back that transaction.
"""

import sqlite3


LEGACY_SCHEMA_VERSION = 0
CURRENT_SCHEMA_VERSION = 1

SUPPORTED_SCHEMA_VERSIONS = frozenset({
    LEGACY_SCHEMA_VERSION,
    CURRENT_SCHEMA_VERSION,
})


def read_supported_schema_version(
    connection: sqlite3.Connection,
) -> int:
    """Read and validate the database schema version.

    The caller must establish the initialization transaction
    before inspecting or modifying the database schema.
    """

    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("A valid SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError(
            "Schema validation requires an active transaction."
        )

    row = connection.execute(
        "PRAGMA user_version"
    ).fetchone()

    if row is None:
        raise RuntimeError(
            "Unable to determine database schema version."
        )

    version = row[0]

    if version not in SUPPORTED_SCHEMA_VERSIONS:
        raise RuntimeError(
            f"Unsupported database schema version: {version}. "
            f"Supported versions: "
            f"{sorted(SUPPORTED_SCHEMA_VERSIONS)}."
        )

    return version



def create_remediation_journal_schema(
    connection: sqlite3.Connection,
) -> None:
    """Create the version-1 remediation journal infrastructure.

    This function must execute inside a caller-owned migration
    transaction with foreign-key enforcement enabled.
    """

    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("A valid SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError(
            "Remediation schema creation requires "
            "an active transaction."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Remediation schema creation requires "
            "foreign-key enforcement."
        )

    connection.execute("""
        CREATE TABLE remediation_journal (
            remediation_id TEXT PRIMARY KEY NOT NULL
                CHECK(length(trim(remediation_id)) > 0),

            recovery_id TEXT NOT NULL
                CHECK(length(trim(recovery_id)) > 0),

            component_id TEXT NOT NULL
                CHECK(length(trim(component_id)) > 0),

            active_component_id TEXT NOT NULL
                CHECK(length(trim(active_component_id)) > 0),

            formation TEXT NOT NULL
                CHECK(formation IN ('primary', 'secondary')),

            layer_id INTEGER NOT NULL
                CHECK(
                    typeof(layer_id) = 'integer'
                    AND layer_id BETWEEN 1 AND 8
                ),

            function TEXT NOT NULL
                CHECK(length(trim(function)) > 0),

            state TEXT NOT NULL
                CHECK(state IN (
                    'PREPARED',
                    'QUARANTINED',
                    'EVIDENCE_PRESERVED',
                    'REMEDIATING',
                    'VERIFYING',
                    'AWAITING_APPROVAL',
                    'REINTEGRATING',
                    'COMPLETED',
                    'FAILED',
                    'REQUIRES_RECONCILIATION'
                )),

            component_generation INTEGER NOT NULL
                CHECK(
                    typeof(component_generation) = 'integer'
                    AND component_generation >= 0
                ),

            active_component_generation INTEGER NOT NULL
                CHECK(
                    typeof(active_component_generation) = 'integer'
                    AND active_component_generation >= 0
                ),

            strategy_generation INTEGER NOT NULL
                CHECK(
                    typeof(strategy_generation) = 'integer'
                    AND strategy_generation >= 0
                ),

            policy_version TEXT NOT NULL
                CHECK(length(trim(policy_version)) > 0),

            reason TEXT NOT NULL
                CHECK(length(trim(reason)) > 0),

            created_at TEXT NOT NULL
                CHECK(length(trim(created_at)) > 0),

            updated_at TEXT NOT NULL
                CHECK(length(trim(updated_at)) > 0),

            completed_at TEXT,

            failure_reason TEXT,

            CHECK(component_id != active_component_id),

            CHECK(
                (
                    state = 'COMPLETED'
                    AND completed_at IS NOT NULL
                    AND length(trim(completed_at)) > 0
                )
                OR
                (
                    state != 'COMPLETED'
                    AND completed_at IS NULL
                )
            ),

            CHECK(
                (
                    state IN (
                        'FAILED',
                        'REQUIRES_RECONCILIATION'
                    )
                    AND failure_reason IS NOT NULL
                    AND length(trim(failure_reason)) > 0
                )
                OR
                (
                    state NOT IN (
                        'FAILED',
                        'REQUIRES_RECONCILIATION'
                    )
                    AND failure_reason IS NULL
                )
            ),

            FOREIGN KEY(recovery_id)
                REFERENCES recovery_journal(recovery_id)
                ON DELETE RESTRICT,

            FOREIGN KEY(component_id)
                REFERENCES security_components(component_id)
                ON DELETE RESTRICT,

            FOREIGN KEY(active_component_id)
                REFERENCES security_components(component_id)
                ON DELETE RESTRICT
        )
    """)

    connection.execute("""
        CREATE INDEX idx_remediation_journal_state
        ON remediation_journal(state, updated_at)
    """)

    connection.execute("""
        CREATE INDEX idx_remediation_journal_recovery
        ON remediation_journal(recovery_id)
    """)

    connection.execute("""
        CREATE INDEX idx_remediation_journal_formation_layer
        ON remediation_journal(formation, layer_id)
    """)

    connection.execute("""
        CREATE UNIQUE INDEX idx_remediation_unresolved_component
        ON remediation_journal(component_id)
        WHERE state NOT IN ('COMPLETED', 'FAILED')
    """)



def create_remediation_history_schema(
    connection: sqlite3.Connection,
) -> None:
    """Create the append-only ACRR lifecycle history.

    The caller owns the migration transaction.
    """

    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("A valid SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError(
            "Remediation history creation requires "
            "an active transaction."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Remediation history creation requires "
            "foreign-key enforcement."
        )

    connection.execute("""
        CREATE TABLE remediation_state_history (
            remediation_id TEXT NOT NULL
                CHECK(length(trim(remediation_id)) > 0),

            transition_sequence INTEGER NOT NULL
                CHECK(
                    typeof(transition_sequence) = 'integer'
                    AND transition_sequence >= 1
                ),

            previous_state TEXT
                CHECK(previous_state IN (
                    'PREPARED',
                    'QUARANTINED',
                    'EVIDENCE_PRESERVED',
                    'REMEDIATING',
                    'VERIFYING',
                    'AWAITING_APPROVAL',
                    'REINTEGRATING',
                    'COMPLETED',
                    'FAILED',
                    'REQUIRES_RECONCILIATION'
                )),

            new_state TEXT NOT NULL
                CHECK(new_state IN (
                    'PREPARED',
                    'QUARANTINED',
                    'EVIDENCE_PRESERVED',
                    'REMEDIATING',
                    'VERIFYING',
                    'AWAITING_APPROVAL',
                    'REINTEGRATING',
                    'COMPLETED',
                    'FAILED',
                    'REQUIRES_RECONCILIATION'
                )),

            reason TEXT NOT NULL
                CHECK(length(trim(reason)) > 0),

            actor_id TEXT NOT NULL
                CHECK(length(trim(actor_id)) > 0),

            created_at TEXT NOT NULL
                CHECK(length(trim(created_at)) > 0),

            PRIMARY KEY(
                remediation_id,
                transition_sequence
            ),

            FOREIGN KEY(remediation_id)
                REFERENCES remediation_journal(remediation_id)
                ON DELETE RESTRICT,

            CHECK(
                (
                    transition_sequence = 1
                    AND previous_state IS NULL
                    AND new_state = 'PREPARED'
                )
                OR
                (
                    transition_sequence > 1
                    AND previous_state IS NOT NULL
                    AND previous_state != new_state
                )
            )
        )
    """)

    connection.execute("""
        CREATE INDEX idx_remediation_history_created_at
        ON remediation_state_history(created_at)
    """)

    connection.execute("""
        CREATE TRIGGER trg_remediation_history_no_update
        BEFORE UPDATE ON remediation_state_history
        BEGIN
            SELECT RAISE(
                ABORT,
                'Remediation history records are append-only'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_remediation_history_no_delete
        BEFORE DELETE ON remediation_state_history
        BEGIN
            SELECT RAISE(
                ABORT,
                'Remediation history records are append-only'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_remediation_history_sequence
        BEFORE INSERT ON remediation_state_history
        BEGIN
            SELECT CASE
                WHEN NEW.transition_sequence != (
                    SELECT COALESCE(
                        MAX(transition_sequence),
                        0
                    ) + 1
                    FROM remediation_state_history
                    WHERE remediation_id = NEW.remediation_id
                )
                THEN RAISE(
                    ABORT,
                    'Invalid remediation history sequence'
                )
            END;

            SELECT CASE
                WHEN NEW.transition_sequence > 1
                AND NOT EXISTS (
                    SELECT 1
                    FROM remediation_state_history
                    WHERE remediation_id = NEW.remediation_id
                    AND transition_sequence =
                        NEW.transition_sequence - 1
                    AND new_state = NEW.previous_state
                    AND new_state NOT IN (
                        'COMPLETED',
                        'FAILED'
                    )
                )
                THEN RAISE(
                    ABORT,
                    'Invalid remediation history continuity'
                )
            END;
        END
    """)



def create_verification_evidence_schema(
    connection: sqlite3.Connection,
) -> None:
    """Create append-only ACRR trust-verification evidence storage.

    The caller owns the migration transaction.
    Stored attestations are not independently authenticated
    by this schema.
    """

    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("A valid SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError(
            "Verification evidence schema creation requires "
            "an active transaction."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Verification evidence schema creation requires "
            "foreign-key enforcement."
        )

    connection.execute("""
        CREATE TABLE remediation_verification_evidence (
            verification_id TEXT PRIMARY KEY NOT NULL
                CHECK(length(trim(verification_id)) > 0),

            verification_run_id TEXT NOT NULL
                CHECK(length(trim(verification_run_id)) > 0),

            remediation_id TEXT NOT NULL
                CHECK(length(trim(remediation_id)) > 0),

            component_id TEXT NOT NULL
                CHECK(length(trim(component_id)) > 0),

            active_component_id TEXT NOT NULL
                CHECK(length(trim(active_component_id)) > 0),

            component_generation INTEGER NOT NULL
                CHECK(
                    typeof(component_generation) = 'integer'
                    AND component_generation >= 0
                ),

            active_component_generation INTEGER NOT NULL
                CHECK(
                    typeof(active_component_generation) = 'integer'
                    AND active_component_generation >= 0
                ),

            strategy_generation INTEGER NOT NULL
                CHECK(
                    typeof(strategy_generation) = 'integer'
                    AND strategy_generation >= 0
                ),

            verification_type TEXT NOT NULL
                CHECK(verification_type IN (
                    'CONFIGURATION_INTEGRITY',
                    'SOFTWARE_INTEGRITY',
                    'CREDENTIAL_SECURITY',
                    'ISOLATION_VERIFICATION',
                    'FUNCTIONAL_HEALTH',
                    'SECURITY_ASSESSMENT'
                )),

            verifier_id TEXT NOT NULL
                CHECK(length(trim(verifier_id)) > 0),

            result TEXT NOT NULL
                CHECK(result IN (
                    'PASSED',
                    'FAILED',
                    'INCONCLUSIVE'
                )),

            configuration_digest TEXT NOT NULL
                CHECK(
                    typeof(configuration_digest) = 'text'
                    AND length(configuration_digest) = 64
                    AND configuration_digest
                        NOT GLOB '*[^0-9a-f]*'
                    AND instr(configuration_digest, char(0)) = 0
                ),

            evidence_digest TEXT NOT NULL
                CHECK(
                    typeof(evidence_digest) = 'text'
                    AND length(evidence_digest) = 64
                    AND evidence_digest
                        NOT GLOB '*[^0-9a-f]*'
                    AND instr(evidence_digest, char(0)) = 0
                ),

            attestation_key_id TEXT NOT NULL
                CHECK(length(trim(attestation_key_id)) > 0),

            attestation TEXT NOT NULL
                CHECK(length(trim(attestation)) > 0),

            policy_version TEXT NOT NULL
                CHECK(length(trim(policy_version)) > 0),

            verified_at TEXT NOT NULL
                CHECK(length(trim(verified_at)) > 0),

            expires_at TEXT NOT NULL
                CHECK(length(trim(expires_at)) > 0),

            details TEXT NOT NULL DEFAULT ''
                CHECK(typeof(details) = 'text'),

            CHECK(component_id != active_component_id),

            UNIQUE(
                remediation_id,
                verification_run_id,
                verification_type
            ),

            FOREIGN KEY(remediation_id)
                REFERENCES remediation_journal(remediation_id)
                ON DELETE RESTRICT,

            FOREIGN KEY(component_id)
                REFERENCES security_components(component_id)
                ON DELETE RESTRICT,

            FOREIGN KEY(active_component_id)
                REFERENCES security_components(component_id)
                ON DELETE RESTRICT
        )
    """)

    connection.execute("""
        CREATE INDEX idx_verification_evidence_component
        ON remediation_verification_evidence(
            component_id,
            verified_at
        )
    """)

    connection.execute("""
        CREATE INDEX idx_verification_evidence_expiration
        ON remediation_verification_evidence(expires_at)
    """)

    connection.execute("""
        CREATE TRIGGER trg_verification_evidence_no_update
        BEFORE UPDATE ON remediation_verification_evidence
        BEGIN
            SELECT RAISE(
                ABORT,
                'Verification evidence records are append-only'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_verification_evidence_no_delete
        BEFORE DELETE ON remediation_verification_evidence
        BEGIN
            SELECT RAISE(
                ABORT,
                'Verification evidence records are append-only'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_verification_evidence_no_replace
        BEFORE INSERT ON remediation_verification_evidence
        WHEN EXISTS (
            SELECT 1
            FROM remediation_verification_evidence
            WHERE verification_id = NEW.verification_id
            OR (
                remediation_id = NEW.remediation_id
                AND verification_run_id = NEW.verification_run_id
                AND verification_type = NEW.verification_type
            )
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Verification evidence already exists'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_verification_evidence_identity
        BEFORE INSERT ON remediation_verification_evidence
        WHEN NOT EXISTS (
            SELECT 1
            FROM remediation_journal
            WHERE remediation_id = NEW.remediation_id
            AND component_id = NEW.component_id
            AND active_component_id = NEW.active_component_id
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Verification evidence identity mismatch'
            );
        END
    """)



def create_reintegration_approval_schema(
    connection: sqlite3.Connection,
) -> None:
    """Create durable ACRR reintegration authorization storage.

    Authorization records are immutable except for a one-way
    approval consumption or revocation transition.

    Cryptographic authentication and expiration enforcement
    remain the responsibility of controlled application methods.
    """

    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("A valid SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError(
            "Reintegration approval schema creation requires "
            "an active transaction."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Reintegration approval schema creation requires "
            "foreign-key enforcement."
        )

    connection.execute("""
        CREATE TABLE remediation_approvals (
            approval_id TEXT PRIMARY KEY NOT NULL
                CHECK(length(trim(approval_id)) > 0),

            remediation_id TEXT NOT NULL
                CHECK(length(trim(remediation_id)) > 0),

            verification_run_id TEXT NOT NULL
                CHECK(length(trim(verification_run_id)) > 0),

            component_id TEXT NOT NULL
                CHECK(length(trim(component_id)) > 0),

            active_component_id TEXT NOT NULL
                CHECK(length(trim(active_component_id)) > 0),

            operator_id TEXT NOT NULL
                CHECK(length(trim(operator_id)) > 0),

            decision TEXT NOT NULL
                CHECK(decision IN ('APPROVED', 'REJECTED')),

            component_generation INTEGER NOT NULL
                CHECK(
                    typeof(component_generation) = 'integer'
                    AND component_generation >= 0
                ),

            active_component_generation INTEGER NOT NULL
                CHECK(
                    typeof(active_component_generation) = 'integer'
                    AND active_component_generation >= 0
                ),

            strategy_generation INTEGER NOT NULL
                CHECK(
                    typeof(strategy_generation) = 'integer'
                    AND strategy_generation >= 0
                ),

            configuration_digest TEXT NOT NULL
                CHECK(
                    typeof(configuration_digest) = 'text'
                    AND length(configuration_digest) = 64
                    AND configuration_digest
                        NOT GLOB '*[^0-9a-f]*'
                    AND instr(configuration_digest, char(0)) = 0
                ),

            evidence_digest TEXT NOT NULL
                CHECK(
                    typeof(evidence_digest) = 'text'
                    AND length(evidence_digest) = 64
                    AND evidence_digest
                        NOT GLOB '*[^0-9a-f]*'
                    AND instr(evidence_digest, char(0)) = 0
                ),

            policy_version TEXT NOT NULL
                CHECK(length(trim(policy_version)) > 0),

            authorization_key_id TEXT NOT NULL
                CHECK(length(trim(authorization_key_id)) > 0),

            authorization_proof TEXT NOT NULL
                CHECK(length(trim(authorization_proof)) > 0),

            approved_at TEXT NOT NULL
                CHECK(length(trim(approved_at)) > 0),

            expires_at TEXT NOT NULL
                CHECK(length(trim(expires_at)) > 0),

            reason TEXT NOT NULL
                CHECK(length(trim(reason)) > 0),

            consumed_at TEXT
                CHECK(
                    consumed_at IS NULL
                    OR length(trim(consumed_at)) > 0
                ),

            revoked_at TEXT
                CHECK(
                    revoked_at IS NULL
                    OR length(trim(revoked_at)) > 0
                ),

            CHECK(component_id != active_component_id),

            CHECK(
                consumed_at IS NULL
                OR revoked_at IS NULL
            ),

            CHECK(
                decision = 'APPROVED'
                OR (
                    consumed_at IS NULL
                    AND revoked_at IS NULL
                )
            ),

            FOREIGN KEY(remediation_id)
                REFERENCES remediation_journal(remediation_id)
                ON DELETE RESTRICT,

            FOREIGN KEY(component_id)
                REFERENCES security_components(component_id)
                ON DELETE RESTRICT,

            FOREIGN KEY(active_component_id)
                REFERENCES security_components(component_id)
                ON DELETE RESTRICT
        )
    """)

    connection.execute("""
        CREATE INDEX idx_remediation_approvals_run
        ON remediation_approvals(
            remediation_id,
            verification_run_id
        )
    """)

    connection.execute("""
        CREATE INDEX idx_remediation_approvals_component
        ON remediation_approvals(
            component_id,
            approved_at
        )
    """)

    connection.execute("""
        CREATE INDEX idx_remediation_approvals_expiration
        ON remediation_approvals(expires_at)
    """)

    connection.execute("""
        CREATE TRIGGER trg_remediation_approval_no_delete
        BEFORE DELETE ON remediation_approvals
        BEGIN
            SELECT RAISE(
                ABORT,
                'Reintegration authorization cannot be deleted'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_remediation_approval_no_replace
        BEFORE INSERT ON remediation_approvals
        WHEN EXISTS (
            SELECT 1
            FROM remediation_approvals
            WHERE approval_id = NEW.approval_id
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Reintegration authorization already exists'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_remediation_approval_initial_state
        BEFORE INSERT ON remediation_approvals
        WHEN NEW.consumed_at IS NOT NULL
            OR NEW.revoked_at IS NOT NULL
        BEGIN
            SELECT RAISE(
                ABORT,
                'New authorization cannot be consumed or revoked'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_remediation_approval_identity
        BEFORE INSERT ON remediation_approvals
        WHEN NOT EXISTS (
            SELECT 1
            FROM remediation_journal
            WHERE remediation_id = NEW.remediation_id
            AND component_id = NEW.component_id
            AND active_component_id = NEW.active_component_id
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Reintegration authorization identity mismatch'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_remediation_approval_evidence
        BEFORE INSERT ON remediation_approvals
        WHEN NOT EXISTS (
            SELECT 1
            FROM remediation_verification_evidence
            WHERE remediation_id = NEW.remediation_id
            AND verification_run_id = NEW.verification_run_id
            AND component_id = NEW.component_id
            AND active_component_id = NEW.active_component_id
            AND component_generation = NEW.component_generation
            AND active_component_generation =
                NEW.active_component_generation
            AND strategy_generation = NEW.strategy_generation
            AND configuration_digest = NEW.configuration_digest
            AND policy_version = NEW.policy_version
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Matching verification evidence is missing'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_remediation_approval_immutable
        BEFORE UPDATE ON remediation_approvals
        WHEN
            NEW.approval_id IS NOT OLD.approval_id
            OR NEW.remediation_id IS NOT OLD.remediation_id
            OR NEW.verification_run_id IS NOT OLD.verification_run_id
            OR NEW.component_id IS NOT OLD.component_id
            OR NEW.active_component_id IS NOT OLD.active_component_id
            OR NEW.operator_id IS NOT OLD.operator_id
            OR NEW.decision IS NOT OLD.decision
            OR NEW.component_generation IS NOT OLD.component_generation
            OR NEW.active_component_generation
                IS NOT OLD.active_component_generation
            OR NEW.strategy_generation IS NOT OLD.strategy_generation
            OR NEW.configuration_digest IS NOT OLD.configuration_digest
            OR NEW.evidence_digest IS NOT OLD.evidence_digest
            OR NEW.policy_version IS NOT OLD.policy_version
            OR NEW.authorization_key_id IS NOT OLD.authorization_key_id
            OR NEW.authorization_proof IS NOT OLD.authorization_proof
            OR NEW.approved_at IS NOT OLD.approved_at
            OR NEW.expires_at IS NOT OLD.expires_at
            OR NEW.reason IS NOT OLD.reason
        BEGIN
            SELECT RAISE(
                ABORT,
                'Reintegration authorization fields are immutable'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_remediation_approval_disposition
        BEFORE UPDATE ON remediation_approvals
        WHEN NOT (
            OLD.decision = 'APPROVED'
            AND OLD.consumed_at IS NULL
            AND OLD.revoked_at IS NULL
            AND (
                (
                    NEW.consumed_at IS NOT NULL
                    AND NEW.revoked_at IS NULL
                )
                OR
                (
                    NEW.consumed_at IS NULL
                    AND NEW.revoked_at IS NOT NULL
                )
            )
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Invalid authorization disposition transition'
            );
        END
    """)



def create_component_operation_claims_schema(
    connection: sqlite3.Connection,
) -> None:
    """Create persistent shared ASLFR-ACRR component ownership.

    Each component may have at most one exclusive operation claim.

    ASLFR claims reference recovery journal records.
    ACRR claims reference remediation journal records.

    Claim acquisition and release must be coordinated through
    controlled application transactions.
    """

    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("A valid SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError(
            "Component operation claims schema creation requires "
            "an active transaction."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Component operation claims schema creation requires "
            "foreign-key enforcement."
        )

    connection.execute("""
        CREATE TABLE component_operation_claims (
            component_id TEXT PRIMARY KEY NOT NULL
                CHECK(length(trim(component_id)) > 0),

            operation_type TEXT NOT NULL
                CHECK(operation_type IN ('ASLFR', 'ACRR')),

            recovery_id TEXT
                CHECK(
                    recovery_id IS NULL
                    OR length(trim(recovery_id)) > 0
                ),

            remediation_id TEXT
                CHECK(
                    remediation_id IS NULL
                    OR length(trim(remediation_id)) > 0
                ),

            claimed_at TEXT NOT NULL
                CHECK(length(trim(claimed_at)) > 0),

            CHECK(
                (
                    operation_type = 'ASLFR'
                    AND recovery_id IS NOT NULL
                    AND remediation_id IS NULL
                )
                OR
                (
                    operation_type = 'ACRR'
                    AND remediation_id IS NOT NULL
                    AND recovery_id IS NULL
                )
            ),

            FOREIGN KEY(component_id)
                REFERENCES security_components(component_id)
                ON DELETE RESTRICT,

            FOREIGN KEY(recovery_id)
                REFERENCES recovery_journal(recovery_id)
                ON DELETE RESTRICT,

            FOREIGN KEY(remediation_id)
                REFERENCES remediation_journal(remediation_id)
                ON DELETE RESTRICT
        )
    """)

    connection.execute("""
        CREATE INDEX idx_component_claims_recovery
        ON component_operation_claims(recovery_id)
    """)

    connection.execute("""
        CREATE INDEX idx_component_claims_remediation
        ON component_operation_claims(remediation_id)
    """)

    connection.execute("""
        CREATE INDEX idx_component_claims_operation_type
        ON component_operation_claims(operation_type)
    """)

    connection.execute("""
        CREATE TRIGGER trg_component_claim_no_replace
        BEFORE INSERT ON component_operation_claims
        WHEN EXISTS (
            SELECT 1
            FROM component_operation_claims
            WHERE component_id = NEW.component_id
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Component already has an operation claim'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_component_claim_no_update
        BEFORE UPDATE ON component_operation_claims
        BEGIN
            SELECT RAISE(
                ABORT,
                'Component operation claims cannot be modified'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_component_claim_aslfr_identity
        BEFORE INSERT ON component_operation_claims
        WHEN NEW.operation_type = 'ASLFR'
        AND NOT EXISTS (
            SELECT 1
            FROM recovery_journal
            WHERE recovery_id = NEW.recovery_id
            AND state IN (
                'PREPARED',
                'REQUIRES_RECONCILIATION'
            )
            AND (
                active_component_id = NEW.component_id
                OR standby_component_id = NEW.component_id
            )
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Invalid ASLFR component operation claim'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_component_claim_acrr_identity
        BEFORE INSERT ON component_operation_claims
        WHEN NEW.operation_type = 'ACRR'
        AND NOT EXISTS (
            SELECT 1
            FROM remediation_journal
            WHERE remediation_id = NEW.remediation_id
            AND component_id = NEW.component_id
            AND state NOT IN (
                'COMPLETED',
                'FAILED'
            )
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Invalid ACRR component operation claim'
            );
        END
    """)



def create_defensive_strategy_revisions_schema(
    connection: sqlite3.Connection,
) -> None:
    """Create durable formation-layer strategy revision storage.

    Strategy revisions must advance monotonically.

    A missing strategy identity and configuration digest
    represent an unknown or unestablished strategy binding.

    Persisted revisions do not independently establish that
    a strategy is currently operational or trustworthy.

    The caller owns the migration transaction.
    """

    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("A valid SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError(
            "Defensive strategy revision schema creation "
            "requires an active transaction."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Defensive strategy revision schema creation "
            "requires foreign-key enforcement."
        )

    connection.execute("""
        CREATE TABLE defensive_strategy_revisions (
            formation TEXT NOT NULL
                CHECK(formation IN ('primary', 'secondary')),

            layer_id INTEGER NOT NULL
                CHECK(
                    typeof(layer_id) = 'integer'
                    AND layer_id BETWEEN 1 AND 8
                ),

            strategy_generation INTEGER NOT NULL DEFAULT 0
                CHECK(
                    typeof(strategy_generation) = 'integer'
                    AND strategy_generation >= 0
                ),

            active_strategy_id TEXT
                CHECK(
                    active_strategy_id IS NULL
                    OR (
                        typeof(active_strategy_id) = 'text'
                        AND length(trim(active_strategy_id)) > 0
                        AND instr(active_strategy_id, char(0)) = 0
                    )
                ),

            configuration_digest TEXT
                CHECK(
                    configuration_digest IS NULL
                    OR (
                        typeof(configuration_digest) = 'text'
                        AND length(configuration_digest) = 64
                        AND configuration_digest
                            NOT GLOB '*[^0-9a-f]*'
                        AND instr(configuration_digest, char(0)) = 0
                    )
                ),

            updated_at TEXT NOT NULL
                CHECK(length(trim(updated_at)) > 0),

            PRIMARY KEY(formation, layer_id),

            CHECK(
                (
                    active_strategy_id IS NULL
                    AND configuration_digest IS NULL
                )
                OR
                (
                    active_strategy_id IS NOT NULL
                    AND configuration_digest IS NOT NULL
                )
            )
        )
    """)

    connection.execute("""
        CREATE INDEX idx_defensive_strategy_revisions_updated_at
        ON defensive_strategy_revisions(updated_at)
    """)

    connection.execute("""
        CREATE TRIGGER trg_strategy_revision_no_replace
        BEFORE INSERT ON defensive_strategy_revisions
        WHEN EXISTS (
            SELECT 1
            FROM defensive_strategy_revisions
            WHERE formation = NEW.formation
            AND layer_id = NEW.layer_id
        )
        BEGIN
            SELECT RAISE(
                ABORT,
                'Defensive strategy revision already exists'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_strategy_revision_no_delete
        BEFORE DELETE ON defensive_strategy_revisions
        BEGIN
            SELECT RAISE(
                ABORT,
                'Defensive strategy revisions cannot be deleted'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_strategy_revision_identity
        BEFORE UPDATE ON defensive_strategy_revisions
        WHEN
            NEW.formation IS NOT OLD.formation
            OR NEW.layer_id IS NOT OLD.layer_id
        BEGIN
            SELECT RAISE(
                ABORT,
                'Defensive strategy revision identity is immutable'
            );
        END
    """)

    connection.execute("""
        CREATE TRIGGER trg_strategy_revision_monotonic
        BEFORE UPDATE ON defensive_strategy_revisions
        WHEN NEW.strategy_generation
            != OLD.strategy_generation + 1
        BEGIN
            SELECT RAISE(
                ABORT,
                'Strategy generation must advance by exactly one'
            );
        END
    """)



def extend_component_generation_schema(
    connection: sqlite3.Connection,
) -> None:
    """Extend legacy component storage with generation tracking.

    Existing components receive generation zero.

    Generation zero is a revision baseline and does not
    independently establish component trust.

    The caller owns the migration transaction.
    """

    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("A valid SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError(
            "Component-generation schema extension requires "
            "an active transaction."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Component-generation schema extension requires "
            "foreign-key enforcement."
        )

    version = read_supported_schema_version(connection)

    if version != LEGACY_SCHEMA_VERSION:
        raise RuntimeError(
            "Component-generation schema extension requires "
            "legacy schema version 0."
        )

    expected_columns = (
        "component_id",
        "layer_id",
        "formation",
        "function",
        "role",
        "status",
        "standby_for",
        "config_verified",
        "updated_at",
    )

    existing_columns = tuple(
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(security_components)"
        ).fetchall()
    )

    if "component_generation" in existing_columns:
        raise RuntimeError(
            "Unexpected component-generation column "
            "in legacy database schema."
        )

    if existing_columns != expected_columns:
        raise RuntimeError(
            "Unexpected legacy security_components "
            "table structure."
        )

    connection.execute("""
        ALTER TABLE security_components
        ADD COLUMN component_generation INTEGER
        NOT NULL DEFAULT 0
        CHECK(
            typeof(component_generation) = 'integer'
            AND component_generation >= 0
        )
    """)

    migrated_columns = tuple(
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(security_components)"
        ).fetchall()
    )

    if migrated_columns != (
        *expected_columns,
        "component_generation",
    ):
        raise RuntimeError(
            "Component-generation schema extension "
            "could not be verified."
        )

    invalid_generation_count = connection.execute("""
        SELECT COUNT(*)
        FROM security_components
        WHERE component_generation IS NULL
           OR typeof(component_generation) != 'integer'
           OR component_generation != 0
    """).fetchone()[0]

    if invalid_generation_count != 0:
        raise RuntimeError(
            "Invalid initial component generations detected."
        )



LEGACY_TABLE_NAMES = frozenset({
    "event_inbox",
    "event_outbox",
    "firewall_action_audit",
    "recovery_journal",
    "security_components",
    "suricata_eve_checkpoints",
    "suricata_processed_records",
})


ACRR_TABLE_NAMES = frozenset({
    "remediation_journal",
    "remediation_state_history",
    "remediation_verification_evidence",
    "remediation_approvals",
    "component_operation_claims",
    "defensive_strategy_revisions",
})


def _read_acrr_schema_objects(
    connection: sqlite3.Connection,
) -> dict:
    """Read ACRR schema objects and their SQL definitions."""

    table_names = sorted(ACRR_TABLE_NAMES)

    placeholders = ", ".join(
        "?" for _ in table_names
    )

    rows = connection.execute(
        f"""
        SELECT type, name, tbl_name, sql
        FROM sqlite_master
        WHERE tbl_name IN ({placeholders})
        AND type IN ('table', 'index', 'trigger')
        ORDER BY type, name
        """,
        table_names,
    ).fetchall()

    return {
        (row[0], row[1]): (
            row[2],
            row[3],
        )
        for row in rows
    }


def _build_reference_acrr_schema() -> dict:
    """Build the expected ACRR schema in isolated memory."""

    reference = sqlite3.connect(
        ":memory:",
        isolation_level=None,
    )

    try:
        reference.execute("PRAGMA foreign_keys = ON")
        reference.execute("BEGIN IMMEDIATE")

        # Minimal parent tables used only to establish
        # foreign-key references in the reference schema.
        reference.execute("""
            CREATE TABLE security_components (
                component_id TEXT PRIMARY KEY NOT NULL
            )
        """)

        reference.execute("""
            CREATE TABLE recovery_journal (
                recovery_id TEXT PRIMARY KEY NOT NULL
            )
        """)

        create_remediation_journal_schema(reference)
        create_remediation_history_schema(reference)
        create_verification_evidence_schema(reference)
        create_reintegration_approval_schema(reference)
        create_component_operation_claims_schema(reference)
        create_defensive_strategy_revisions_schema(reference)

        return _read_acrr_schema_objects(reference)

    finally:
        reference.close()


def validate_version_one_schema(
    connection: sqlite3.Connection,
) -> None:
    """Validate the complete version-1 ACRR schema layout.

    The function may validate an existing version-1 database
    or a staged version-0 migration before version advancement.

    The caller owns the transaction and is responsible for
    selecting the appropriate migration or initialization path.

    This function does not modify the supplied database.
    """

    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("A valid SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError(
            "Version-1 schema validation requires "
            "an active transaction."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Version-1 schema validation requires "
            "foreign-key enforcement."
        )

    read_supported_schema_version(connection)

    existing_tables = {
        row[0]
        for row in connection.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
            AND name NOT LIKE 'sqlite_%'
        """).fetchall()
    }

    required_tables = (
        LEGACY_TABLE_NAMES | ACRR_TABLE_NAMES
    )

    missing_tables = required_tables - existing_tables

    if missing_tables:
        raise RuntimeError(
            "Required database tables are missing: "
            f"{sorted(missing_tables)}."
        )

    expected_objects = _build_reference_acrr_schema()
    actual_objects = _read_acrr_schema_objects(connection)

    expected_keys = set(expected_objects)
    actual_keys = set(actual_objects)

    missing_objects = expected_keys - actual_keys
    unexpected_objects = actual_keys - expected_keys

    modified_objects = {
        key
        for key in expected_keys & actual_keys
        if expected_objects[key] != actual_objects[key]
    }

    if (
        missing_objects
        or unexpected_objects
        or modified_objects
    ):
        raise RuntimeError(
            "ACRR schema objects do not match "
            "the expected version-1 schema. "
            f"Missing: {sorted(missing_objects)}. "
            f"Unexpected: {sorted(unexpected_objects)}. "
            f"Modified: {sorted(modified_objects)}."
        )

    columns = [
        tuple(row)
        for row in connection.execute(
            "PRAGMA table_xinfo(security_components)"
        ).fetchall()
    ]

    expected_column_names = (
        "component_id",
        "layer_id",
        "formation",
        "function",
        "role",
        "status",
        "standby_for",
        "config_verified",
        "updated_at",
        "component_generation",
    )

    actual_column_names = tuple(
        row[1] for row in columns
    )

    if actual_column_names != expected_column_names:
        raise RuntimeError(
            "Unexpected version-1 security_components "
            "table structure."
        )

    generation_column = columns[-1]

    if generation_column[1:] != (
        "component_generation",
        "INTEGER",
        1,
        "0",
        0,
        0,
    ):
        raise RuntimeError(
            "Invalid component-generation column metadata."
        )

    table_sql = connection.execute("""
        SELECT sql
        FROM sqlite_master
        WHERE type = 'table'
        AND name = 'security_components'
    """).fetchone()[0]

    expected_constraint = """
        component_generation INTEGER
        NOT NULL DEFAULT 0
        CHECK(
            typeof(component_generation) = 'integer'
            AND component_generation >= 0
        )
    """

    def normalize_sql(value: str) -> str:
        return "".join(value.split()).casefold()

    if normalize_sql(expected_constraint) not in normalize_sql(
        table_sql
    ):
        raise RuntimeError(
            "Component-generation constraint is missing "
            "or incompatible."
        )

    invalid_generations = connection.execute("""
        SELECT COUNT(*)
        FROM security_components
        WHERE component_generation IS NULL
           OR typeof(component_generation) != 'integer'
           OR component_generation < 0
    """).fetchone()[0]

    if invalid_generations != 0:
        raise RuntimeError(
            "Invalid persisted component generations detected."
        )

    foreign_key_violations = connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    if foreign_key_violations:
        raise RuntimeError(
            "Database foreign-key violations detected. "
            f"Count: {len(foreign_key_violations)}."
        )

    integrity_results = [
        row[0]
        for row in connection.execute(
            "PRAGMA quick_check"
        ).fetchall()
    ]

    if integrity_results != ["ok"]:
        raise RuntimeError(
            "Database structural integrity validation failed."
        )



def migrate_version_zero_to_one(
    connection: sqlite3.Connection,
) -> None:
    """Migrate the legacy VYURAX schema to ACRR schema version 1.

    The caller must acquire a BEGIN IMMEDIATE transaction
    and initialize the required legacy database tables
    before invoking this function.

    All schema modifications and version advancement occur
    within the caller-owned transaction.

    This function never independently commits or rolls back.
    Any exception must cause the caller to roll back the
    complete initialization transaction.

    Existing component attributes, recovery records, event
    records, firewall audit records and telemetry records
    must remain unchanged.

    This migration establishes storage infrastructure only.
    It does not authorize remediation, restore component
    trust, acquire operation claims or establish trusted
    defensive strategy bindings.
    """

    if not isinstance(connection, sqlite3.Connection):
        raise TypeError("A valid SQLite connection is required.")

    if not connection.in_transaction:
        raise RuntimeError(
            "Database migration requires an active transaction."
        )

    if connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0] != 1:
        raise RuntimeError(
            "Database migration requires foreign-key enforcement."
        )

    if connection.execute(
        "PRAGMA ignore_check_constraints"
    ).fetchone()[0] != 0:
        raise RuntimeError(
            "Database migration requires CHECK constraint "
            "enforcement."
        )

    version = read_supported_schema_version(connection)

    if version != LEGACY_SCHEMA_VERSION:
        raise RuntimeError(
            "Version-0-to-version-1 migration requires "
            "legacy schema version 0."
        )

    existing_tables = {
        row[0]
        for row in connection.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
            AND name NOT LIKE 'sqlite_%'
        """).fetchall()
    }

    missing_legacy_tables = (
        LEGACY_TABLE_NAMES - existing_tables
    )

    if missing_legacy_tables:
        raise RuntimeError(
            "Required legacy database tables are missing: "
            f"{sorted(missing_legacy_tables)}."
        )

    unexpected_acrr_tables = (
        ACRR_TABLE_NAMES & existing_tables
    )

    if unexpected_acrr_tables:
        raise RuntimeError(
            "Unexpected ACRR tables in legacy database: "
            f"{sorted(unexpected_acrr_tables)}."
        )

    # Extend existing component storage without changing
    # existing component roles, statuses or trust flags.
    extend_component_generation_schema(connection)

    # Create new tables in dependency order.
    create_remediation_journal_schema(connection)
    create_remediation_history_schema(connection)
    create_verification_evidence_schema(connection)
    create_reintegration_approval_schema(connection)
    create_component_operation_claims_schema(connection)
    create_defensive_strategy_revisions_schema(connection)

    # Reject incomplete or incompatible migrated schemas
    # before advancing the persistent version number.
    validate_version_one_schema(connection)

    connection.execute(
        f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION}"
    )

    if read_supported_schema_version(
        connection
    ) != CURRENT_SCHEMA_VERSION:
        raise RuntimeError(
            "Database schema version advancement failed."
        )

    # The caller remains responsible for committing the
    # complete migration transaction.
