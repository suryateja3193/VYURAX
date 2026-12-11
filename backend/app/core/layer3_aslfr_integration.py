"""Reference-only Layer 3 ASLFR integration.

Uses existing ASLFR detached candidate calculations and shared
operation ownership validation against a caller-supplied read-only
SQLite snapshot. Never performs recovery, registry publication,
journal transitions, account changes, or identity trust restoration.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import re
import sqlite3

from backend.app.core.aslfr_engine import ASLFREngine

from backend.app.core.component_manager import (
    MAX_COMPONENT_GENERATION,
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.operation_ownership import (
    require_operation_claims,
)


MAX_AGE_SECONDS = 300


class RecoveryReferenceOutcome(str, Enum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    REJECTED = "REJECTED"
    UNKNOWN = "UNKNOWN"


class RecoveryReferenceReason(str, Enum):
    REFERENCE_ONLY = "REFERENCE_ONLY"
    READ_ONLY_CONTEXT_REQUIRED = "READ_ONLY_CONTEXT_REQUIRED"
    STALE_EVIDENCE = "STALE_EVIDENCE"
    FUTURE_EVIDENCE = "FUTURE_EVIDENCE"
    OWNERSHIP_UNVERIFIED = "OWNERSHIP_UNVERIFIED"
    JOURNAL_MISMATCH = "JOURNAL_MISMATCH"
    COMPONENT_MISSING = "COMPONENT_MISSING"
    COMPONENT_SCOPE_MISMATCH = "COMPONENT_SCOPE_MISMATCH"
    GENERATION_MISMATCH = "GENERATION_MISMATCH"
    RECOVERY_PAIR_INELIGIBLE = "RECOVERY_PAIR_INELIGIBLE"
    GENERATION_EXHAUSTED = "GENERATION_EXHAUSTED"
    FENCING_MISMATCH = "FENCING_MISMATCH"
    STORAGE_EVIDENCE_UNAVAILABLE = "STORAGE_EVIDENCE_UNAVAILABLE"


def _identifier(value):
    if (
        type(value) is not str
        or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}",
            value,
        ) is None
    ):
        raise ValueError("Invalid recovery reference identifier")


def _generation(value):
    if (
        type(value) is not int
        or not 0 <= value <= MAX_COMPONENT_GENERATION
    ):
        raise ValueError("Invalid component generation")


def _time(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware datetime required")

    return value.astimezone(timezone.utc)


def _logical_ids(formation):
    prefix = f"L3-{formation.value.upper()}"

    return {
        f"{prefix}-ACTIVE",
        f"{prefix}-STANDBY",
    }


@dataclass(frozen=True, slots=True)
class Layer3RecoveryRequest:
    recovery_id: str
    formation: Formation
    active_component_id: str
    standby_component_id: str
    expected_active_generation: int
    expected_standby_generation: int
    observed_at: datetime

    def __post_init__(self):
        for value in (
            self.recovery_id,
            self.active_component_id,
            self.standby_component_id,
        ):
            _identifier(value)

        if type(self.formation) is not Formation:
            raise ValueError("Invalid formation")

        if self.active_component_id == self.standby_component_id:
            raise ValueError("Recovery requires distinct components")

        _generation(self.expected_active_generation)
        _generation(self.expected_standby_generation)
        _time(self.observed_at)


@dataclass(frozen=True, slots=True)
class RecoveryCandidateReference:
    component_id: str
    generation: int
    role: ComponentRole
    status: ComponentStatus
    standby_for: str | None


@dataclass(frozen=True, slots=True)
class Layer3RecoveryAssessment:
    recovery_id: str
    outcome: RecoveryReferenceOutcome
    reason: RecoveryReferenceReason
    evaluated_at: datetime

    candidates: tuple[RecoveryCandidateReference, ...] = ()
    ownership_reference_verified: bool = False
    generation_reference_verified: bool = False

    access_granted: bool = field(default=False, init=False)
    privileges_restored: bool = field(default=False, init=False)
    trust_restored: bool = field(default=False, init=False)
    sessions_restored: bool = field(default=False, init=False)
    credentials_restored: bool = field(default=False, init=False)
    external_recovery_verified: bool = field(default=False, init=False)
    actual_fencing_verified: bool = field(default=False, init=False)
    recovery_executed: bool = field(default=False, init=False)
    journal_mutated: bool = field(default=False, init=False)
    snapshot_provenance_authenticated: bool = field(
        default=False, init=False
    )
    operationally_authorized: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(
        default=False, init=False
    )
    fresh_authentication_required: bool = field(default=True, init=False)
    fresh_authorization_required: bool = field(default=True, init=False)
    current_identity_policy_required: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)


def _read_component(connection, component_id):
    row = connection.execute(
        """
        SELECT component_id, layer_id, formation,
               function, role, status, standby_for,
               config_verified, component_generation, updated_at
        FROM security_components
        WHERE component_id=?
        """,
        (component_id,),
    ).fetchone()

    if row is None:
        return None

    if type(row[7]) is not int or row[7] not in (0, 1):
        raise ValueError("Invalid persisted configuration-verification flag")

    component = SecurityComponent(
        component_id=row[0],
        layer_id=row[1],
        formation=Formation(row[2]),
        function=row[3],
        role=ComponentRole(row[4]),
        status=ComponentStatus(row[5]),
        standby_for=row[6],
        config_verified=bool(row[7]),
        component_generation=row[8],
    )

    ComponentManager._validate_component(component)

    return component, _time(datetime.fromisoformat(row[9]))


def assess_layer3_recovery_reference(
    request,
    connection,
    evaluated_at,
):
    """Assess only a supplied transaction snapshot.

    The caller owns the connection and transaction. This function
    does not open a database, begin or commit a transaction, acquire
    claims, perform failover, or return executable component objects.
    """

    if type(request) is not Layer3RecoveryRequest:
        raise ValueError("Invalid Layer 3 recovery request")

    now = _time(evaluated_at)
    observed = _time(request.observed_at)

    O = RecoveryReferenceOutcome
    R = RecoveryReferenceReason

    def result(
        outcome,
        reason,
        candidates=(),
        ownership=False,
        generations=False,
    ):
        return Layer3RecoveryAssessment(
            request.recovery_id,
            outcome,
            reason,
            now,
            candidates,
            ownership,
            generations,
        )

    def reject(reason):
        return result(O.REJECTED, reason)

    def unknown(reason):
        return result(O.UNKNOWN, reason)

    if observed > now:
        return reject(R.FUTURE_EVIDENCE)

    if now - observed >= timedelta(seconds=MAX_AGE_SECONDS):
        return reject(R.STALE_EVIDENCE)

    ids = {
        request.active_component_id,
        request.standby_component_id,
    }

    if ids != _logical_ids(request.formation):
        return reject(R.COMPONENT_SCOPE_MISMATCH)

    if type(connection) is not sqlite3.Connection:
        return unknown(R.READ_ONLY_CONTEXT_REQUIRED)

    try:
        if (
            not connection.in_transaction
            or connection.execute(
                "PRAGMA query_only"
            ).fetchone()[0] != 1
            or connection.execute(
                "PRAGMA foreign_keys"
            ).fetchone()[0] != 1
        ):
            return unknown(R.READ_ONLY_CONTEXT_REQUIRED)

        journal = connection.execute(
            """
            SELECT state, active_component_id,
                   standby_component_id, formation,
                   layer_id, previous_status, updated_at
            FROM recovery_journal
            WHERE recovery_id=?
            """,
            (request.recovery_id,),
        ).fetchone()

        if journal is None:
            return unknown(R.OWNERSHIP_UNVERIFIED)

        if tuple(journal[:5]) != (
            "PREPARED",
            request.active_component_id,
            request.standby_component_id,
            request.formation.value,
            3,
        ):
            return reject(R.JOURNAL_MISMATCH)

        journal_time = _time(datetime.fromisoformat(journal[6]))

        if journal_time > observed:
            return reject(R.FUTURE_EVIDENCE)

        if now - journal_time >= timedelta(seconds=MAX_AGE_SECONDS):
            return reject(R.STALE_EVIDENCE)

        try:
            claims = require_operation_claims(
                connection,
                "ASLFR",
                request.recovery_id,
            )
        except (ValueError, PermissionError, RuntimeError):
            return reject(R.OWNERSHIP_UNVERIFIED)

        if (
            len(claims) != 2
            or set(claims) != ids
        ):
            return reject(R.OWNERSHIP_UNVERIFIED)

        first = _read_component(
            connection, request.active_component_id
        )

        second = _read_component(
            connection, request.standby_component_id
        )

        if first is None or second is None:
            return unknown(R.COMPONENT_MISSING)

        active, active_updated = first
        standby, standby_updated = second

        if (
            active_updated > observed
            or standby_updated > observed
        ):
            return reject(R.FUTURE_EVIDENCE)

        if (
            active.layer_id != 3
            or standby.layer_id != 3
            or active.formation is not request.formation
            or standby.formation is not request.formation
            or active.component_id != request.active_component_id
            or standby.component_id != request.standby_component_id
            or active.function != standby.function
        ):
            return reject(R.COMPONENT_SCOPE_MISMATCH)

        if (
            active.component_generation
            != request.expected_active_generation
            or standby.component_generation
            != request.expected_standby_generation
        ):
            return reject(R.GENERATION_MISMATCH)

        if journal[5] != active.status.value:
            return reject(R.JOURNAL_MISMATCH)

        engine = ASLFREngine(ComponentManager())

        try:
            drafts = engine._build_recovery_candidates(
                active,
                standby,
                promote=True,
            )

            proposed = engine._calculate_recovery_generations(
                active,
                standby,
                *drafts,
                promote=True,
            )

        except OverflowError:
            return reject(R.GENERATION_EXHAUSTED)

        except (ValueError, TypeError):
            return reject(R.RECOVERY_PAIR_INELIGIBLE)

        source, replacement = proposed

        if (
            source.component_id != active.component_id
            or replacement.component_id != standby.component_id
            or source.layer_id != 3
            or replacement.layer_id != 3
            or source.formation is not request.formation
            or replacement.formation is not request.formation
            or source.function != active.function
            or replacement.function != standby.function
            or source.role is not ComponentRole.STANDBY
            or replacement.role is not ComponentRole.ACTIVE
            or source.standby_for != replacement.component_id
            or replacement.standby_for is not None
        ):
            return reject(R.RECOVERY_PAIR_INELIGIBLE)

        if (
            source.component_generation
            != active.component_generation + 1
            or replacement.component_generation
            != standby.component_generation + 1
        ):
            return reject(R.GENERATION_MISMATCH)

        if (
            active.status in (
                ComponentStatus.COMPROMISED,
                ComponentStatus.FENCED,
            )
            and (
                source.status is not ComponentStatus.FENCED
                or source.config_verified is not False
            )
        ):
            return reject(R.FENCING_MISMATCH)

        if (
            replacement.status is not ComponentStatus.HEALTHY
            or replacement.config_verified is not True
        ):
            return reject(R.RECOVERY_PAIR_INELIGIBLE)

        return result(
            O.REVIEWABLE_REFERENCE,
            R.REFERENCE_ONLY,
            tuple(
                RecoveryCandidateReference(
                    item.component_id,
                    item.component_generation,
                    item.role,
                    item.status,
                    item.standby_for,
                )
                for item in proposed
            ),
            ownership=True,
            generations=True,
        )

    except sqlite3.Error:
        return unknown(R.STORAGE_EVIDENCE_UNAVAILABLE)

    except (ValueError, TypeError, IndexError):
        return reject(R.RECOVERY_PAIR_INELIGIBLE)
