"""Reference-only Layer 3 controlled defensive rotation.

Validates detached CADR strategies, supplied identity-policy
references, current health references and a read-only database
snapshot. No actual rotation, ownership acquisition, external
configuration change or access-control decision is performed.
"""

from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from hashlib import sha256
import json
import re
import sqlite3

from backend.app.core.cadr_engine import (
    CADREngine,
    DefensiveStrategy,
    RotationStatus,
)

from backend.app.core.component_manager import (
    Formation,
    ComponentRole,
    ComponentStatus,
    MAX_COMPONENT_GENERATION,
)

from backend.app.core.policy_validator import PolicyValidator

from backend.app.core.operation_ownership import (
    restricted_operation_components,
)

from backend.app.core.health_integration import (
    IntegratedHealthAssessment,
)

from backend.app.models.health_models import (
    HealthDomain,
    HealthState,
)

from backend.app.core.layer3_aslfr_integration import (
    _read_component,
)


MAX_GENERATION = 2**63 - 1
MAX_AGE = timedelta(seconds=300)
ROTATION_WINDOW = timedelta(seconds=60)
MAX_ATTEMPTS = 5
MAX_ATTEMPT_RECORDS = 256


class RotationReferenceOutcome(str, Enum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    REJECTED = "REJECTED"
    UNKNOWN = "UNKNOWN"


class RotationReferenceReason(str, Enum):
    REFERENCE_ONLY = "REFERENCE_ONLY"
    SCOPE_MISMATCH = "SCOPE_MISMATCH"
    STRATEGY_STATE_MISMATCH = "STRATEGY_STATE_MISMATCH"
    STRATEGY_BINDING_MISMATCH = "STRATEGY_BINDING_MISMATCH"
    POLICY_REFERENCE_MISMATCH = "POLICY_REFERENCE_MISMATCH"
    POLICY_VALIDATION_FAILED = "POLICY_VALIDATION_FAILED"
    READ_ONLY_CONTEXT_REQUIRED = "READ_ONLY_CONTEXT_REQUIRED"
    OWNERSHIP_CONFLICT = "OWNERSHIP_CONFLICT"
    STORAGE_EVIDENCE_UNAVAILABLE = "STORAGE_EVIDENCE_UNAVAILABLE"
    COMPONENT_MISSING = "COMPONENT_MISSING"
    COMPONENT_STATE_MISMATCH = "COMPONENT_STATE_MISMATCH"
    GENERATION_MISMATCH = "GENERATION_MISMATCH"
    GENERATION_EXHAUSTED = "GENERATION_EXHAUSTED"
    HEALTH_EVIDENCE_MISSING = "HEALTH_EVIDENCE_MISSING"
    HEALTH_EVIDENCE_INVALID = "HEALTH_EVIDENCE_INVALID"
    STALE_EVIDENCE = "STALE_EVIDENCE"
    FUTURE_EVIDENCE = "FUTURE_EVIDENCE"
    ATTEMPT_WINDOW_INCOMPLETE = "ATTEMPT_WINDOW_INCOMPLETE"
    ATTEMPT_LIMIT_REACHED = "ATTEMPT_LIMIT_REACHED"


def _identifier(value):
    if (
        type(value) is not str
        or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}", value
        ) is None
    ):
        raise ValueError("Invalid bounded reference")


def _integer(value, minimum=0, maximum=MAX_GENERATION):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("Invalid reference generation or revision")


def _time(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware datetime required")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class IdentityPolicyReference:
    policy_reference: str
    policy_revision: int

    def __post_init__(self):
        _identifier(self.policy_reference)
        _integer(self.policy_revision, minimum=1)

    def parameters(self):
        return {
            "identity_policy_reference": self.policy_reference,
            "identity_policy_revision": self.policy_revision,
            "require_authentication": True,
            "require_authorization": True,
            "default_deny": True,
        }


def configuration_fingerprint(method, policy):
    _identifier(method)

    if type(policy) is not IdentityPolicyReference:
        raise ValueError("Invalid identity policy reference")

    payload = {
        "schema": "VYURAX:L3:CADR:REFERENCE:V1",
        "enforcement_method": method,
        "parameters": policy.parameters(),
    }

    return sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class Layer3RotationRequest:
    rotation_reference: str
    formation: Formation
    current_strategy_id: str
    target_strategy_id: str
    active_component_id: str
    standby_component_id: str
    expected_strategy_generation: int
    expected_active_generation: int
    expected_standby_generation: int
    identity_policy: IdentityPolicyReference
    observed_at: datetime

    def __post_init__(self):
        for value in (
            self.rotation_reference,
            self.current_strategy_id,
            self.target_strategy_id,
            self.active_component_id,
            self.standby_component_id,
        ):
            _identifier(value)

        if type(self.formation) is not Formation:
            raise ValueError("Invalid formation")

        if self.current_strategy_id == self.target_strategy_id:
            raise ValueError("Rotation requires distinct strategies")

        if self.active_component_id == self.standby_component_id:
            raise ValueError("Distinct component identities required")

        _integer(self.expected_strategy_generation, minimum=1)
        _integer(
            self.expected_active_generation,
            maximum=MAX_COMPONENT_GENERATION,
        )
        _integer(
            self.expected_standby_generation,
            maximum=MAX_COMPONENT_GENERATION,
        )

        if type(self.identity_policy) is not IdentityPolicyReference:
            raise ValueError("Invalid identity policy reference")

        _time(self.observed_at)


@dataclass(frozen=True, slots=True)
class RotationAttemptReference:
    formation: Formation
    coverage_started_at: datetime
    observed_at: datetime
    attempts: tuple[datetime, ...] = ()

    def __post_init__(self):
        if type(self.formation) is not Formation:
            raise ValueError("Invalid attempt-window formation")

        start = _time(self.coverage_started_at)
        end = _time(self.observed_at)

        if start > end:
            raise ValueError("Invalid attempt coverage interval")

        if (
            type(self.attempts) is not tuple
            or len(self.attempts) > MAX_ATTEMPT_RECORDS
        ):
            raise ValueError("Invalid bounded attempt inventory")

        timestamps = tuple(_time(item) for item in self.attempts)

        if any(not start <= item <= end for item in timestamps):
            raise ValueError("Attempt outside supplied coverage")

        if timestamps != tuple(sorted(timestamps)):
            raise ValueError("Attempt timestamps are not ordered")


@dataclass(frozen=True, slots=True)
class Layer3RotationAssessment:
    rotation_reference: str
    outcome: RotationReferenceOutcome
    reason: RotationReferenceReason
    evaluated_at: datetime

    proposed_strategy_generation: int | None = None
    current_strategy_id: str | None = None
    target_strategy_id: str | None = None
    configuration_digest: str | None = None
    health_assessment_ids: tuple[str, ...] = ()
    observed_attempt_count: int | None = None

    ownership_snapshot_clear: bool = False
    policy_reference_preserved: bool = False

    access_granted: bool = field(default=False, init=False)
    privileges_expanded: bool = field(default=False, init=False)
    identity_policy_bypassed: bool = field(default=False, init=False)
    trust_restored: bool = field(default=False, init=False)
    external_configuration_verified: bool = field(
        default=False, init=False
    )
    external_configuration_changed: bool = field(
        default=False, init=False
    )
    rotation_executed: bool = field(default=False, init=False)
    durable_rotation_ownership_acquired: bool = field(
        default=False, init=False
    )
    operational_rate_limit_verified: bool = field(
        default=False, init=False
    )
    snapshot_provenance_authenticated: bool = field(
        default=False, init=False
    )
    operationally_authorized: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(
        default=False, init=False
    )
    human_review_required: bool = field(default=True, init=False)
    fresh_authentication_required: bool = field(default=True, init=False)
    fresh_authorization_required: bool = field(default=True, init=False)


def _matches_policy(strategy, policy):
    expected = policy.parameters()

    if type(strategy.parameters) is not dict:
        return False

    if set(strategy.parameters) != set(expected):
        return False

    return all(
        type(strategy.parameters[key]) is type(value)
        and strategy.parameters[key] == value
        for key, value in expected.items()
    )


def _health_reason(health, component, updated_at, now):
    R = RotationReferenceReason

    if health is None:
        return R.HEALTH_EVIDENCE_MISSING

    if type(health) is not IntegratedHealthAssessment:
        return R.HEALTH_EVIDENCE_INVALID

    if (
        health.component_id != component.component_id
        or health.complete is not True
        or health.state is not HealthState.HEALTHY
        or set(item.domain for item in health.observations)
        != set(HealthDomain)
        or len(health.observations) != len(tuple(HealthDomain))
    ):
        return R.HEALTH_EVIDENCE_INVALID

    assessed = _time(health.evaluated_at)

    if assessed > now:
        return R.FUTURE_EVIDENCE

    if (
        type(health.max_age) is not timedelta
        or health.max_age <= timedelta(0)
    ):
        return R.HEALTH_EVIDENCE_INVALID

    age = min(health.max_age, MAX_AGE)

    if now - assessed >= age:
        return R.STALE_EVIDENCE

    for item in health.observations:
        observed = _time(item.observed_at)

        if (
            item.component_id != component.component_id
            or item.state is not HealthState.HEALTHY
        ):
            return R.HEALTH_EVIDENCE_INVALID

        if observed > assessed or observed > now:
            return R.FUTURE_EVIDENCE

        if observed < updated_at or now - observed >= age:
            return R.STALE_EVIDENCE

    return None


def assess_layer3_rotation_reference(
    request,
    connection,
    current_strategy,
    target_strategy,
    policy_validator,
    active_health,
    standby_health,
    attempt_reference,
    evaluated_at,
):
    """Revalidate a detached Layer 3 reference without executing it."""

    if type(request) is not Layer3RotationRequest:
        raise ValueError("Invalid rotation request")

    now = _time(evaluated_at)
    observed = _time(request.observed_at)

    O = RotationReferenceOutcome
    R = RotationReferenceReason

    def rejected(reason):
        return Layer3RotationAssessment(
            request.rotation_reference,
            O.REJECTED,
            reason,
            now,
        )

    def unknown(reason):
        return Layer3RotationAssessment(
            request.rotation_reference,
            O.UNKNOWN,
            reason,
            now,
        )

    if observed > now:
        return rejected(R.FUTURE_EVIDENCE)

    if now - observed >= MAX_AGE:
        return rejected(R.STALE_EVIDENCE)

    prefix = f"L3-{request.formation.value.upper()}"

    identities = {
        request.active_component_id,
        request.standby_component_id,
    }

    if identities != {
        prefix + "-ACTIVE",
        prefix + "-STANDBY",
    }:
        return rejected(R.SCOPE_MISMATCH)

    if (
        type(current_strategy) is not DefensiveStrategy
        or type(target_strategy) is not DefensiveStrategy
        or type(policy_validator) is not PolicyValidator
    ):
        return rejected(R.POLICY_VALIDATION_FAILED)

    current = deepcopy(current_strategy)
    target = deepcopy(target_strategy)

    for strategy in (current, target):
        if (
            type(strategy.layer_id) is not int
            or strategy.layer_id != 3
            or strategy.formation != request.formation.value
        ):
            return rejected(R.SCOPE_MISMATCH)

        if strategy.verified is not True:
            return rejected(R.STRATEGY_STATE_MISMATCH)

    if (
        current.strategy_id != request.current_strategy_id
        or target.strategy_id != request.target_strategy_id
    ):
        return rejected(R.STRATEGY_BINDING_MISMATCH)

    if (
        current.status is not RotationStatus.ACTIVE
        or target.status is not RotationStatus.INACTIVE
    ):
        return rejected(R.STRATEGY_STATE_MISMATCH)

    if (
        current.enforcement_method != target.enforcement_method
        or not _matches_policy(current, request.identity_policy)
        or not _matches_policy(target, request.identity_policy)
    ):
        return rejected(R.POLICY_REFERENCE_MISMATCH)

    try:
        digest = configuration_fingerprint(
            current.enforcement_method,
            request.identity_policy,
        )
    except ValueError:
        return rejected(R.POLICY_REFERENCE_MISMATCH)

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

        revision = connection.execute(
            """
            SELECT strategy_generation, active_strategy_id,
                   configuration_digest, updated_at
            FROM defensive_strategy_revisions
            WHERE formation=? AND layer_id=?
            """,
            (request.formation.value, 3),
        ).fetchone()

        if revision is None:
            return unknown(R.STRATEGY_BINDING_MISMATCH)

        generation = revision[0]

        _integer(generation)

        if generation != request.expected_strategy_generation:
            return rejected(R.GENERATION_MISMATCH)

        if generation >= MAX_GENERATION:
            return rejected(R.GENERATION_EXHAUSTED)

        if (
            revision[1] != request.current_strategy_id
            or revision[2] != digest
        ):
            return rejected(R.STRATEGY_BINDING_MISMATCH)

        if _time(datetime.fromisoformat(revision[3])) > observed:
            return rejected(R.FUTURE_EVIDENCE)

        restrictions = restricted_operation_components(
            connection,
            tuple(sorted(identities)),
        )

        if type(restrictions) is not set:
            return unknown(R.STORAGE_EVIDENCE_UNAVAILABLE)

        if restrictions:
            return rejected(R.OWNERSHIP_CONFLICT)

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

        if active_updated > observed or standby_updated > observed:
            return rejected(R.FUTURE_EVIDENCE)

        if (
            active.layer_id != 3
            or standby.layer_id != 3
            or active.formation is not request.formation
            or standby.formation is not request.formation
            or active.component_id != request.active_component_id
            or standby.component_id != request.standby_component_id
            or active.function != standby.function
        ):
            return rejected(R.SCOPE_MISMATCH)

        if (
            active.component_generation
            != request.expected_active_generation
            or standby.component_generation
            != request.expected_standby_generation
        ):
            return rejected(R.GENERATION_MISMATCH)

        if (
            active.role is not ComponentRole.ACTIVE
            or standby.role is not ComponentRole.STANDBY
            or active.standby_for is not None
            or standby.standby_for != active.component_id
            or active.status is not ComponentStatus.HEALTHY
            or standby.status is not ComponentStatus.HEALTHY
            or active.config_verified is not True
            or standby.config_verified is not True
        ):
            return rejected(R.COMPONENT_STATE_MISMATCH)

        for health, component, updated in (
            (active_health, active, active_updated),
            (standby_health, standby, standby_updated),
        ):
            reason = _health_reason(
                health, component, updated, now
            )

            if reason is R.HEALTH_EVIDENCE_MISSING:
                return unknown(reason)

            if reason is not None:
                return rejected(reason)

        if attempt_reference is None:
            return unknown(R.ATTEMPT_WINDOW_INCOMPLETE)

        if type(attempt_reference) is not RotationAttemptReference:
            return rejected(R.ATTEMPT_WINDOW_INCOMPLETE)

        if attempt_reference.formation is not request.formation:
            return rejected(R.SCOPE_MISMATCH)

        attempt_time = _time(attempt_reference.observed_at)

        if attempt_time > now:
            return rejected(R.FUTURE_EVIDENCE)

        if (
            attempt_time != now
            or _time(attempt_reference.coverage_started_at)
            > now - ROTATION_WINDOW
        ):
            return unknown(R.ATTEMPT_WINDOW_INCOMPLETE)

        count = sum(
            _time(timestamp) > now - ROTATION_WINDOW
            for timestamp in attempt_reference.attempts
        )

        if count >= MAX_ATTEMPTS:
            return rejected(R.ATTEMPT_LIMIT_REACHED)

        # The engine below is a detached, local instance.
        # Registering and activating its initial reference state
        # does not affect a runtime engine or external system.
        try:
            engine = CADREngine(
                deepcopy(policy_validator),
                max_rotations_per_window=MAX_ATTEMPTS,
                rotation_window_seconds=ROTATION_WINDOW.total_seconds(),
            )

            current.status = RotationStatus.INACTIVE

            engine.register_strategy(current)
            engine.register_strategy(target)
            engine.activate_initial_strategy(current.strategy_id)

            valid = engine.validate_transition(
                current.strategy_id,
                target.strategy_id,
            )

            engine._validate_policy(target)

            if valid is not True or engine.rotation_history:
                return rejected(R.POLICY_VALIDATION_FAILED)

        except (ValueError, TypeError, RuntimeError):
            return rejected(R.POLICY_VALIDATION_FAILED)

        return Layer3RotationAssessment(
            request.rotation_reference,
            O.REVIEWABLE_REFERENCE,
            R.REFERENCE_ONLY,
            now,
            proposed_strategy_generation=generation + 1,
            current_strategy_id=current.strategy_id,
            target_strategy_id=target.strategy_id,
            configuration_digest=digest,
            health_assessment_ids=(
                active_health.assessment_id,
                standby_health.assessment_id,
            ),
            observed_attempt_count=count,
            ownership_snapshot_clear=True,
            policy_reference_preserved=True,
        )

    except sqlite3.Error:
        return unknown(R.STORAGE_EVIDENCE_UNAVAILABLE)

    except (ValueError, TypeError, IndexError, RuntimeError):
        return rejected(R.COMPONENT_STATE_MISMATCH)
