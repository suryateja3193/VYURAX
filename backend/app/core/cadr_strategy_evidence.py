"""Non-executing Layer 1 CADR strategy eligibility assessment."""

import json
import math

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import Enum

from backend.app.core.cadr_engine import (
    DefensiveStrategy,
    RotationStatus,
)
from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    SecurityComponent,
)
from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)
from backend.app.core.health_integration import (
    IntegratedHealthAssessment,
)
from backend.app.models.health_models import HealthState
from backend.app.models.threat_models import (
    fingerprint,
    normalize_timestamp,
    validate_digest,
    validate_identifier,
    validate_integer,
)


MAX_GENERATION = 2**63 - 1
MAX_EVIDENCE_AGE = timedelta(minutes=5)

REQUIRED_ASSERTIONS = (
    "strategy_revision_consistent",
    "active_assignment_consistent",
    "current_configuration_consistent",
    "target_configuration_consistent",
    "component_generation_consistent",
    "rotation_need_corroborated",
    "operation_ownership_clear_reported",
)


class RotationEligibilityState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    EVIDENCE_CONSISTENT = "EVIDENCE_CONSISTENT"


def _formation(value):
    if type(value) is not str or value not in (
        "primary", "secondary"
    ):
        raise ValueError("Invalid formation.")


def _validate_json(value, *, depth=0):
    if depth > 16:
        raise ValueError("Strategy parameter nesting exceeds limit.")

    if value is None or type(value) in (str, bool):
        return

    if type(value) is int:
        if not -MAX_GENERATION <= value <= MAX_GENERATION:
            raise ValueError("Strategy parameter integer out of range.")
        return

    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Non-finite strategy parameter.")
        return

    if type(value) is list:
        if len(value) > 1024:
            raise ValueError("Strategy parameter list too large.")

        for item in value:
            _validate_json(item, depth=depth + 1)
        return

    if type(value) is dict:
        if len(value) > 1024:
            raise ValueError("Strategy parameter mapping too large.")

        for key, item in value.items():
            validate_identifier(key)
            _validate_json(item, depth=depth + 1)
        return

    raise TypeError("Unsupported strategy parameter type.")


def strategy_snapshot_fingerprint(strategy):
    if type(strategy) is not DefensiveStrategy:
        raise TypeError("Invalid defensive strategy.")

    validate_identifier(strategy.strategy_id)
    validate_identifier(strategy.enforcement_method)
    validate_integer(strategy.layer_id, 1, 8)
    _formation(strategy.formation)

    if type(strategy.status) is not RotationStatus:
        raise TypeError("Invalid strategy status.")

    if type(strategy.verified) is not bool:
        raise TypeError("Invalid strategy verification flag.")

    if type(strategy.parameters) is not dict:
        raise TypeError("Invalid strategy parameters.")

    _validate_json(strategy.parameters)

    parameters = json.dumps(
        strategy.parameters,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )

    if len(parameters.encode("utf-8")) > 1024 * 1024:
        raise ValueError("Strategy parameters exceed size limit.")

    return fingerprint(
        b"VYURAX:CADR:STRATEGY:SNAPSHOT:V1",
        {
            "strategy_id": strategy.strategy_id,
            "formation": strategy.formation,
            "layer_id": strategy.layer_id,
            "enforcement_method": strategy.enforcement_method,
            "parameters": json.loads(parameters),
            "status": strategy.status.value,
            "verified": strategy.verified,
        },
    )


@dataclass(frozen=True, slots=True)
class StrategyRevisionSnapshot:
    formation: str
    layer_id: int
    strategy_generation: int
    active_strategy_id: str | None
    configuration_digest: str | None
    updated_at: datetime

    def __post_init__(self):
        _formation(self.formation)
        validate_integer(self.layer_id, 1, 1)
        validate_integer(
            self.strategy_generation, 0, MAX_GENERATION
        )

        if (
            (self.active_strategy_id is None)
            != (self.configuration_digest is None)
        ):
            raise ValueError("Incomplete strategy binding.")

        if self.active_strategy_id is not None:
            validate_identifier(self.active_strategy_id)
            validate_digest(self.configuration_digest)

            if self.strategy_generation == 0:
                raise ValueError("Invalid generation-zero binding.")

        object.__setattr__(
            self, "updated_at",
            normalize_timestamp(self.updated_at),
        )

    def payload(self):
        return {
            "formation": self.formation,
            "layer_id": self.layer_id,
            "strategy_generation": self.strategy_generation,
            "active_strategy_id": self.active_strategy_id,
            "configuration_digest": self.configuration_digest,
            "updated_at": self.updated_at.isoformat(),
        }

    @property
    def revision_id(self):
        return fingerprint(
            b"VYURAX:CADR:STRATEGY:REVISION:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class RotationStrategyEvidence:
    revision_id: str
    current_strategy_fingerprint: str
    target_strategy_fingerprint: str
    component_fingerprint: str
    current_configuration_digest: str
    target_configuration_digest: str
    health_assessment_id: str
    observer_id: str
    observed_at: datetime
    record_digest: str

    strategy_revision_consistent: bool | None = None
    active_assignment_consistent: bool | None = None
    current_configuration_consistent: bool | None = None
    target_configuration_consistent: bool | None = None
    component_generation_consistent: bool | None = None
    rotation_need_corroborated: bool | None = None
    operation_ownership_clear_reported: bool | None = None

    def __post_init__(self):
        for name in (
            "revision_id",
            "current_strategy_fingerprint",
            "target_strategy_fingerprint",
            "component_fingerprint",
            "current_configuration_digest",
            "target_configuration_digest",
            "health_assessment_id",
            "record_digest",
        ):
            validate_digest(getattr(self, name))

        validate_identifier(self.observer_id)

        object.__setattr__(
            self, "observed_at",
            normalize_timestamp(self.observed_at),
        )

        for name in REQUIRED_ASSERTIONS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError(f"Invalid assertion: {name}")

    def payload(self):
        return {
            "revision_id": self.revision_id,
            "current_strategy_fingerprint":
                self.current_strategy_fingerprint,
            "target_strategy_fingerprint":
                self.target_strategy_fingerprint,
            "component_fingerprint": self.component_fingerprint,
            "current_configuration_digest":
                self.current_configuration_digest,
            "target_configuration_digest":
                self.target_configuration_digest,
            "health_assessment_id": self.health_assessment_id,
            "observer_id": self.observer_id,
            "observed_at": self.observed_at.isoformat(),
            "record_digest": self.record_digest,
            **{
                name: getattr(self, name)
                for name in REQUIRED_ASSERTIONS
            },
        }

    @property
    def evidence_id(self):
        return fingerprint(
            b"VYURAX:CADR:STRATEGY:EVIDENCE:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class RotationEligibilityAssessment:
    state: RotationEligibilityState
    revision_id: str
    current_strategy_fingerprint: str
    target_strategy_fingerprint: str
    component_fingerprint: str
    health_assessment_id: str | None
    evidence_id: str | None
    expected_observer_id: str
    expected_target_configuration_digest: str
    evaluated_at: datetime
    max_age: timedelta
    reasons: tuple[str, ...]

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:CADR:ELIGIBILITY:V1",
            {
                "state": self.state.value,
                "revision_id": self.revision_id,
                "current_strategy_fingerprint":
                    self.current_strategy_fingerprint,
                "target_strategy_fingerprint":
                    self.target_strategy_fingerprint,
                "component_fingerprint":
                    self.component_fingerprint,
                "health_assessment_id":
                    self.health_assessment_id,
                "evidence_id": self.evidence_id,
                "expected_observer_id":
                    self.expected_observer_id,
                "expected_target_configuration_digest":
                    self.expected_target_configuration_digest,
                "evaluated_at": self.evaluated_at.isoformat(),
                "max_age_microseconds":
                    self.max_age // timedelta(microseconds=1),
                "reasons": self.reasons,
            },
        )

    @property
    def rotation_authorized(self):
        return False

    @property
    def automatic_rotation_authorized(self):
        return False

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def operational_eligibility_established(self):
        return False

    @property
    def durable_revision_verified(self):
        return False

    @property
    def durable_ownership_verified(self):
        return False

    @property
    def policy_validation_completed(self):
        return False

    @property
    def rate_limit_verified(self):
        return False

    @property
    def configuration_mutation_authorized(self):
        return False

    @property
    def strategy_mutation_authorized(self):
        return False


class RotationEligibilityService:
    @staticmethod
    def assess(
        revision,
        current,
        target,
        component,
        health,
        evidence,
        *,
        expected_observer_id,
        expected_target_configuration_digest,
        evaluated_at,
        max_age,
    ):
        if type(revision) is not StrategyRevisionSnapshot:
            raise TypeError("Invalid strategy revision.")

        if type(component) is not SecurityComponent:
            raise TypeError("Invalid component snapshot.")

        if (
            health is not None
            and type(health) is not IntegratedHealthAssessment
        ):
            raise TypeError("Invalid component health assessment.")

        if (
            evidence is not None
            and type(evidence) is not RotationStrategyEvidence
        ):
            raise TypeError("Invalid rotation evidence.")

        validate_identifier(expected_observer_id)
        validate_digest(expected_target_configuration_digest)

        evaluated_at = normalize_timestamp(evaluated_at)

        if (
            type(max_age) is not timedelta
            or max_age <= timedelta(0)
            or max_age > MAX_EVIDENCE_AGE
        ):
            raise ValueError("Invalid rotation evidence lifetime.")

        current_id = strategy_snapshot_fingerprint(current)
        target_id = strategy_snapshot_fingerprint(target)

        component = replace(component)

        component_id = component_snapshot_fingerprint(component)

        blocked = []
        missing = []

        for condition, reason in (
            (
                current.layer_id == target.layer_id
                    == component.layer_id == revision.layer_id == 1,
                "LAYER_MISMATCH",
            ),
            (
                current.formation == target.formation
                    == component.formation.value
                    == revision.formation,
                "FORMATION_MISMATCH",
            ),
            (
                current.strategy_id != target.strategy_id,
                "IDENTICAL_STRATEGY",
            ),
            (
                current.status is RotationStatus.ACTIVE,
                "CURRENT_NOT_ACTIVE",
            ),
            (
                target.status is RotationStatus.INACTIVE,
                "TARGET_NOT_INACTIVE",
            ),
            (
                current.verified and target.verified,
                "UNVERIFIED_STRATEGY",
            ),
            (
                component.role is ComponentRole.ACTIVE,
                "COMPONENT_NOT_ACTIVE",
            ),
            (
                component.status is ComponentStatus.HEALTHY,
                "COMPONENT_NOT_HEALTHY",
            ),
            (
                component.config_verified is True,
                "COMPONENT_CONFIGURATION_UNVERIFIED",
            ),
            (
                component.component_generation < MAX_GENERATION,
                "COMPONENT_GENERATION_EXHAUSTED",
            ),
            (
                revision.strategy_generation < MAX_GENERATION,
                "STRATEGY_GENERATION_EXHAUSTED",
            ),
            (
                revision.updated_at <= evaluated_at,
                "FUTURE_STRATEGY_REVISION",
            ),
        ):
            if not condition:
                blocked.append(reason)

        if revision.active_strategy_id is None:
            missing.append("STRATEGY_BINDING_UNKNOWN")

        elif revision.active_strategy_id != current.strategy_id:
            blocked.append("ACTIVE_STRATEGY_BINDING_MISMATCH")

        if (
            revision.configuration_digest is not None
            and revision.configuration_digest
                == expected_target_configuration_digest
        ):
            blocked.append("IDENTICAL_CONFIGURATION_BINDING")

        if health is None:
            missing.append("HEALTH_EVIDENCE_MISSING")

        else:
            if health.component_id != component.component_id:
                blocked.append("HEALTH_COMPONENT_MISMATCH")

            if health.evaluated_at > evaluated_at:
                blocked.append("FUTURE_HEALTH_ASSESSMENT")

            elif evaluated_at - health.evaluated_at > max_age:
                blocked.append("STALE_HEALTH_ASSESSMENT")

            if not health.complete:
                missing.append("HEALTH_DOMAINS_INCOMPLETE")

            for observation in health.observations:
                if observation.observer_id != expected_observer_id:
                    blocked.append("HEALTH_OBSERVER_MISMATCH")

                if observation.observed_at > evaluated_at:
                    blocked.append("FUTURE_HEALTH_OBSERVATION")
                    continue

                effective = observation.effective_state(
                    evaluated_at, max_age
                )

                if effective in (
                    HealthState.UNAVAILABLE,
                    HealthState.DEGRADED,
                ):
                    blocked.append("HEALTH_CONFLICT")

                elif effective is not HealthState.HEALTHY:
                    missing.append("HEALTH_INCONCLUSIVE")

        if evidence is None:
            missing.append("ROTATION_EVIDENCE_MISSING")

        else:
            for actual, expected, reason in (
                (
                    evidence.revision_id,
                    revision.revision_id,
                    "REVISION_BINDING_MISMATCH",
                ),
                (
                    evidence.current_strategy_fingerprint,
                    current_id,
                    "CURRENT_STRATEGY_MISMATCH",
                ),
                (
                    evidence.target_strategy_fingerprint,
                    target_id,
                    "TARGET_STRATEGY_MISMATCH",
                ),
                (
                    evidence.component_fingerprint,
                    component_id,
                    "COMPONENT_SNAPSHOT_MISMATCH",
                ),
                (
                    evidence.target_configuration_digest,
                    expected_target_configuration_digest,
                    "TARGET_CONFIGURATION_MISMATCH",
                ),
                (
                    evidence.observer_id,
                    expected_observer_id,
                    "OBSERVER_MISMATCH",
                ),
            ):
                if actual != expected:
                    blocked.append(reason)

            if (
                revision.configuration_digest is not None
                and evidence.current_configuration_digest
                    != revision.configuration_digest
            ):
                blocked.append("CURRENT_CONFIGURATION_MISMATCH")

            if evidence.observed_at > evaluated_at:
                blocked.append("FUTURE_ROTATION_EVIDENCE")

            elif evaluated_at - evidence.observed_at > max_age:
                blocked.append("STALE_ROTATION_EVIDENCE")

            if evidence.observed_at < revision.updated_at:
                blocked.append("EVIDENCE_PREDATES_REVISION")

            if health is not None:
                if evidence.health_assessment_id != health.assessment_id:
                    blocked.append("HEALTH_BINDING_MISMATCH")

                if health.evaluated_at > evidence.observed_at:
                    blocked.append("HEALTH_EVIDENCE_ORDER_MISMATCH")

            for name in REQUIRED_ASSERTIONS:
                value = getattr(evidence, name)

                if value is False:
                    blocked.append(name.upper() + "_FALSE")

                elif value is None:
                    missing.append(name.upper() + "_UNKNOWN")

        if blocked:
            state = RotationEligibilityState.BLOCKED

        elif missing:
            state = RotationEligibilityState.INDETERMINATE

        else:
            state = RotationEligibilityState.EVIDENCE_CONSISTENT

        return RotationEligibilityAssessment(
            state=state,
            revision_id=revision.revision_id,
            current_strategy_fingerprint=current_id,
            target_strategy_fingerprint=target_id,
            component_fingerprint=component_id,
            health_assessment_id=(
                health.assessment_id if health is not None else None
            ),
            evidence_id=(
                evidence.evidence_id if evidence is not None else None
            ),
            expected_observer_id=expected_observer_id,
            expected_target_configuration_digest=(
                expected_target_configuration_digest
            ),
            evaluated_at=evaluated_at,
            max_age=max_age,
            reasons=tuple(dict.fromkeys(blocked + missing)),
        )
