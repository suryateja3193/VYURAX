"""Non-executing CADR policy and generation safeguards."""

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.core.cadr_engine import (
    CADREngine,
    RotationStatus,
)
from backend.app.core.policy_validator import PolicyValidator
from backend.app.core.cadr_strategy_evidence import (
    MAX_GENERATION,
    RotationEligibilityService,
    RotationEligibilityState,
    strategy_snapshot_fingerprint,
)
from backend.app.models.threat_models import (
    fingerprint,
    normalize_timestamp,
    validate_digest,
    validate_identifier,
    validate_integer,
)


MAX_ROTATIONS = 5
ROTATION_WINDOW = timedelta(seconds=60)
MAX_ATTEMPT_RECORDS = 1024

POLICY_ASSERTIONS = (
    "policy_reference_consistent",
    "attempt_history_complete_reported",
    "operation_ownership_clear_reported",
    "durable_revision_current_reported",
    "target_configuration_approved_reported",
)


class RotationSafeguardState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    EVIDENCE_CONSISTENT = "EVIDENCE_CONSISTENT"


@dataclass(frozen=True, slots=True)
class RotationAttemptWindow:
    formation: str
    layer_id: int
    observed_at: datetime
    coverage_started_at: datetime
    attempts: tuple[datetime, ...]

    def __post_init__(self):
        if type(self.formation) is not str or self.formation not in (
            "primary", "secondary"
        ):
            raise ValueError("Invalid attempt-window formation.")

        validate_integer(self.layer_id, 1, 1)

        observed = normalize_timestamp(self.observed_at)
        started = normalize_timestamp(self.coverage_started_at)

        if started > observed:
            raise ValueError("Invalid attempt-window coverage.")

        if type(self.attempts) is not tuple:
            raise TypeError("Attempt records must be a tuple.")

        if len(self.attempts) > MAX_ATTEMPT_RECORDS:
            raise ValueError("Too many attempt records.")

        attempts = tuple(
            normalize_timestamp(value)
            for value in self.attempts
        )

        if tuple(sorted(attempts)) != attempts:
            raise ValueError("Attempt timestamps must be ordered.")

        if any(
            value < started or value > observed
            for value in attempts
        ):
            raise ValueError("Attempt outside recorded coverage.")

        object.__setattr__(self, "observed_at", observed)
        object.__setattr__(self, "coverage_started_at", started)
        object.__setattr__(self, "attempts", attempts)

    def payload(self):
        return {
            "formation": self.formation,
            "layer_id": self.layer_id,
            "observed_at": self.observed_at.isoformat(),
            "coverage_started_at":
                self.coverage_started_at.isoformat(),
            "attempts": [
                value.isoformat() for value in self.attempts
            ],
        }

    @property
    def window_id(self):
        return fingerprint(
            b"VYURAX:CADR:ATTEMPT:WINDOW:V1",
            self.payload(),
        )

    def count_at(self, evaluated_at):
        evaluated_at = normalize_timestamp(evaluated_at)

        if evaluated_at < self.observed_at:
            raise ValueError("Evaluation precedes window observation.")

        boundary = evaluated_at - ROTATION_WINDOW

        return sum(
            boundary < value <= evaluated_at
            for value in self.attempts
        )


@dataclass(frozen=True, slots=True)
class RotationPolicyEvidence:
    eligibility_assessment_id: str
    policy_reference_digest: str
    attempt_window_id: str
    observer_id: str
    observed_at: datetime
    record_digest: str
    policy_reference_consistent: bool | None = None
    attempt_history_complete_reported: bool | None = None
    operation_ownership_clear_reported: bool | None = None
    durable_revision_current_reported: bool | None = None
    target_configuration_approved_reported: bool | None = None

    def __post_init__(self):
        for name in (
            "eligibility_assessment_id",
            "policy_reference_digest",
            "attempt_window_id",
            "record_digest",
        ):
            validate_digest(getattr(self, name))

        validate_identifier(self.observer_id)

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

        for name in POLICY_ASSERTIONS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError(f"Invalid policy assertion: {name}")

    def payload(self):
        return {
            "eligibility_assessment_id":
                self.eligibility_assessment_id,
            "policy_reference_digest":
                self.policy_reference_digest,
            "attempt_window_id": self.attempt_window_id,
            "observer_id": self.observer_id,
            "observed_at": self.observed_at.isoformat(),
            "record_digest": self.record_digest,
            **{
                name: getattr(self, name)
                for name in POLICY_ASSERTIONS
            },
        }

    @property
    def evidence_id(self):
        return fingerprint(
            b"VYURAX:CADR:POLICY:EVIDENCE:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class RotationSafeguardAssessment:
    state: RotationSafeguardState
    eligibility_assessment_id: str
    policy_reference_digest: str
    attempt_window_id: str | None
    policy_evidence_id: str | None
    current_generation: int
    proposed_generation: int | None
    observed_attempt_count: int | None
    laboratory_policy_valid: bool
    evaluated_at: datetime
    reasons: tuple[str, ...]

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:CADR:SAFEGUARD:ASSESSMENT:V1",
            {
                "state": self.state.value,
                "eligibility_assessment_id":
                    self.eligibility_assessment_id,
                "policy_reference_digest":
                    self.policy_reference_digest,
                "attempt_window_id":
                    self.attempt_window_id,
                "policy_evidence_id":
                    self.policy_evidence_id,
                "current_generation":
                    self.current_generation,
                "proposed_generation":
                    self.proposed_generation,
                "observed_attempt_count":
                    self.observed_attempt_count,
                "laboratory_policy_valid":
                    self.laboratory_policy_valid,
                "evaluated_at":
                    self.evaluated_at.isoformat(),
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
    def operational_policy_validated(self):
        return False

    @property
    def operational_rate_limit_verified(self):
        return False

    @property
    def durable_revision_verified(self):
        return False

    @property
    def durable_ownership_verified(self):
        return False

    @property
    def strategy_mutation_authorized(self):
        return False

    @property
    def configuration_mutation_authorized(self):
        return False


def _validate_detached_policy(current, target, policy_validator):
    """Validate supplied laboratory strategies without rotation."""

    if type(policy_validator) is not PolicyValidator:
        raise TypeError("Expected the existing PolicyValidator.")

    validator = deepcopy(policy_validator)
    current = deepcopy(current)
    target = deepcopy(target)

    engine = CADREngine(
        validator,
        max_rotations_per_window=MAX_ROTATIONS,
        rotation_window_seconds=ROTATION_WINDOW.total_seconds(),
    )

    # Registration and activation affect only detached objects.
    current.status = RotationStatus.INACTIVE
    engine.register_strategy(current)
    engine.register_strategy(target)
    engine.activate_initial_strategy(current.strategy_id)

    engine.validate_transition(
        current.strategy_id, target.strategy_id
    )

    engine._validate_policy(target)

    return True


class RotationSafeguardService:
    @staticmethod
    def assess(
        revision,
        current,
        target,
        component,
        health,
        strategy_evidence,
        policy_validator,
        attempt_window,
        policy_evidence,
        *,
        expected_observer_id,
        expected_target_configuration_digest,
        expected_policy_reference_digest,
        evaluated_at,
        max_age,
    ):
        validate_digest(expected_policy_reference_digest)

        if type(policy_validator) is not PolicyValidator:
            raise TypeError("Invalid laboratory policy validator.")

        if (
            attempt_window is not None
            and type(attempt_window) is not RotationAttemptWindow
        ):
            raise TypeError("Invalid attempt window.")

        if (
            policy_evidence is not None
            and type(policy_evidence) is not RotationPolicyEvidence
        ):
            raise TypeError("Invalid policy evidence.")

        evaluated_at = normalize_timestamp(evaluated_at)

        # Recompute eligibility instead of accepting a result
        # supplied by the caller.
        current = deepcopy(current)
        target = deepcopy(target)

        eligibility = RotationEligibilityService.assess(
            revision,
            current,
            target,
            component,
            health,
            strategy_evidence,
            expected_observer_id=expected_observer_id,
            expected_target_configuration_digest=(
                expected_target_configuration_digest
            ),
            evaluated_at=evaluated_at,
            max_age=max_age,
        )

        blocked = []
        missing = []
        count = None
        laboratory_policy_valid = False

        if eligibility.state is RotationEligibilityState.BLOCKED:
            blocked.append("STRATEGY_ELIGIBILITY_BLOCKED")

        elif (
            eligibility.state
            is not RotationEligibilityState.EVIDENCE_CONSISTENT
        ):
            missing.append("STRATEGY_ELIGIBILITY_INDETERMINATE")

        # A successful transition must retain a non-exhausted
        # successor generation.
        if revision.strategy_generation >= MAX_GENERATION - 1:
            blocked.append("SUCCESSOR_GENERATION_EXHAUSTED")

        if not blocked and not missing:
            try:
                laboratory_policy_valid = _validate_detached_policy(
                    current, target, policy_validator
                )

            except (ValueError, RuntimeError, TypeError):
                blocked.append("LABORATORY_POLICY_REJECTED")

        if attempt_window is None:
            missing.append("ATTEMPT_WINDOW_MISSING")

        else:
            if (
                attempt_window.formation != revision.formation
                or attempt_window.layer_id != revision.layer_id
            ):
                blocked.append("ATTEMPT_WINDOW_SCOPE_MISMATCH")

            if attempt_window.observed_at > evaluated_at:
                blocked.append("FUTURE_ATTEMPT_WINDOW")

            elif attempt_window.observed_at != evaluated_at:
                # A stale window omits potential attempts since
                # the last observation, even if otherwise fresh.
                missing.append("ATTEMPT_WINDOW_NOT_CURRENT")

            else:
                if (
                    attempt_window.coverage_started_at
                    > evaluated_at - ROTATION_WINDOW
                ):
                    missing.append("ATTEMPT_WINDOW_INCOMPLETE")

                count = attempt_window.count_at(evaluated_at)

                if count >= MAX_ROTATIONS:
                    blocked.append("ROTATION_ATTEMPT_LIMIT_REACHED")

        if policy_evidence is None:
            missing.append("POLICY_EVIDENCE_MISSING")

        else:
            for actual, expected, reason in (
                (
                    policy_evidence.eligibility_assessment_id,
                    eligibility.assessment_id,
                    "ELIGIBILITY_BINDING_MISMATCH",
                ),
                (
                    policy_evidence.policy_reference_digest,
                    expected_policy_reference_digest,
                    "POLICY_REFERENCE_MISMATCH",
                ),
                (
                    policy_evidence.observer_id,
                    expected_observer_id,
                    "POLICY_OBSERVER_MISMATCH",
                ),
            ):
                if actual != expected:
                    blocked.append(reason)

            if policy_evidence.observed_at > evaluated_at:
                blocked.append("FUTURE_POLICY_EVIDENCE")

            elif (
                evaluated_at - policy_evidence.observed_at
                > max_age
            ):
                blocked.append("STALE_POLICY_EVIDENCE")

            if (
                strategy_evidence is not None
                and policy_evidence.observed_at
                    < strategy_evidence.observed_at
            ):
                blocked.append("POLICY_EVIDENCE_ORDER_MISMATCH")

            if attempt_window is not None:
                if (
                    policy_evidence.attempt_window_id
                    != attempt_window.window_id
                ):
                    blocked.append("ATTEMPT_WINDOW_BINDING_MISMATCH")

                if (
                    policy_evidence.observed_at
                    < attempt_window.observed_at
                ):
                    blocked.append("ATTEMPT_EVIDENCE_ORDER_MISMATCH")

            for name in POLICY_ASSERTIONS:
                value = getattr(policy_evidence, name)

                if value is False:
                    blocked.append(name.upper() + "_FALSE")

                elif value is None:
                    missing.append(name.upper() + "_UNKNOWN")

        proposed_generation = None

        if blocked:
            state = RotationSafeguardState.BLOCKED

        elif missing:
            state = RotationSafeguardState.INDETERMINATE

        else:
            state = RotationSafeguardState.EVIDENCE_CONSISTENT
            proposed_generation = revision.strategy_generation + 1

        return RotationSafeguardAssessment(
            state=state,
            eligibility_assessment_id=eligibility.assessment_id,
            policy_reference_digest=expected_policy_reference_digest,
            attempt_window_id=(
                attempt_window.window_id
                if attempt_window is not None else None
            ),
            policy_evidence_id=(
                policy_evidence.evidence_id
                if policy_evidence is not None else None
            ),
            current_generation=revision.strategy_generation,
            proposed_generation=proposed_generation,
            observed_attempt_count=count,
            laboratory_policy_valid=laboratory_policy_valid,
            evaluated_at=evaluated_at,
            reasons=tuple(dict.fromkeys(blocked + missing)),
        )
