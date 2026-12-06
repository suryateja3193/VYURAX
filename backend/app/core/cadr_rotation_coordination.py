"""Non-executing Layer 1 CADR coordination contracts."""

from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import Enum

from backend.app.core.cadr_engine import RotationStatus
from backend.app.core.component_manager import SecurityComponent
from backend.app.core.policy_validator import (
    PolicyValidator,
    PolicyRule,
)
from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)
from backend.app.core.health_integration import (
    IntegratedHealthAssessment,
)
from backend.app.models.health_models import HealthState
from backend.app.core.cadr_strategy_evidence import (
    StrategyRevisionSnapshot,
    MAX_EVIDENCE_AGE,
    strategy_snapshot_fingerprint,
)
from backend.app.core.cadr_rotation_safeguards import (
    RotationSafeguardService,
    RotationSafeguardState,
)
from backend.app.models.threat_models import (
    fingerprint,
    normalize_timestamp,
    validate_digest,
    validate_identifier,
)


VERIFICATION_ASSERTIONS = (
    "rotation_history_consistent",
    "durable_revision_reported",
    "ownership_release_reported",
    "target_configuration_verified",
    "previous_strategy_deactivation_verified",
    "independent_verification_reported",
)


class RotationCoordinationState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    PREPARED = "PREPARED"
    VERIFIED_CONSISTENT = "VERIFIED_CONSISTENT"


def policy_rules_fingerprint(validator):
    """Bind actual laboratory policy contents, not only a label."""

    if type(validator) is not PolicyValidator:
        raise TypeError("Invalid laboratory policy validator.")

    if type(validator.rules) is not dict:
        raise TypeError("Invalid policy rule inventory.")

    rules = []

    for key, rule in validator.rules.items():
        if type(rule) is not PolicyRule:
            raise TypeError("Invalid policy rule.")

        validator._validate_rule(rule)

        if key != (rule.formation, rule.layer_id):
            raise ValueError("Policy scope binding mismatch.")

        rules.append({
            "formation": rule.formation,
            "layer_id": rule.layer_id,
            "allowed_enforcement_methods":
                sorted(rule.allowed_enforcement_methods),
            "required_parameters":
                sorted(rule.required_parameters),
            "forbidden_parameters":
                sorted(rule.forbidden_parameters),
        })

    rules.sort(
        key=lambda item: (
            item["formation"], item["layer_id"]
        )
    )

    return fingerprint(
        b"VYURAX:CADR:POLICY:RULES:V1",
        {"rules": rules},
    )


@dataclass(frozen=True, slots=True)
class RotationPreparation:
    state: RotationCoordinationState
    safeguard_assessment_id: str
    policy_rules_digest: str
    revision_id: str
    component_fingerprint: str
    current_strategy_fingerprint: str
    target_strategy_fingerprint: str
    expected_current_fingerprint: str | None
    expected_target_fingerprint: str | None
    proposed_generation: int | None
    target_configuration_digest: str
    prepared_at: datetime
    evidence_valid_until: datetime | None
    expected_observer_id: str
    max_age: timedelta
    reasons: tuple[str, ...]

    @property
    def preparation_id(self):
        return fingerprint(
            b"VYURAX:CADR:COORDINATION:PREPARATION:V1",
            {
                "state": self.state.value,
                "safeguard_assessment_id":
                    self.safeguard_assessment_id,
                "policy_rules_digest":
                    self.policy_rules_digest,
                "revision_id": self.revision_id,
                "component_fingerprint":
                    self.component_fingerprint,
                "current_strategy_fingerprint":
                    self.current_strategy_fingerprint,
                "target_strategy_fingerprint":
                    self.target_strategy_fingerprint,
                "expected_current_fingerprint":
                    self.expected_current_fingerprint,
                "expected_target_fingerprint":
                    self.expected_target_fingerprint,
                "proposed_generation":
                    self.proposed_generation,
                "target_configuration_digest":
                    self.target_configuration_digest,
                "prepared_at": self.prepared_at.isoformat(),
                "evidence_valid_until": (
                    self.evidence_valid_until.isoformat()
                    if self.evidence_valid_until is not None
                    else None
                ),
                "expected_observer_id":
                    self.expected_observer_id,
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
    def durable_preparation_established(self):
        return False

    @property
    def strategy_mutation_authorized(self):
        return False

    @property
    def configuration_mutation_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class RotationVerificationEvidence:
    preparation_id: str
    rotation_id: str
    verifier_id: str
    observed_at: datetime
    history_digest: str
    successor_revision_id: str
    current_result_fingerprint: str
    target_result_fingerprint: str
    component_result_fingerprint: str
    post_health_assessment_id: str
    record_digest: str

    rotation_history_consistent: bool | None = None
    durable_revision_reported: bool | None = None
    ownership_release_reported: bool | None = None
    target_configuration_verified: bool | None = None
    previous_strategy_deactivation_verified: bool | None = None
    independent_verification_reported: bool | None = None

    def __post_init__(self):
        for name in (
            "preparation_id",
            "history_digest",
            "successor_revision_id",
            "current_result_fingerprint",
            "target_result_fingerprint",
            "component_result_fingerprint",
            "post_health_assessment_id",
            "record_digest",
        ):
            validate_digest(getattr(self, name))

        validate_identifier(self.rotation_id)
        validate_identifier(self.verifier_id)

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

        for name in VERIFICATION_ASSERTIONS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError(
                    f"Invalid verification assertion: {name}"
                )

    def payload(self):
        return {
            "preparation_id": self.preparation_id,
            "rotation_id": self.rotation_id,
            "verifier_id": self.verifier_id,
            "observed_at": self.observed_at.isoformat(),
            "history_digest": self.history_digest,
            "successor_revision_id":
                self.successor_revision_id,
            "current_result_fingerprint":
                self.current_result_fingerprint,
            "target_result_fingerprint":
                self.target_result_fingerprint,
            "component_result_fingerprint":
                self.component_result_fingerprint,
            "post_health_assessment_id":
                self.post_health_assessment_id,
            "record_digest": self.record_digest,
            **{
                name: getattr(self, name)
                for name in VERIFICATION_ASSERTIONS
            },
        }

    @property
    def evidence_id(self):
        return fingerprint(
            b"VYURAX:CADR:COORDINATION:EVIDENCE:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class RotationVerificationAssessment:
    state: RotationCoordinationState
    preparation_id: str
    evidence_id: str | None
    successor_revision_id: str | None
    current_result_fingerprint: str | None
    target_result_fingerprint: str | None
    component_result_fingerprint: str | None
    post_health_assessment_id: str | None
    expected_rotation_id: str
    expected_verifier_id: str
    evaluated_at: datetime
    reasons: tuple[str, ...]

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:CADR:COORDINATION:ASSESSMENT:V1",
            {
                "state": self.state.value,
                "preparation_id": self.preparation_id,
                "evidence_id": self.evidence_id,
                "successor_revision_id":
                    self.successor_revision_id,
                "current_result_fingerprint":
                    self.current_result_fingerprint,
                "target_result_fingerprint":
                    self.target_result_fingerprint,
                "component_result_fingerprint":
                    self.component_result_fingerprint,
                "post_health_assessment_id":
                    self.post_health_assessment_id,
                "expected_rotation_id":
                    self.expected_rotation_id,
                "expected_verifier_id":
                    self.expected_verifier_id,
                "evaluated_at":
                    self.evaluated_at.isoformat(),
                "reasons": self.reasons,
            },
        )

    @property
    def operational_rotation_completed(self):
        return False

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def independent_verifier_authenticated(self):
        return False

    @property
    def durable_revision_verified(self):
        return False

    @property
    def durable_ownership_verified(self):
        return False

    @property
    def live_configuration_verified(self):
        return False

    @property
    def rotation_authorized(self):
        return False

    @property
    def automatic_rotation_authorized(self):
        return False

    @property
    def strategy_mutation_authorized(self):
        return False

    @property
    def configuration_mutation_authorized(self):
        return False


def _validate_age(max_age):
    if (
        type(max_age) is not timedelta
        or max_age <= timedelta(0)
        or max_age > MAX_EVIDENCE_AGE
    ):
        raise ValueError("Invalid coordination evidence lifetime.")


class RotationCoordinationService:
    @staticmethod
    def prepare(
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
        prepared_at,
        max_age,
    ):
        prepared_at = normalize_timestamp(prepared_at)
        _validate_age(max_age)

        current = deepcopy(current)
        target = deepcopy(target)
        component = deepcopy(component)
        policy_validator = deepcopy(policy_validator)

        rules_digest = policy_rules_fingerprint(
            policy_validator
        )

        safeguard = RotationSafeguardService.assess(
            revision,
            current,
            target,
            component,
            health,
            strategy_evidence,
            policy_validator,
            attempt_window,
            policy_evidence,
            expected_observer_id=expected_observer_id,
            expected_target_configuration_digest=(
                expected_target_configuration_digest
            ),
            expected_policy_reference_digest=(
                expected_policy_reference_digest
            ),
            evaluated_at=prepared_at,
            max_age=max_age,
        )

        reasons = list(safeguard.reasons)

        expected_current = None
        expected_target = None
        generation = None
        valid_until = None

        if safeguard.state is RotationSafeguardState.BLOCKED:
            state = RotationCoordinationState.BLOCKED

        elif (
            safeguard.state
            is not RotationSafeguardState.EVIDENCE_CONSISTENT
        ):
            state = RotationCoordinationState.INDETERMINATE

        else:
            # Do not revive observations which were stale
            # under their original assessment lifetime.
            health_age = min(max_age, health.max_age)

            health_valid_until = min(
                observation.observed_at + health_age
                for observation in health.observations
            )

            valid_until = min(
                prepared_at + max_age,
                health.evaluated_at + max_age,
                health_valid_until,
                strategy_evidence.observed_at + max_age,
                policy_evidence.observed_at + max_age,
            )

            if prepared_at > valid_until:
                state = RotationCoordinationState.BLOCKED
                reasons.append("UNDERLYING_HEALTH_EXPIRED")
                valid_until = None

            else:
                expected_current = strategy_snapshot_fingerprint(
                    replace(
                        current,
                        status=RotationStatus.INACTIVE,
                    )
                )

                expected_target = strategy_snapshot_fingerprint(
                    replace(
                        target,
                        status=RotationStatus.ACTIVE,
                    )
                )

                generation = safeguard.proposed_generation
                state = RotationCoordinationState.PREPARED

        return RotationPreparation(
            state=state,
            safeguard_assessment_id=safeguard.assessment_id,
            policy_rules_digest=rules_digest,
            revision_id=revision.revision_id,
            component_fingerprint=(
                component_snapshot_fingerprint(component)
            ),
            current_strategy_fingerprint=(
                strategy_snapshot_fingerprint(current)
            ),
            target_strategy_fingerprint=(
                strategy_snapshot_fingerprint(target)
            ),
            expected_current_fingerprint=expected_current,
            expected_target_fingerprint=expected_target,
            proposed_generation=generation,
            target_configuration_digest=(
                expected_target_configuration_digest
            ),
            prepared_at=prepared_at,
            evidence_valid_until=valid_until,
            expected_observer_id=expected_observer_id,
            max_age=max_age,
            reasons=tuple(dict.fromkeys(reasons)),
        )

    @staticmethod
    def verify(
        revision,
        current,
        target,
        component,
        health,
        strategy_evidence,
        policy_validator,
        attempt_window,
        policy_evidence,
        successor_revision,
        current_result,
        target_result,
        component_result,
        post_health,
        verification_evidence,
        *,
        expected_observer_id,
        expected_verifier_id,
        expected_rotation_id,
        expected_target_configuration_digest,
        expected_policy_reference_digest,
        prepared_at,
        evaluated_at,
        max_age,
    ):
        prepared_at = normalize_timestamp(prepared_at)
        evaluated_at = normalize_timestamp(evaluated_at)

        _validate_age(max_age)
        validate_identifier(expected_verifier_id)
        validate_identifier(expected_rotation_id)

        for value, expected_type in (
            (successor_revision, StrategyRevisionSnapshot),
            (component_result, SecurityComponent),
            (post_health, IntegratedHealthAssessment),
            (verification_evidence, RotationVerificationEvidence),
        ):
            if value is not None and type(value) is not expected_type:
                raise TypeError("Invalid verification input.")

        # Recompute the preparation from the original inputs.
        preparation = RotationCoordinationService.prepare(
            revision,
            current,
            target,
            component,
            health,
            strategy_evidence,
            policy_validator,
            attempt_window,
            policy_evidence,
            expected_observer_id=expected_observer_id,
            expected_target_configuration_digest=(
                expected_target_configuration_digest
            ),
            expected_policy_reference_digest=(
                expected_policy_reference_digest
            ),
            prepared_at=prepared_at,
            max_age=max_age,
        )

        blocked = []
        missing = []

        if preparation.state is RotationCoordinationState.BLOCKED:
            blocked.append("ROTATION_PREPARATION_BLOCKED")

        elif preparation.state is not RotationCoordinationState.PREPARED:
            missing.append("ROTATION_PREPARATION_INDETERMINATE")

        if expected_verifier_id == expected_observer_id:
            blocked.append("VERIFIER_OBSERVER_COLLISION")

        if evaluated_at < prepared_at:
            blocked.append("VERIFICATION_PRECEDES_PREPARATION")

        elif evaluated_at - prepared_at > max_age:
            blocked.append("PREPARATION_EXPIRED")

        if (
            preparation.evidence_valid_until is not None
            and evaluated_at > preparation.evidence_valid_until
        ):
            blocked.append("UNDERLYING_EVIDENCE_EXPIRED")

        revision_id = None

        if successor_revision is None:
            missing.append("SUCCESSOR_REVISION_MISSING")

        else:
            revision_id = successor_revision.revision_id

            for actual, expected, reason in (
                (
                    successor_revision.formation,
                    revision.formation,
                    "SUCCESSOR_FORMATION_MISMATCH",
                ),
                (
                    successor_revision.layer_id,
                    revision.layer_id,
                    "SUCCESSOR_LAYER_MISMATCH",
                ),
                (
                    successor_revision.active_strategy_id,
                    target.strategy_id,
                    "SUCCESSOR_ACTIVE_STRATEGY_MISMATCH",
                ),
                (
                    successor_revision.configuration_digest,
                    expected_target_configuration_digest,
                    "SUCCESSOR_CONFIGURATION_MISMATCH",
                ),
                (
                    successor_revision.strategy_generation,
                    revision.strategy_generation + 1,
                    "SUCCESSOR_GENERATION_MISMATCH",
                ),
            ):
                if actual != expected:
                    blocked.append(reason)

            if not (
                prepared_at
                <= successor_revision.updated_at
                <= evaluated_at
            ):
                blocked.append("SUCCESSOR_REVISION_TIME_MISMATCH")

        result_ids = []

        for label, result, expected in (
            (
                "CURRENT",
                current_result,
                preparation.expected_current_fingerprint,
            ),
            (
                "TARGET",
                target_result,
                preparation.expected_target_fingerprint,
            ),
        ):
            actual = None

            if result is None:
                missing.append(label + "_RESULT_MISSING")

            else:
                actual = strategy_snapshot_fingerprint(
                    deepcopy(result)
                )

                if expected is not None and actual != expected:
                    blocked.append(label + "_RESULT_MISMATCH")

            result_ids.append(actual)

        component_id = None

        if component_result is None:
            missing.append("COMPONENT_RESULT_MISSING")

        else:
            component_id = component_snapshot_fingerprint(
                deepcopy(component_result)
            )

            if component_id != preparation.component_fingerprint:
                blocked.append("COMPONENT_RESULT_MISMATCH")

        health_id = None

        if post_health is None:
            missing.append("POST_ROTATION_HEALTH_MISSING")

        else:
            health_id = post_health.assessment_id

            if post_health.component_id != component.component_id:
                blocked.append("POST_HEALTH_COMPONENT_MISMATCH")

            if not (
                prepared_at
                <= post_health.evaluated_at
                <= evaluated_at
            ):
                blocked.append("POST_HEALTH_TIME_MISMATCH")

            if (
                post_health.evaluated_at <= evaluated_at
                and evaluated_at - post_health.evaluated_at
                    > max_age
            ):
                blocked.append("POST_HEALTH_ASSESSMENT_EXPIRED")

            if not post_health.complete:
                missing.append("POST_HEALTH_INCOMPLETE")

            health_age = min(max_age, post_health.max_age)

            for observation in post_health.observations:
                if observation.observer_id != expected_verifier_id:
                    blocked.append("POST_HEALTH_VERIFIER_MISMATCH")

                if observation.observed_at < prepared_at:
                    blocked.append("POST_HEALTH_PREDATES_PREPARATION")

                if (
                    successor_revision is not None
                    and observation.observed_at
                        < successor_revision.updated_at
                ):
                    blocked.append("POST_HEALTH_PREDATES_REVISION")

                if observation.observed_at > evaluated_at:
                    blocked.append("FUTURE_POST_HEALTH")
                    continue

                effective = observation.effective_state(
                    evaluated_at,
                    health_age,
                )

                if effective in (
                    HealthState.DEGRADED,
                    HealthState.UNAVAILABLE,
                ):
                    blocked.append("POST_HEALTH_CONFLICT")

                elif effective is not HealthState.HEALTHY:
                    missing.append("POST_HEALTH_INCONCLUSIVE")

        if verification_evidence is None:
            missing.append("VERIFICATION_EVIDENCE_MISSING")

        else:
            evidence = verification_evidence

            for actual, expected, reason in (
                (
                    evidence.preparation_id,
                    preparation.preparation_id,
                    "PREPARATION_BINDING_MISMATCH",
                ),
                (
                    evidence.rotation_id,
                    expected_rotation_id,
                    "ROTATION_ID_MISMATCH",
                ),
                (
                    evidence.verifier_id,
                    expected_verifier_id,
                    "VERIFIER_ID_MISMATCH",
                ),
                (
                    evidence.successor_revision_id,
                    revision_id,
                    "SUCCESSOR_REVISION_BINDING_MISMATCH",
                ),
                (
                    evidence.current_result_fingerprint,
                    result_ids[0],
                    "CURRENT_RESULT_BINDING_MISMATCH",
                ),
                (
                    evidence.target_result_fingerprint,
                    result_ids[1],
                    "TARGET_RESULT_BINDING_MISMATCH",
                ),
                (
                    evidence.component_result_fingerprint,
                    component_id,
                    "COMPONENT_RESULT_BINDING_MISMATCH",
                ),
                (
                    evidence.post_health_assessment_id,
                    health_id,
                    "POST_HEALTH_BINDING_MISMATCH",
                ),
            ):
                if expected is not None and actual != expected:
                    blocked.append(reason)

            if not (
                prepared_at
                <= evidence.observed_at
                <= evaluated_at
            ):
                blocked.append("VERIFICATION_EVIDENCE_TIME_MISMATCH")

            if (
                evidence.observed_at <= evaluated_at
                and evaluated_at - evidence.observed_at > max_age
            ):
                blocked.append("VERIFICATION_EVIDENCE_EXPIRED")

            if (
                successor_revision is not None
                and evidence.observed_at
                    < successor_revision.updated_at
            ):
                blocked.append("EVIDENCE_PREDATES_SUCCESSOR_REVISION")

            if (
                post_health is not None
                and evidence.observed_at < post_health.evaluated_at
            ):
                blocked.append("EVIDENCE_PREDATES_POST_HEALTH")

            for name in VERIFICATION_ASSERTIONS:
                value = getattr(evidence, name)

                if value is False:
                    blocked.append(name.upper() + "_FALSE")

                elif value is None:
                    missing.append(name.upper() + "_UNKNOWN")

        if blocked:
            state = RotationCoordinationState.BLOCKED

        elif missing:
            state = RotationCoordinationState.INDETERMINATE

        else:
            state = RotationCoordinationState.VERIFIED_CONSISTENT

        return RotationVerificationAssessment(
            state=state,
            preparation_id=preparation.preparation_id,
            evidence_id=(
                verification_evidence.evidence_id
                if verification_evidence is not None else None
            ),
            successor_revision_id=revision_id,
            current_result_fingerprint=result_ids[0],
            target_result_fingerprint=result_ids[1],
            component_result_fingerprint=component_id,
            post_health_assessment_id=health_id,
            expected_rotation_id=expected_rotation_id,
            expected_verifier_id=expected_verifier_id,
            evaluated_at=evaluated_at,
            reasons=tuple(dict.fromkeys(blocked + missing)),
        )
