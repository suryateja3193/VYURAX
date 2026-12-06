"""Non-executing ASLFR replacement and fencing safeguards."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import Enum

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    SecurityComponent,
)
from backend.app.core.aslfr_failure_evidence import (
    MAX_GENERATION,
    RecoveryEligibilityService,
    RecoveryEligibilityState,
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
)


REPLACEMENT_ASSERTIONS = (
    "standby_assignment_consistent",
    "ownership_clear_reported",
    "durable_generations_consistent",
    "standby_configuration_consistent",
    "standby_function_verified",
    "active_participation_excluded",
)

FENCING_ASSERTIONS = (
    "fencing_identity_consistent",
    "fencing_independently_verified",
)


class ReplacementState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    EVIDENCE_CONSISTENT = "EVIDENCE_CONSISTENT"


@dataclass(frozen=True, slots=True)
class ReplacementEvidence:
    active_fingerprint: str
    standby_fingerprint: str
    failure_assessment_id: str
    standby_health_assessment_id: str
    observer_id: str
    observed_at: datetime
    record_digest: str
    standby_assignment_consistent: bool | None = None
    ownership_clear_reported: bool | None = None
    durable_generations_consistent: bool | None = None
    standby_configuration_consistent: bool | None = None
    standby_function_verified: bool | None = None
    active_participation_excluded: bool | None = None
    fencing_identity_consistent: bool | None = None
    fencing_independently_verified: bool | None = None

    def __post_init__(self):
        for name in (
            "active_fingerprint",
            "standby_fingerprint",
            "failure_assessment_id",
            "standby_health_assessment_id",
            "record_digest",
        ):
            validate_digest(getattr(self, name))

        validate_identifier(self.observer_id)

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

        for name in (
            *REPLACEMENT_ASSERTIONS,
            *FENCING_ASSERTIONS,
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError(
                    f"Invalid replacement assertion: {name}"
                )

    def payload(self):
        return {
            "active_fingerprint": self.active_fingerprint,
            "standby_fingerprint": self.standby_fingerprint,
            "failure_assessment_id":
                self.failure_assessment_id,
            "standby_health_assessment_id":
                self.standby_health_assessment_id,
            "observer_id": self.observer_id,
            "observed_at": self.observed_at.isoformat(),
            "record_digest": self.record_digest,
            **{
                name: getattr(self, name)
                for name in (
                    *REPLACEMENT_ASSERTIONS,
                    *FENCING_ASSERTIONS,
                )
            },
        }

    @property
    def evidence_id(self):
        return fingerprint(
            b"VYURAX:ASLFR:REPLACEMENT:EVIDENCE:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class ReplacementAssessment:
    state: ReplacementState
    active_component_id: str
    standby_component_id: str
    active_fingerprint: str
    standby_fingerprint: str
    failure_assessment_id: str
    standby_health_assessment_id: str | None
    replacement_evidence_id: str | None
    fencing_required: bool
    evaluated_at: datetime
    max_age: timedelta
    expected_observer_id: str
    reasons: tuple[str, ...]

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:ASLFR:REPLACEMENT:ASSESSMENT:V1",
            {
                "state": self.state.value,
                "active_component_id":
                    self.active_component_id,
                "standby_component_id":
                    self.standby_component_id,
                "active_fingerprint":
                    self.active_fingerprint,
                "standby_fingerprint":
                    self.standby_fingerprint,
                "failure_assessment_id":
                    self.failure_assessment_id,
                "standby_health_assessment_id":
                    self.standby_health_assessment_id,
                "replacement_evidence_id":
                    self.replacement_evidence_id,
                "fencing_required":
                    self.fencing_required,
                "evaluated_at":
                    self.evaluated_at.isoformat(),
                "max_age_microseconds":
                    self.max_age // timedelta(microseconds=1),
                "expected_observer_id":
                    self.expected_observer_id,
                "reasons": self.reasons,
            },
        )

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def operational_eligibility_established(self):
        return False

    @property
    def compromise_confirmed(self):
        return False

    @property
    def durable_ownership_verified(self):
        return False

    @property
    def fencing_execution_verified(self):
        return False

    @property
    def fencing_authorized(self):
        return False

    @property
    def standby_promotion_authorized(self):
        return False

    @property
    def component_mutation_authorized(self):
        return False

    @property
    def recovery_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False


class ReplacementSafeguardService:
    @staticmethod
    def assess(
        active,
        standby,
        failure_evidence,
        active_health,
        standby_health,
        replacement_evidence,
        *,
        expected_observer_id,
        evaluated_at,
        max_age,
    ):
        if (
            type(active) is not SecurityComponent
            or type(standby) is not SecurityComponent
        ):
            raise TypeError("Invalid component snapshots.")

        if (
            standby_health is not None
            and type(standby_health)
                is not IntegratedHealthAssessment
        ):
            raise TypeError("Invalid standby health assessment.")

        if (
            replacement_evidence is not None
            and type(replacement_evidence)
                is not ReplacementEvidence
        ):
            raise TypeError("Invalid replacement evidence.")

        evaluated_at = normalize_timestamp(evaluated_at)
        validate_identifier(expected_observer_id)

        active = replace(active)
        standby = replace(standby)

        ComponentManager._validate_component(active)
        ComponentManager._validate_component(standby)

        active_id = component_snapshot_fingerprint(active)
        standby_id = component_snapshot_fingerprint(standby)

        failure = RecoveryEligibilityService.assess(
            active,
            failure_evidence,
            active_health,
            expected_observer_id=expected_observer_id,
            evaluated_at=evaluated_at,
            max_age=max_age,
        )

        blocked = []
        missing = []

        if failure.state is RecoveryEligibilityState.BLOCKED:
            blocked.append("ACTIVE_FAILURE_BLOCKED")

        elif (
            failure.state
            is not RecoveryEligibilityState.EVIDENCE_CONSISTENT
        ):
            missing.append("ACTIVE_FAILURE_INDETERMINATE")

        for condition, reason in (
            (
                active.component_id != standby.component_id,
                "COMPONENT_ID_COLLISION",
            ),
            (
                active.layer_id == standby.layer_id == 1,
                "LAYER_MISMATCH",
            ),
            (
                active.formation == standby.formation,
                "FORMATION_MISMATCH",
            ),
            (
                active.function == standby.function,
                "FUNCTION_MISMATCH",
            ),
            (
                active.role is ComponentRole.ACTIVE,
                "ACTIVE_ROLE_MISMATCH",
            ),
            (
                standby.role is ComponentRole.STANDBY,
                "STANDBY_ROLE_MISMATCH",
            ),
            (
                standby.standby_for == active.component_id,
                "STANDBY_ASSIGNMENT_MISMATCH",
            ),
            (
                standby.status is ComponentStatus.HEALTHY,
                "STANDBY_NOT_HEALTHY",
            ),
            (
                standby.config_verified is True,
                "STANDBY_CONFIGURATION_UNVERIFIED",
            ),
            (
                standby.component_generation
                    < MAX_GENERATION - 1,
                "STANDBY_GENERATION_EXHAUSTION",
            ),
        ):
            if not condition:
                blocked.append(reason)

        fencing_required = active.status in (
            ComponentStatus.COMPROMISED,
            ComponentStatus.FENCED,
        )

        if standby_health is None:
            missing.append("STANDBY_HEALTH_MISSING")

        else:
            if (
                standby_health.component_id
                != standby.component_id
            ):
                blocked.append("STANDBY_HEALTH_ID_MISMATCH")

            if standby_health.evaluated_at > evaluated_at:
                blocked.append("FUTURE_STANDBY_HEALTH")

            elif (
                evaluated_at - standby_health.evaluated_at
                > max_age
            ):
                blocked.append("STALE_STANDBY_HEALTH")

            if not standby_health.complete:
                missing.append("STANDBY_HEALTH_INCOMPLETE")

            for observation in standby_health.observations:
                if (
                    observation.observer_id
                    != expected_observer_id
                ):
                    blocked.append(
                        "STANDBY_HEALTH_OBSERVER_MISMATCH"
                    )

                if observation.observed_at > evaluated_at:
                    blocked.append(
                        "FUTURE_STANDBY_OBSERVATION"
                    )
                    continue

                state = observation.effective_state(
                    evaluated_at,
                    max_age,
                )

                if state in (
                    HealthState.UNAVAILABLE,
                    HealthState.DEGRADED,
                ):
                    blocked.append(
                        "STANDBY_HEALTH_CONFLICT"
                    )

                elif state is not HealthState.HEALTHY:
                    missing.append(
                        "STANDBY_HEALTH_INCONCLUSIVE"
                    )

        if replacement_evidence is None:
            missing.append("REPLACEMENT_EVIDENCE_MISSING")

        else:
            evidence = replacement_evidence

            for actual, expected, reason in (
                (
                    evidence.active_fingerprint,
                    active_id,
                    "ACTIVE_SNAPSHOT_MISMATCH",
                ),
                (
                    evidence.standby_fingerprint,
                    standby_id,
                    "STANDBY_SNAPSHOT_MISMATCH",
                ),
                (
                    evidence.failure_assessment_id,
                    failure.assessment_id,
                    "FAILURE_ASSESSMENT_MISMATCH",
                ),
                (
                    evidence.observer_id,
                    expected_observer_id,
                    "REPLACEMENT_OBSERVER_MISMATCH",
                ),
            ):
                if actual != expected:
                    blocked.append(reason)

            if evidence.observed_at > evaluated_at:
                blocked.append("FUTURE_REPLACEMENT_EVIDENCE")

            elif (
                evaluated_at - evidence.observed_at
                > max_age
            ):
                blocked.append("STALE_REPLACEMENT_EVIDENCE")

            if (
                failure_evidence is not None
                and evidence.observed_at
                    < failure_evidence.observed_at
            ):
                blocked.append("FAILURE_EVIDENCE_ORDER_MISMATCH")

            if standby_health is not None:
                if (
                    evidence.standby_health_assessment_id
                    != standby_health.assessment_id
                ):
                    blocked.append(
                        "STANDBY_HEALTH_BINDING_MISMATCH"
                    )

                if (
                    standby_health.evaluated_at
                    > evidence.observed_at
                ):
                    blocked.append(
                        "STANDBY_HEALTH_ORDER_MISMATCH"
                    )

            for name in REPLACEMENT_ASSERTIONS:
                value = getattr(evidence, name)

                if value is False:
                    blocked.append(name.upper() + "_FALSE")

                elif value is None:
                    missing.append(name.upper() + "_UNKNOWN")

            for name in FENCING_ASSERTIONS:
                value = getattr(evidence, name)

                if value is False:
                    blocked.append(name.upper() + "_FALSE")

                elif fencing_required and value is None:
                    missing.append(name.upper() + "_UNKNOWN")

        if blocked:
            state = ReplacementState.BLOCKED

        elif missing:
            state = ReplacementState.INDETERMINATE

        else:
            state = ReplacementState.EVIDENCE_CONSISTENT

        return ReplacementAssessment(
            state=state,
            active_component_id=active.component_id,
            standby_component_id=standby.component_id,
            active_fingerprint=active_id,
            standby_fingerprint=standby_id,
            failure_assessment_id=failure.assessment_id,
            standby_health_assessment_id=(
                standby_health.assessment_id
                if standby_health is not None
                else None
            ),
            replacement_evidence_id=(
                replacement_evidence.evidence_id
                if replacement_evidence is not None
                else None
            ),
            fencing_required=fencing_required,
            evaluated_at=evaluated_at,
            max_age=max_age,
            expected_observer_id=expected_observer_id,
            reasons=tuple(dict.fromkeys(blocked + missing)),
        )
