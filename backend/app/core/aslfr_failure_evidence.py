"""Non-executing Layer 1 ASLFR failure-evidence assessment."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import Enum

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    SecurityComponent,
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


MAX_EVIDENCE_AGE = timedelta(minutes=5)

MAX_GENERATION = 2**63 - 1

REQUIRED_ASSERTIONS = (
    "source_identity_consistent",
    "failure_independently_corroborated",
    "generation_binding_verified",
    "configuration_context_consistent",
)


class FailureKind(str, Enum):
    UNAVAILABILITY = "UNAVAILABILITY"
    CONFIRMED_COMPROMISE = "CONFIRMED_COMPROMISE"


class RecoveryEligibilityState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    EVIDENCE_CONSISTENT = "EVIDENCE_CONSISTENT"


def _validate_age(value):
    if (
        type(value) is not timedelta
        or value <= timedelta(0)
        or value > MAX_EVIDENCE_AGE
    ):
        raise ValueError("Invalid recovery evidence lifetime.")


def _snapshot_payload(component):
    return {
        "component_id": component.component_id,
        "formation": component.formation.value,
        "layer_id": component.layer_id,
        "function": component.function,
        "role": component.role.value,
        "status": component.status.value,
        "standby_for": component.standby_for,
        "config_verified": component.config_verified,
        "component_generation":
            component.component_generation,
    }


def component_snapshot_fingerprint(component):
    if type(component) is not SecurityComponent:
        raise TypeError("Expected SecurityComponent.")

    snapshot = replace(component)

    ComponentManager._validate_component(snapshot)

    return fingerprint(
        b"VYURAX:ASLFR:COMPONENT:V1",
        _snapshot_payload(snapshot),
    )


@dataclass(frozen=True, slots=True)
class RecoveryFailureEvidence:
    component_id: str
    formation: str
    layer_id: int
    component_generation: int
    component_fingerprint: str
    observer_id: str
    observed_at: datetime
    failure_kind: FailureKind
    record_digest: str
    health_assessment_id: str | None = None
    source_identity_consistent: bool | None = None
    failure_independently_corroborated: bool | None = None
    generation_binding_verified: bool | None = None
    configuration_context_consistent: bool | None = None
    compromise_evidence_consistent: bool | None = None

    def __post_init__(self):
        validate_identifier(self.component_id)
        validate_identifier(self.observer_id)

        if (
            type(self.formation) is not str
            or self.formation not in ("primary", "secondary")
        ):
            raise ValueError("Invalid formation.")

        validate_integer(self.layer_id, 1, 1)

        validate_integer(
            self.component_generation,
            0,
            MAX_GENERATION,
        )

        validate_digest(self.component_fingerprint)
        validate_digest(self.record_digest)

        if self.health_assessment_id is not None:
            validate_digest(self.health_assessment_id)

        if type(self.failure_kind) is not FailureKind:
            raise TypeError("Invalid failure kind.")

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

        for name in (
            *REQUIRED_ASSERTIONS,
            "compromise_evidence_consistent",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError(
                    f"Invalid evidence assertion: {name}"
                )

        if (
            self.failure_kind is FailureKind.UNAVAILABILITY
            and self.compromise_evidence_consistent
                is not None
        ):
            raise ValueError(
                "Compromise assertions require compromise evidence."
            )

    def payload(self):
        return {
            "component_id": self.component_id,
            "formation": self.formation,
            "layer_id": self.layer_id,
            "component_generation":
                self.component_generation,
            "component_fingerprint":
                self.component_fingerprint,
            "observer_id": self.observer_id,
            "observed_at":
                self.observed_at.isoformat(),
            "failure_kind": self.failure_kind.value,
            "record_digest": self.record_digest,
            "health_assessment_id":
                self.health_assessment_id,
            **{
                name: getattr(self, name)
                for name in (
                    *REQUIRED_ASSERTIONS,
                    "compromise_evidence_consistent",
                )
            },
        }

    @property
    def evidence_id(self):
        return fingerprint(
            b"VYURAX:ASLFR:FAILURE:EVIDENCE:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class RecoveryEligibilityAssessment:
    state: RecoveryEligibilityState
    component_id: str
    component_generation: int
    component_fingerprint: str
    evidence_id: str | None
    health_assessment_id: str | None
    failure_kind: FailureKind | None
    evaluated_at: datetime
    max_age: timedelta
    expected_observer_id: str
    reasons: tuple[str, ...]

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:ASLFR:ELIGIBILITY:V1",
            {
                "state": self.state.value,
                "component_id": self.component_id,
                "component_generation":
                    self.component_generation,
                "component_fingerprint":
                    self.component_fingerprint,
                "evidence_id": self.evidence_id,
                "health_assessment_id":
                    self.health_assessment_id,
                "failure_kind": (
                    self.failure_kind.value
                    if self.failure_kind is not None
                    else None
                ),
                "evaluated_at":
                    self.evaluated_at.isoformat(),
                "max_age_microseconds": (
                    self.max_age // timedelta(microseconds=1)
                ),
                "expected_observer_id":
                    self.expected_observer_id,
                "reasons": self.reasons,
            },
        )

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def compromise_confirmed(self):
        return False

    @property
    def recovery_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def component_mutation_authorized(self):
        return False

    @property
    def fencing_authorized(self):
        return False

    @property
    def standby_promotion_authorized(self):
        return False

    @property
    def operational_eligibility_established(self):
        return False


class RecoveryEligibilityService:
    @staticmethod
    def assess(
        component,
        evidence,
        health_assessment,
        *,
        expected_observer_id,
        evaluated_at,
        max_age,
    ):
        if type(component) is not SecurityComponent:
            raise TypeError("Invalid component snapshot.")

        if (
            evidence is not None
            and type(evidence) is not RecoveryFailureEvidence
        ):
            raise TypeError("Invalid failure evidence.")

        if (
            health_assessment is not None
            and type(health_assessment)
                is not IntegratedHealthAssessment
        ):
            raise TypeError("Invalid integrated health evidence.")

        validate_identifier(expected_observer_id)
        evaluated_at = normalize_timestamp(evaluated_at)
        _validate_age(max_age)

        snapshot = replace(component)

        ComponentManager._validate_component(snapshot)

        snapshot_id = component_snapshot_fingerprint(
            snapshot
        )

        blocked = []
        missing = []

        if snapshot.layer_id != 1:
            blocked.append("LAYER_SCOPE_MISMATCH")

        if snapshot.role is not ComponentRole.ACTIVE:
            blocked.append("COMPONENT_NOT_ACTIVE")

        if snapshot.component_generation == MAX_GENERATION:
            blocked.append("GENERATION_EXHAUSTED")

        if snapshot.status not in (
            ComponentStatus.UNAVAILABLE,
            ComponentStatus.COMPROMISED,
            ComponentStatus.FENCED,
        ):
            blocked.append("STATUS_NOT_RECOVERY_ELIGIBLE")

        if evidence is None:
            missing.append("FAILURE_EVIDENCE_MISSING")

        else:
            for actual, expected, reason in (
                (
                    evidence.component_id,
                    snapshot.component_id,
                    "COMPONENT_ID_MISMATCH",
                ),
                (
                    evidence.formation,
                    snapshot.formation.value,
                    "FORMATION_MISMATCH",
                ),
                (
                    evidence.layer_id,
                    snapshot.layer_id,
                    "LAYER_MISMATCH",
                ),
                (
                    evidence.component_generation,
                    snapshot.component_generation,
                    "GENERATION_MISMATCH",
                ),
                (
                    evidence.component_fingerprint,
                    snapshot_id,
                    "SNAPSHOT_MISMATCH",
                ),
                (
                    evidence.observer_id,
                    expected_observer_id,
                    "OBSERVER_MISMATCH",
                ),
            ):
                if actual != expected:
                    blocked.append(reason)

            if evidence.observed_at > evaluated_at:
                blocked.append("FUTURE_FAILURE_EVIDENCE")

            elif evaluated_at - evidence.observed_at > max_age:
                blocked.append("STALE_FAILURE_EVIDENCE")

            for name in REQUIRED_ASSERTIONS:
                value = getattr(evidence, name)

                if value is False:
                    blocked.append(name.upper() + "_FALSE")

                elif value is None:
                    missing.append(name.upper() + "_UNKNOWN")

            if evidence.failure_kind is FailureKind.UNAVAILABILITY:
                if snapshot.status is not ComponentStatus.UNAVAILABLE:
                    blocked.append("FAILURE_KIND_STATUS_MISMATCH")

            else:
                if snapshot.status not in (
                    ComponentStatus.COMPROMISED,
                    ComponentStatus.FENCED,
                ):
                    blocked.append("FAILURE_KIND_STATUS_MISMATCH")

                if evidence.compromise_evidence_consistent is False:
                    blocked.append("COMPROMISE_EVIDENCE_CONFLICT")

                elif evidence.compromise_evidence_consistent is None:
                    missing.append("COMPROMISE_EVIDENCE_UNKNOWN")

        if health_assessment is None:
            missing.append("HEALTH_ASSESSMENT_MISSING")

        else:
            if health_assessment.component_id != snapshot.component_id:
                blocked.append("HEALTH_COMPONENT_MISMATCH")

            if health_assessment.evaluated_at > evaluated_at:
                blocked.append("FUTURE_HEALTH_ASSESSMENT")

            elif (
                evaluated_at - health_assessment.evaluated_at
                > max_age
            ):
                blocked.append("STALE_HEALTH_ASSESSMENT")

            if not health_assessment.complete:
                missing.append("HEALTH_DOMAINS_INCOMPLETE")

            if evidence is not None:
                if evidence.health_assessment_id is None:
                    missing.append("HEALTH_BINDING_MISSING")

                elif (
                    evidence.health_assessment_id
                    != health_assessment.assessment_id
                ):
                    blocked.append("HEALTH_BINDING_MISMATCH")

                if (
                    health_assessment.evaluated_at
                    > evidence.observed_at
                ):
                    blocked.append("HEALTH_EVIDENCE_ORDER_MISMATCH")

            effective_states = []

            for observation in health_assessment.observations:
                if observation.observer_id != expected_observer_id:
                    blocked.append("HEALTH_OBSERVER_MISMATCH")

                if observation.observed_at > evaluated_at:
                    blocked.append("FUTURE_HEALTH_OBSERVATION")
                    continue

                effective = observation.effective_state(
                    evaluated_at,
                    max_age,
                )

                effective_states.append(effective)

                if effective in (
                    HealthState.STALE,
                    HealthState.INDETERMINATE,
                ):
                    missing.append("HEALTH_OBSERVATION_INCONCLUSIVE")

            if (
                evidence is not None
                and evidence.failure_kind
                    is FailureKind.UNAVAILABILITY
                and HealthState.UNAVAILABLE
                    not in effective_states
            ):
                if (
                    health_assessment.complete
                    and effective_states
                    and all(
                        state is HealthState.HEALTHY
                        for state in effective_states
                    )
                ):
                    blocked.append("HEALTH_FAILURE_CONFLICT")

                else:
                    missing.append("UNAVAILABILITY_NOT_CORROBORATED")

        if blocked:
            state = RecoveryEligibilityState.BLOCKED

        elif missing:
            state = RecoveryEligibilityState.INDETERMINATE

        else:
            state = RecoveryEligibilityState.EVIDENCE_CONSISTENT

        return RecoveryEligibilityAssessment(
            state=state,
            component_id=snapshot.component_id,
            component_generation=snapshot.component_generation,
            component_fingerprint=snapshot_id,
            evidence_id=(
                evidence.evidence_id
                if evidence is not None
                else None
            ),
            health_assessment_id=(
                health_assessment.assessment_id
                if health_assessment is not None
                else None
            ),
            failure_kind=(
                evidence.failure_kind
                if evidence is not None
                else None
            ),
            evaluated_at=evaluated_at,
            max_age=max_age,
            expected_observer_id=expected_observer_id,
            reasons=tuple(
                dict.fromkeys(blocked + missing)
            ),
        )
