"""Non-executing firewall observation and policy correlation."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.models.health_models import (
    HealthObservation,
    HealthDomain,
    HealthState,
)

from backend.app.core.firewall_execution_boundary import (
    _utc,
)

from backend.app.core.firewall_action_lifecycle import (
    FirewallLifecycleState,
    FirewallActionLifecycleEvaluator,
)


class FirewallObservationState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    FIREWALL_UNHEALTHY = "FIREWALL_UNHEALTHY"
    OBSERVATION_CONSISTENT = "OBSERVATION_CONSISTENT"


@dataclass(frozen=True, slots=True)
class FirewallObservationAssessment:
    policy_fingerprint: str
    action_reference_fingerprint: str
    component_id: str
    action_id: str
    observation_id: str | None
    lifecycle_state: FirewallLifecycleState
    state: FirewallObservationState
    reasons: tuple[str, ...]
    evaluated_at: datetime

    @property
    def execution_authorized(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def enforcement_independently_verified(self):
        return False

    @property
    def audit_independently_authenticated(self):
        return False

    @property
    def operational_evidence_authenticated(self):
        return False


class FirewallObservationIntegration:
    """Correlate supplied health, policy and lifecycle evidence.

    This evaluator does not read active rulesets, execute actions,
    authenticate durable audit records or confer operational authority.
    """

    @staticmethod
    def evaluate(
        policy,
        boundary_evidence,
        action_reference,
        action_evidence,
        health_observation,
        *,
        evaluated_at,
        max_age,
    ):
        evaluated_at = _utc(evaluated_at)

        if (
            type(max_age) is not timedelta
            or max_age <= timedelta(0)
        ):
            raise ValueError("Positive freshness threshold required.")

        if (
            health_observation is not None
            and type(health_observation) is not HealthObservation
        ):
            raise ValueError("Invalid firewall health observation.")

        lifecycle = FirewallActionLifecycleEvaluator.evaluate(
            policy,
            boundary_evidence,
            action_reference,
            action_evidence,
            evaluated_at=evaluated_at,
            max_age=max_age,
        )

        blocked = []
        unknown = []
        unhealthy = []

        observation_id = None

        if lifecycle.state is FirewallLifecycleState.BLOCKED:
            blocked.extend(
                f"LIFECYCLE_{reason}"
                for reason in lifecycle.reasons
            )

        elif lifecycle.state is FirewallLifecycleState.INDETERMINATE:
            unknown.extend(
                f"LIFECYCLE_{reason}"
                for reason in lifecycle.reasons
            )

        if health_observation is None:
            unknown.append("FIREWALL_OBSERVATION_MISSING")

        else:
            item = health_observation
            observation_id = item.observation_id

            if item.domain is not HealthDomain.FIREWALL:
                blocked.append("HEALTH_DOMAIN_MISMATCH")

            if item.component_id != policy.component_id:
                blocked.append("HEALTH_COMPONENT_MISMATCH")

            if item.observer_id != boundary_evidence.observer_id:
                blocked.append("BOUNDARY_OBSERVER_MISMATCH")

            if item.observer_id != action_evidence.observer_id:
                blocked.append("ACTION_OBSERVER_MISMATCH")

            if item.observed_at > evaluated_at:
                blocked.append("FUTURE_HEALTH_OBSERVATION")

            elif evaluated_at - item.observed_at > max_age:
                blocked.append("STALE_HEALTH_OBSERVATION")

            if item.state is HealthState.INDETERMINATE:
                unknown.append("FIREWALL_HEALTH_UNKNOWN")

            elif item.state is not HealthState.HEALTHY:
                unhealthy.append(
                    f"FIREWALL_{item.state.value}"
                )

        if blocked:
            state = FirewallObservationState.BLOCKED

        elif unknown:
            state = FirewallObservationState.INDETERMINATE

        elif unhealthy:
            state = FirewallObservationState.FIREWALL_UNHEALTHY

        else:
            state = FirewallObservationState.OBSERVATION_CONSISTENT

        return FirewallObservationAssessment(
            policy_fingerprint=policy.fingerprint,
            action_reference_fingerprint=action_reference.fingerprint,
            component_id=policy.component_id,
            action_id=action_reference.action_id,
            observation_id=observation_id,
            lifecycle_state=lifecycle.state,
            state=state,
            reasons=tuple(blocked + unknown + unhealthy),
            evaluated_at=evaluated_at,
        )
