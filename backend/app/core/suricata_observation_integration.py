"""Non-executing correlation of sensor lifecycle and telemetry health."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.models.health_models import (
    HealthObservation,
    HealthDomain,
    HealthState,
)

from backend.app.core.suricata_execution_boundary import (
    _utc,
)

from backend.app.core.suricata_lifecycle import (
    LifecycleState,
    SensorLifecycleEvaluator,
)


class TelemetryAssessmentState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    SENSOR_STOPPED = "SENSOR_STOPPED"
    TELEMETRY_UNHEALTHY = "TELEMETRY_UNHEALTHY"
    OBSERVATION_CONSISTENT = "OBSERVATION_CONSISTENT"


@dataclass(frozen=True, slots=True)
class TelemetryAssessment:
    reference_fingerprint: str
    observation_id: str | None
    component_id: str
    state: TelemetryAssessmentState
    reasons: tuple[str, ...]
    evaluated_at: datetime

    @property
    def ingestion_authorized(self):
        return False

    @property
    def execution_authorized(self):
        return False

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False


class SuricataObservationIntegration:
    """Correlate supplied evidence without ingesting operational events.

    Evidence consistency does not establish authenticity or confer
    authority to execute sensors, ingest events, or recover components.
    """

    @staticmethod
    def evaluate(
        reference,
        laboratory,
        boundary_evidence,
        lifecycle_evidence,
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
            raise ValueError("Invalid telemetry health observation.")

        lifecycle = SensorLifecycleEvaluator.evaluate(
            reference,
            laboratory,
            boundary_evidence,
            lifecycle_evidence,
            evaluated_at=evaluated_at,
            max_age=max_age,
        )

        blocked = []
        unknown = []
        unhealthy = []
        observation_id = None

        if lifecycle.state is LifecycleState.BLOCKED:
            blocked.extend(
                f"LIFECYCLE_{reason}"
                for reason in lifecycle.reasons
            )

        elif lifecycle.state is LifecycleState.INDETERMINATE:
            unknown.extend(
                f"LIFECYCLE_{reason}"
                for reason in lifecycle.reasons
            )

        if (
            boundary_evidence.observer_id
            != lifecycle_evidence.observer_id
        ):
            blocked.append("BOUNDARY_OBSERVER_MISMATCH")

        if health_observation is None:
            unknown.append("TELEMETRY_OBSERVATION_MISSING")

        else:
            item = health_observation
            observation_id = item.observation_id

            if item.domain is not HealthDomain.SURICATA:
                blocked.append("TELEMETRY_DOMAIN_MISMATCH")

            if item.component_id != reference.component_id:
                blocked.append("TELEMETRY_COMPONENT_MISMATCH")

            if item.observer_id != lifecycle_evidence.observer_id:
                blocked.append("TELEMETRY_OBSERVER_MISMATCH")

            if item.observed_at > evaluated_at:
                blocked.append("FUTURE_TELEMETRY_OBSERVATION")

            elif evaluated_at - item.observed_at > max_age:
                blocked.append("STALE_TELEMETRY_OBSERVATION")

            if item.state is HealthState.INDETERMINATE:
                unknown.append("TELEMETRY_HEALTH_UNKNOWN")

            elif item.state is not HealthState.HEALTHY:
                unhealthy.append(
                    f"TELEMETRY_{item.state.value}"
                )

        if blocked:
            state = TelemetryAssessmentState.BLOCKED

        elif lifecycle.state is LifecycleState.STOPPED_OBSERVED:
            state = TelemetryAssessmentState.SENSOR_STOPPED

        elif unknown:
            state = TelemetryAssessmentState.INDETERMINATE

        elif unhealthy:
            state = TelemetryAssessmentState.TELEMETRY_UNHEALTHY

        else:
            state = TelemetryAssessmentState.OBSERVATION_CONSISTENT

        return TelemetryAssessment(
            reference_fingerprint=reference.fingerprint,
            observation_id=observation_id,
            component_id=reference.component_id,
            state=state,
            reasons=tuple(blocked + unknown + unhealthy),
            evaluated_at=evaluated_at,
        )
