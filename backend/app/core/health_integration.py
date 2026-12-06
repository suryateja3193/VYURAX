"""Read-only aggregation of supplied Layer 1 health observations."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json

from backend.app.models.health_models import (
    HealthDomain,
    HealthObservation,
    HealthState,
)


REQUIRED_DOMAINS = tuple(HealthDomain)

STATE_PRIORITY = (
    HealthState.UNAVAILABLE,
    HealthState.DEGRADED,
    HealthState.STALE,
    HealthState.INDETERMINATE,
    HealthState.HEALTHY,
)


def _identifier(value):
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value) > 256
        or any(not char.isprintable() for char in value)
    ):
        raise ValueError("Invalid component identity.")

    return value


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required.")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class DomainHealthResult:
    domain: HealthDomain
    state: HealthState
    observation_id: str | None


@dataclass(frozen=True, slots=True)
class IntegratedHealthAssessment:
    """Observational assessment without operational authority."""

    component_id: str
    evaluated_at: datetime
    max_age: timedelta
    observations: tuple[HealthObservation, ...]

    def __post_init__(self):
        _identifier(self.component_id)

        object.__setattr__(
            self, "evaluated_at", _utc(self.evaluated_at)
        )

        if (
            type(self.max_age) is not timedelta
            or self.max_age <= timedelta(0)
        ):
            raise ValueError("Invalid freshness threshold.")

        if type(self.observations) is not tuple:
            raise ValueError("Observations must be an immutable tuple.")

        if len(self.observations) > len(REQUIRED_DOMAINS):
            raise ValueError("Unexpected observation inventory.")

        seen = set()

        for item in self.observations:
            if type(item) is not HealthObservation:
                raise ValueError("Invalid observation.")

            if item.component_id != self.component_id:
                raise ValueError("Cross-component observation rejected.")

            if item.domain in seen:
                raise ValueError("Duplicate health domain.")

            if item.observed_at > self.evaluated_at:
                raise ValueError("Future observation rejected.")

            seen.add(item.domain)

        object.__setattr__(
            self,
            "observations",
            tuple(sorted(
                self.observations,
                key=lambda item: item.domain.value,
            )),
        )

    @property
    def results(self):
        observations = {
            item.domain: item
            for item in self.observations
        }

        results = []

        for domain in REQUIRED_DOMAINS:
            item = observations.get(domain)

            if item is None:
                results.append(DomainHealthResult(
                    domain,
                    HealthState.INDETERMINATE,
                    None,
                ))
            else:
                results.append(DomainHealthResult(
                    domain,
                    item.effective_state(
                        self.evaluated_at, self.max_age
                    ),
                    item.observation_id,
                ))

        return tuple(results)

    @property
    def state(self):
        states = {item.state for item in self.results}

        for state in STATE_PRIORITY:
            if state in states:
                return state

        raise RuntimeError("Invalid health assessment.")

    @property
    def complete(self):
        return len(self.observations) == len(REQUIRED_DOMAINS)

    @property
    def missing_domains(self):
        return tuple(
            item.domain
            for item in self.results
            if item.observation_id is None
        )

    def payload(self):
        return {
            "schema_version": 1,
            "component_id": self.component_id,
            "evaluated_at": self.evaluated_at.isoformat(),
            "max_age_microseconds": (
                (self.max_age.days * 86400 + self.max_age.seconds)
                * 1000000 + self.max_age.microseconds
            ),
            "state": self.state.value,
            "complete": self.complete,
            "domains": [
                {
                    "domain": item.domain.value,
                    "state": item.state.value,
                    "observation_id": item.observation_id,
                }
                for item in self.results
            ],
        }

    @property
    def assessment_id(self):
        encoded = json.dumps(
            self.payload(),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        return hashlib.sha256(
            b"VYURAX:INTEGRATED:HEALTH:V1"
            + bytes([0])
            + encoded
        ).hexdigest()


class HealthIntegrationService:
    """Construct assessments without modifying component state."""

    @staticmethod
    def evaluate(
        observations,
        *,
        component_id,
        evaluated_at,
        max_age,
    ):
        return IntegratedHealthAssessment(
            component_id=component_id,
            evaluated_at=evaluated_at,
            max_age=max_age,
            observations=observations,
        )
