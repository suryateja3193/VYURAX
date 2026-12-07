"""Read-only Layer 1 runtime observation contracts.

Supplied observations are advisory information. This module
does not authenticate evidence, execute security tools,
reserve ownership, or modify the runtime database.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import Enum

from backend.app.models.threat_models import (
    fingerprint,
    normalize_timestamp,
    validate_digest,
    validate_identifier,
    validate_integer,
)


MAX_OBSERVATION_AGE = timedelta(minutes=5)
MAX_GENERATION = 2**63 - 1
MAX_OBSERVATIONS = 7


class ObservationDomain(str, Enum):
    HEALTH = "HEALTH"
    SURICATA = "SURICATA"
    FIREWALL = "FIREWALL"
    THREAT = "THREAT"
    ASLFR = "ASLFR"
    CADR = "CADR"
    ACRR = "ACRR"


class ObservationOrigin(str, Enum):
    SYNTHETIC = "SYNTHETIC"
    SUPPLIED = "SUPPLIED"


class ObservationState(str, Enum):
    UNAVAILABLE = "UNAVAILABLE"
    INDETERMINATE = "INDETERMINATE"
    BLOCKED = "BLOCKED"
    STALE = "STALE"
    DEGRADED = "DEGRADED"
    EVIDENCE_CONSISTENT = "EVIDENCE_CONSISTENT"


REQUIRED_DOMAINS = tuple(ObservationDomain)

STATE_PRIORITY = (
    ObservationState.BLOCKED,
    ObservationState.UNAVAILABLE,
    ObservationState.STALE,
    ObservationState.DEGRADED,
    ObservationState.INDETERMINATE,
    ObservationState.EVIDENCE_CONSISTENT,
)


def _validate_age(value):
    if (
        type(value) is not timedelta
        or value <= timedelta(0)
        or value > MAX_OBSERVATION_AGE
    ):
        raise ValueError("Invalid observation lifetime.")


def _validate_scope(formation, layer_id):
    if (
        type(formation) is not str
        or formation not in ("primary", "secondary")
    ):
        raise ValueError("Invalid formation.")

    validate_integer(layer_id, 1, 1)


@dataclass(frozen=True, slots=True)
class RuntimeObservation:
    domain: ObservationDomain
    origin: ObservationOrigin
    state: ObservationState
    formation: str
    layer_id: int
    component_id: str
    component_generation: int
    observer_id: str
    observed_at: datetime
    assessment_digest: str
    record_digest: str

    def __post_init__(self):
        if type(self.domain) is not ObservationDomain:
            raise TypeError("Invalid observation domain.")

        if type(self.origin) is not ObservationOrigin:
            raise TypeError("Invalid observation origin.")

        if type(self.state) is not ObservationState:
            raise TypeError("Invalid observation state.")

        if self.state is ObservationState.STALE:
            raise ValueError("Staleness must be derived.")

        _validate_scope(self.formation, self.layer_id)

        validate_identifier(self.component_id)
        validate_identifier(self.observer_id)

        validate_integer(
            self.component_generation,
            0,
            MAX_GENERATION,
        )

        validate_digest(self.assessment_digest)
        validate_digest(self.record_digest)

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

    def payload(self):
        return {
            "domain": self.domain.value,
            "origin": self.origin.value,
            "state": self.state.value,
            "formation": self.formation,
            "layer_id": self.layer_id,
            "component_id": self.component_id,
            "component_generation":
                self.component_generation,
            "observer_id": self.observer_id,
            "observed_at": self.observed_at.isoformat(),
            "assessment_digest": self.assessment_digest,
            "record_digest": self.record_digest,
        }

    @property
    def observation_id(self):
        return fingerprint(
            b"VYURAX:RUNTIME:OBSERVATION:V1",
            self.payload(),
        )

    def effective_state(self, evaluated_at, max_age):
        evaluated_at = normalize_timestamp(evaluated_at)
        _validate_age(max_age)

        if self.observed_at > evaluated_at:
            raise ValueError("Future observation.")

        if evaluated_at - self.observed_at > max_age:
            return ObservationState.STALE

        return self.state


@dataclass(frozen=True, slots=True)
class RuntimeObservationSnapshot:
    formation: str
    layer_id: int
    component_id: str
    component_generation: int
    evaluated_at: datetime
    max_age: timedelta
    observations: tuple[RuntimeObservation, ...]

    def __post_init__(self):
        _validate_scope(self.formation, self.layer_id)

        validate_identifier(self.component_id)

        validate_integer(
            self.component_generation,
            0,
            MAX_GENERATION,
        )

        _validate_age(self.max_age)

        evaluated_at = normalize_timestamp(self.evaluated_at)

        object.__setattr__(
            self, "evaluated_at", evaluated_at
        )

        if type(self.observations) is not tuple:
            raise TypeError("Observations must be a tuple.")

        if len(self.observations) > MAX_OBSERVATIONS:
            raise ValueError("Observation inventory exceeds bound.")

        seen = set()
        normalized = []

        for observation in self.observations:
            if type(observation) is not RuntimeObservation:
                raise TypeError("Invalid runtime observation.")

            observation = replace(observation)

            if (
                observation.formation != self.formation
                or observation.layer_id != self.layer_id
                or observation.component_id != self.component_id
                or observation.component_generation
                    != self.component_generation
            ):
                raise ValueError("Observation scope mismatch.")

            if observation.domain in seen:
                raise ValueError("Duplicate observation domain.")

            if observation.observed_at > evaluated_at:
                raise ValueError("Future runtime observation.")

            seen.add(observation.domain)
            normalized.append(observation)

        order = {
            domain: index
            for index, domain in enumerate(REQUIRED_DOMAINS)
        }

        object.__setattr__(
            self,
            "observations",
            tuple(sorted(
                normalized,
                key=lambda item: order[item.domain],
            )),
        )

    @property
    def missing_domains(self):
        present = {
            item.domain for item in self.observations
        }

        return tuple(
            domain for domain in REQUIRED_DOMAINS
            if domain not in present
        )

    @property
    def complete(self):
        return not self.missing_domains

    @property
    def state(self):
        states = {
            item.effective_state(
                self.evaluated_at, self.max_age
            )
            for item in self.observations
        }

        if self.missing_domains:
            states.add(ObservationState.INDETERMINATE)

        return next(
            state for state in STATE_PRIORITY
            if state in states
        )

    @property
    def contains_synthetic_evidence(self):
        return any(
            item.origin is ObservationOrigin.SYNTHETIC
            for item in self.observations
        )

    @property
    def evidence_authenticated(self):
        return False

    @property
    def operational_status_verified(self):
        return False

    @property
    def laboratory_isolation_verified(self):
        return False

    @property
    def operational_execution_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_rotation_authorized(self):
        return False

    @property
    def automatic_remediation_authorized(self):
        return False

    @property
    def firewall_mutation_authorized(self):
        return False

    @property
    def sensor_execution_authorized(self):
        return False

    @property
    def trust_restoration_authorized(self):
        return False

    @property
    def reintegration_authorized(self):
        return False

    def payload(self):
        indexed = {
            item.domain: item
            for item in self.observations
        }

        domains = []

        for domain in REQUIRED_DOMAINS:
            item = indexed.get(domain)

            if item is None:
                domains.append({
                    "domain": domain.value,
                    "state": "INDETERMINATE",
                    "origin": None,
                    "present": False,
                    "observed_at": None,
                    "observation_id": None,
                })

                continue

            domains.append({
                "domain": domain.value,
                "state": item.effective_state(
                    self.evaluated_at, self.max_age
                ).value,
                "origin": item.origin.value,
                "present": True,
                "observed_at": item.observed_at.isoformat(),
                "observation_id": item.observation_id,
            })

        return {
            "schema_version": 1,
            "scope": "READ_ONLY_ADVISORY",
            "formation": self.formation,
            "layer_id": self.layer_id,
            "component_id": self.component_id,
            "component_generation":
                self.component_generation,
            "evaluated_at": self.evaluated_at.isoformat(),
            "max_age_microseconds":
                self.max_age // timedelta(microseconds=1),
            "state": self.state.value,
            "complete": self.complete,
            "missing_domains": [
                domain.value for domain in self.missing_domains
            ],
            "domains": domains,
            "contains_synthetic_evidence":
                self.contains_synthetic_evidence,
            "evidence_authenticated": False,
            "operational_status_verified": False,
            "laboratory_isolation_verified": False,
            "operational_execution_authorized": False,
            "automatic_recovery_authorized": False,
            "automatic_rotation_authorized": False,
            "automatic_remediation_authorized": False,
            "firewall_mutation_authorized": False,
            "sensor_execution_authorized": False,
            "trust_restoration_authorized": False,
            "reintegration_authorized": False,
        }

    @property
    def snapshot_id(self):
        return fingerprint(
            b"VYURAX:RUNTIME:OBSERVATION:SNAPSHOT:V1",
            self.payload(),
        )


class RuntimeObservationIntegrationService:
    """Evaluate detached, supplied Layer 1 observations."""

    @staticmethod
    def evaluate(
        observations,
        *,
        formation,
        layer_id,
        component_id,
        component_generation,
        evaluated_at,
        max_age,
    ):
        return RuntimeObservationSnapshot(
            formation=formation,
            layer_id=layer_id,
            component_id=component_id,
            component_generation=component_generation,
            evaluated_at=evaluated_at,
            max_age=max_age,
            observations=observations,
        )
