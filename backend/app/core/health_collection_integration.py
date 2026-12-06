"""Read-only orchestration of Layer 1 health evidence collectors."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from backend.app.core.suricata_health_collector import (
    SuricataHealthCollector,
)
from backend.app.core.firewall_health_collector import (
    FirewallHealthCollector,
)
from backend.app.core.configuration_health_collector import (
    ConfigurationHealthCollector,
)
from backend.app.core.suricata_health import (
    SuricataHealthEvaluator,
)
from backend.app.core.firewall_health import (
    FirewallHealthEvaluator,
)
from backend.app.core.configuration_health import (
    ConfigurationHealthEvaluator,
)
from backend.app.core.health_integration import (
    HealthIntegrationService,
    IntegratedHealthAssessment,
)


def _identifier(value):
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value) > 256
        or any(not char.isprintable() for char in value)
    ):
        raise ValueError("Invalid observation identity.")

    return value


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware datetime required.")

    return value.astimezone(timezone.utc)


def _duration(value):
    if (
        type(value) is not timedelta
        or value <= timedelta(0)
    ):
        raise ValueError("Positive freshness threshold required.")

    return value


@dataclass(frozen=True, slots=True)
class HealthCollectionInputs:
    """Explicit external measurements for read-only collection."""

    component_id: str
    observer_id: str
    observed_at: datetime
    max_observation_age: timedelta
    max_telemetry_age: timedelta

    process_running: bool | None = None
    sensor_configuration_valid: bool | None = None

    firewall_snapshot: bytes | None = None
    firewall_backend_available: bool | None = None
    firewall_expected_digest: str | None = None
    firewall_enforcement_verified: bool | None = None

    configuration_schema_valid: bool | None = None

    def __post_init__(self):
        _identifier(self.component_id)
        _identifier(self.observer_id)

        object.__setattr__(
            self,
            "observed_at",
            _utc(self.observed_at),
        )

        _duration(self.max_observation_age)
        _duration(self.max_telemetry_age)

        for name in (
            "process_running",
            "sensor_configuration_valid",
            "firewall_backend_available",
            "firewall_enforcement_verified",
            "configuration_schema_valid",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise ValueError(f"Invalid external measurement: {name}")

        if (
            self.firewall_snapshot is not None
            and type(self.firewall_snapshot) is not bytes
        ):
            raise ValueError("Firewall snapshot must contain bytes.")

        digest = self.firewall_expected_digest

        if digest is not None and (
            type(digest) is not str
            or len(digest) != 64
            or any(char not in "0123456789abcdef" for char in digest)
        ):
            raise ValueError("Invalid firewall reference digest.")


@dataclass(frozen=True, slots=True)
class HealthCollectionService:
    """Compose read-only evidence collectors and health evaluators.

    Collector paths and reference digests must be configured by
    trusted application code.

    This service does not authenticate external measurements,
    execute privileged tools, or change operational state.
    """

    suricata: SuricataHealthCollector
    firewall: FirewallHealthCollector
    configuration: ConfigurationHealthCollector

    def __post_init__(self):
        for value, expected in (
            (self.suricata, SuricataHealthCollector),
            (self.firewall, FirewallHealthCollector),
            (self.configuration, ConfigurationHealthCollector),
        ):
            if type(value) is not expected:
                raise ValueError("Invalid health collector.")

    def collect(self, inputs):
        if type(inputs) is not HealthCollectionInputs:
            raise ValueError("Invalid health collection inputs.")

        identity = {
            "component_id": inputs.component_id,
            "observer_id": inputs.observer_id,
        }

        suricata_evidence = self.suricata.collect(
            observed_at=inputs.observed_at,
            process_running=inputs.process_running,
            configuration_valid=inputs.sensor_configuration_valid,
        )

        suricata_observation = SuricataHealthEvaluator.evaluate(
            suricata_evidence,
            max_telemetry_age=inputs.max_telemetry_age,
            **identity,
        )

        firewall_evidence = self.firewall.collect(
            inputs.firewall_snapshot,
            observed_at=inputs.observed_at,
            backend_available=inputs.firewall_backend_available,
            expected_digest=inputs.firewall_expected_digest,
            enforcement_verified=inputs.firewall_enforcement_verified,
        )

        firewall_observation = FirewallHealthEvaluator.evaluate(
            firewall_evidence,
            **identity,
        )

        configuration_evidence = self.configuration.collect(
            observed_at=inputs.observed_at,
            schema_valid=inputs.configuration_schema_valid,
        )

        configuration_observation = (
            ConfigurationHealthEvaluator.evaluate(
                configuration_evidence,
                **identity,
            )
        )

        return HealthIntegrationService.evaluate(
            (
                suricata_observation,
                firewall_observation,
                configuration_observation,
            ),
            component_id=inputs.component_id,
            evaluated_at=inputs.observed_at,
            max_age=inputs.max_observation_age,
        )
