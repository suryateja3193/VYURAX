"""Passive Suricata health evaluation without operational authority."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json

from backend.app.models.health_models import (
    HealthDomain,
    HealthObservation,
    HealthState,
)


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware datetime required.")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class SuricataHealthEvidence:
    """Externally supplied observational evidence.

    This model does not query or control a live sensor.
    """

    process_running: bool | None
    telemetry_readable: bool | None
    configuration_valid: bool | None
    last_telemetry_at: datetime | None
    observed_at: datetime

    def __post_init__(self):
        for name in (
            "process_running",
            "telemetry_readable",
            "configuration_valid",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise ValueError(f"Invalid {name}.")

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        if self.last_telemetry_at is not None:
            timestamp = _utc(self.last_telemetry_at)

            if timestamp > self.observed_at:
                raise ValueError("Future telemetry timestamp.")

            object.__setattr__(
                self, "last_telemetry_at", timestamp
            )

    def payload(self):
        return {
            "schema_version": 1,
            "process_running": self.process_running,
            "telemetry_readable": self.telemetry_readable,
            "configuration_valid": self.configuration_valid,
            "last_telemetry_at": (
                self.last_telemetry_at.isoformat()
                if self.last_telemetry_at is not None
                else None
            ),
            "observed_at": self.observed_at.isoformat(),
        }

    @property
    def evidence_digest(self):
        canonical = json.dumps(
            self.payload(),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        return hashlib.sha256(
            b"VYURAX:SURICATA:HEALTH:V1"
            + bytes([0])
            + canonical
        ).hexdigest()


class SuricataHealthEvaluator:
    """Classify supplied evidence without changing runtime state."""

    @staticmethod
    def evaluate(
        evidence,
        *,
        component_id,
        observer_id,
        max_telemetry_age,
    ):
        if type(evidence) is not SuricataHealthEvidence:
            raise ValueError("Invalid Suricata health evidence.")

        if (
            type(max_telemetry_age) is not timedelta
            or max_telemetry_age <= timedelta(0)
        ):
            raise ValueError("Invalid telemetry freshness threshold.")

        if evidence.process_running is False:
            state = HealthState.UNAVAILABLE

        elif evidence.telemetry_readable is False:
            state = HealthState.DEGRADED

        elif evidence.configuration_valid is False:
            state = HealthState.DEGRADED

        elif (
            evidence.process_running is None
            or evidence.telemetry_readable is None
            or evidence.configuration_valid is None
            or evidence.last_telemetry_at is None
        ):
            state = HealthState.INDETERMINATE

        elif (
            evidence.observed_at - evidence.last_telemetry_at
            > max_telemetry_age
        ):
            state = HealthState.DEGRADED

        else:
            state = HealthState.HEALTHY

        return HealthObservation(
            component_id=component_id,
            domain=HealthDomain.SURICATA,
            state=state,
            observer_id=observer_id,
            observed_at=evidence.observed_at,
            evidence_digest=evidence.evidence_digest,
        )
