"""Read-only configuration integrity evidence evaluation."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re

from backend.app.models.health_models import (
    HealthDomain,
    HealthObservation,
    HealthState,
)


def _digest(value):
    if (
        type(value) is not str
        or re.fullmatch(r"[0-9a-f]{64}", value) is None
    ):
        raise ValueError("Invalid configuration digest.")

    return value


@dataclass(frozen=True, slots=True)
class ConfigurationHealthEvidence:
    """Supplied integrity measurements without operational authority."""

    expected_digest: str
    observed_digest: str | None
    configuration_readable: bool | None
    permissions_verified: bool | None
    schema_valid: bool | None
    observed_at: datetime

    def __post_init__(self):
        _digest(self.expected_digest)

        if self.observed_digest is not None:
            _digest(self.observed_digest)

        for name in (
            "configuration_readable",
            "permissions_verified",
            "schema_valid",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise ValueError(f"Invalid {name}.")

        if (
            self.configuration_readable is False
            and self.observed_digest is not None
        ):
            raise ValueError("Contradictory readability evidence.")

        timestamp = self.observed_at

        if (
            type(timestamp) is not datetime
            or timestamp.tzinfo is None
            or timestamp.utcoffset() is None
        ):
            raise ValueError("Timezone-aware timestamp required.")

        object.__setattr__(
            self,
            "observed_at",
            timestamp.astimezone(timezone.utc),
        )

    def payload(self):
        return {
            "schema_version": 1,
            "expected_digest": self.expected_digest,
            "observed_digest": self.observed_digest,
            "configuration_readable": self.configuration_readable,
            "permissions_verified": self.permissions_verified,
            "schema_valid": self.schema_valid,
            "observed_at": self.observed_at.isoformat(),
        }

    @property
    def evidence_digest(self):
        encoded = json.dumps(
            self.payload(),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        return hashlib.sha256(
            b"VYURAX:CONFIGURATION:HEALTH:V1"
            + bytes([0])
            + encoded
        ).hexdigest()


class ConfigurationHealthEvaluator:
    """Evaluate supplied configuration integrity evidence."""

    @staticmethod
    def evaluate(evidence, *, component_id, observer_id):
        if type(evidence) is not ConfigurationHealthEvidence:
            raise ValueError("Invalid configuration health evidence.")

        if evidence.configuration_readable is False:
            state = HealthState.UNAVAILABLE

        elif (
            evidence.observed_digest is not None
            and evidence.observed_digest != evidence.expected_digest
        ):
            state = HealthState.DEGRADED

        elif (
            evidence.permissions_verified is False
            or evidence.schema_valid is False
        ):
            state = HealthState.DEGRADED

        elif (
            evidence.configuration_readable is None
            or evidence.permissions_verified is None
            or evidence.schema_valid is None
            or evidence.observed_digest is None
        ):
            state = HealthState.INDETERMINATE

        else:
            state = HealthState.HEALTHY

        return HealthObservation(
            component_id=component_id,
            domain=HealthDomain.CONFIGURATION,
            state=state,
            observer_id=observer_id,
            observed_at=evidence.observed_at,
            evidence_digest=evidence.evidence_digest,
        )
