"""Passive firewall health evidence and classification."""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json

from backend.app.models.health_models import (
    HealthDomain,
    HealthObservation,
    HealthState,
)


@dataclass(frozen=True, slots=True)
class FirewallHealthEvidence:
    """Externally supplied firewall health measurements.

    No firewall commands or privileged operations are performed.
    """

    backend_available: bool | None
    ruleset_readable: bool | None
    policy_consistent: bool | None
    enforcement_verified: bool | None
    observed_at: datetime

    def __post_init__(self):
        for name in (
            "backend_available",
            "ruleset_readable",
            "policy_consistent",
            "enforcement_verified",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise ValueError(f"Invalid {name}.")

        timestamp = self.observed_at

        if (
            type(timestamp) is not datetime
            or timestamp.tzinfo is None
            or timestamp.utcoffset() is None
        ):
            raise ValueError("Timezone-aware datetime required.")

        object.__setattr__(
            self,
            "observed_at",
            timestamp.astimezone(timezone.utc),
        )

    def payload(self):
        return {
            "schema_version": 1,
            "backend_available": self.backend_available,
            "ruleset_readable": self.ruleset_readable,
            "policy_consistent": self.policy_consistent,
            "enforcement_verified": self.enforcement_verified,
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
            b"VYURAX:FIREWALL:HEALTH:V1"
            + bytes([0])
            + encoded
        ).hexdigest()


class FirewallHealthEvaluator:
    """Evaluate supplied firewall evidence without runtime mutation."""

    @staticmethod
    def evaluate(evidence, *, component_id, observer_id):
        if type(evidence) is not FirewallHealthEvidence:
            raise ValueError("Invalid firewall health evidence.")

        values = (
            evidence.backend_available,
            evidence.ruleset_readable,
            evidence.policy_consistent,
            evidence.enforcement_verified,
        )

        if evidence.backend_available is False:
            state = HealthState.UNAVAILABLE

        elif evidence.enforcement_verified is False:
            state = HealthState.UNAVAILABLE

        elif (
            evidence.ruleset_readable is False
            or evidence.policy_consistent is False
        ):
            state = HealthState.DEGRADED

        elif None in values:
            state = HealthState.INDETERMINATE

        else:
            state = HealthState.HEALTHY

        return HealthObservation(
            component_id=component_id,
            domain=HealthDomain.FIREWALL,
            state=state,
            observer_id=observer_id,
            observed_at=evidence.observed_at,
            evidence_digest=evidence.evidence_digest,
        )
