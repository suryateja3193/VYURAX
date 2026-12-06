"""Read-only security-tool health observation contracts."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import json
import re


class HealthState(str, Enum):
    """Independent observational health classifications."""

    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    UNAVAILABLE = "UNAVAILABLE"
    STALE = "STALE"
    INDETERMINATE = "INDETERMINATE"


class HealthDomain(str, Enum):
    """Supported Layer 1 health observation domains."""

    SURICATA = "SURICATA"
    FIREWALL = "FIREWALL"
    CONFIGURATION = "CONFIGURATION"


def _identifier(value, field):
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value) > 256
        or any(not char.isprintable() for char in value)
    ):
        raise ValueError(f"Invalid {field}.")

    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid {field}.") from exc

    return value


def _timestamp(value):
    if type(value) is not datetime:
        raise ValueError("Invalid observation timestamp.")

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp must be timezone-aware.")

    return value.astimezone(timezone.utc)


def _digest(value):
    if (
        type(value) is not str
        or re.fullmatch(r"[0-9a-f]{64}", value) is None
    ):
        raise ValueError("Invalid SHA-256 evidence digest.")

    return value


@dataclass(frozen=True, slots=True)
class HealthObservation:
    """Immutable evidence reference without operational authority."""

    component_id: str
    domain: HealthDomain
    state: HealthState
    observer_id: str
    observed_at: datetime
    evidence_digest: str

    def __post_init__(self):
        _identifier(self.component_id, "component ID")
        _identifier(self.observer_id, "observer ID")

        if type(self.domain) is not HealthDomain:
            raise ValueError("Invalid health domain.")

        if type(self.state) is not HealthState:
            raise ValueError("Invalid health state.")

        if self.state is HealthState.STALE:
            raise ValueError(
                "STALE must be derived through freshness evaluation."
            )

        object.__setattr__(
            self,
            "observed_at",
            _timestamp(self.observed_at),
        )

        _digest(self.evidence_digest)

    def payload(self):
        return {
            "schema_version": 1,
            "component_id": self.component_id,
            "domain": self.domain.value,
            "state": self.state.value,
            "observer_id": self.observer_id,
            "observed_at": self.observed_at.isoformat(),
            "evidence_digest": self.evidence_digest,
        }

    @property
    def observation_id(self):
        canonical = json.dumps(
            self.payload(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")

        return hashlib.sha256(
            b"VYURAX:HEALTH:OBSERVATION:V1" + bytes([0]) + canonical
        ).hexdigest()

    def effective_state(self, evaluated_at, max_age):
        """Evaluate freshness without changing recorded evidence."""

        evaluated_at = _timestamp(evaluated_at)

        if (
            type(max_age) is not timedelta
            or max_age <= timedelta(0)
        ):
            raise ValueError("Invalid freshness threshold.")

        if evaluated_at < self.observed_at:
            raise ValueError("Observation timestamp is in the future.")

        if evaluated_at - self.observed_at > max_age:
            return HealthState.STALE

        return self.state
