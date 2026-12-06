"""Immutable Layer 1 threat observations.

These objects describe supplied alert evidence. They do not establish
sensor authenticity, successful compromise or operational authority.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from ipaddress import ip_address
import hashlib
import json
import re


def validate_identifier(value):
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value) > 256
        or any(not char.isprintable() for char in value)
    ):
        raise ValueError("Invalid identifier.")

    return value


def validate_digest(value):
    if (
        type(value) is not str
        or re.fullmatch(r"[0-9a-f]{64}", value) is None
    ):
        raise ValueError("Invalid SHA-256 digest.")

    return value


def normalize_timestamp(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required.")

    return value.astimezone(timezone.utc)


def validate_integer(value, minimum, maximum):
    if (
        type(value) is not int
        or not minimum <= value <= maximum
    ):
        raise ValueError("Integer outside permitted range.")

    return value


def normalize_ip(value):
    if value is None:
        return None

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "%" in value
    ):
        raise ValueError("Invalid network address.")

    return str(ip_address(value))


def fingerprint(domain, payload):
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(
        domain + bytes([0]) + encoded
    ).hexdigest()


class ThreatCategory(str, Enum):
    UNKNOWN = "UNKNOWN"
    RECONNAISSANCE = "RECONNAISSANCE"
    EXPLOIT_ATTEMPT = "EXPLOIT_ATTEMPT"
    MALWARE_ACTIVITY = "MALWARE_ACTIVITY"
    DENIAL_OF_SERVICE = "DENIAL_OF_SERVICE"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    SUSPICIOUS_NETWORK_ACTIVITY = "SUSPICIOUS_NETWORK_ACTIVITY"


class NetworkProtocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    ICMPV6 = "ICMPV6"
    OTHER = "OTHER"


@dataclass(frozen=True, slots=True, order=True)
class SignatureIdentity:
    """Full signature identity, including its revision."""

    generator_id: int
    signature_id: int
    revision: int

    def __post_init__(self):
        for value in (
            self.generator_id,
            self.signature_id,
            self.revision,
        ):
            validate_integer(value, 1, 2**32 - 1)

    def payload(self):
        return {
            "generator_id": self.generator_id,
            "signature_id": self.signature_id,
            "revision": self.revision,
        }


@dataclass(frozen=True, slots=True)
class ThreatObservation:
    component_id: str
    formation: str
    layer_id: int
    component_generation: int
    sensor_id: str
    observer_id: str
    record_digest: str
    event_at: datetime
    observed_at: datetime
    signature: SignatureIdentity

    source_ip: str | None = None
    destination_ip: str | None = None
    protocol: NetworkProtocol | None = None
    source_port: int | None = None
    destination_port: int | None = None
    reported_severity: int | None = None

    def __post_init__(self):
        for value in (
            self.component_id,
            self.sensor_id,
            self.observer_id,
        ):
            validate_identifier(value)

        if (
            type(self.formation) is not str
            or self.formation not in ("primary", "secondary")
        ):
            raise ValueError("Invalid formation.")

        validate_integer(self.layer_id, 1, 1)
        validate_integer(
            self.component_generation, 0, 2**63 - 1
        )

        validate_digest(self.record_digest)

        if type(self.signature) is not SignatureIdentity:
            raise ValueError("Invalid signature identity.")

        object.__setattr__(
            self, "event_at",
            normalize_timestamp(self.event_at),
        )

        object.__setattr__(
            self, "observed_at",
            normalize_timestamp(self.observed_at),
        )

        if self.event_at > self.observed_at:
            raise ValueError("Event occurs after observation.")

        for field in ("source_ip", "destination_ip"):
            object.__setattr__(
                self,
                field,
                normalize_ip(getattr(self, field)),
            )

        if (
            self.protocol is not None
            and type(self.protocol) is not NetworkProtocol
        ):
            raise ValueError("Invalid normalized protocol.")

        for port in (
            self.source_port,
            self.destination_port,
        ):
            if port is not None:
                validate_integer(port, 0, 65535)

                if self.protocol not in (
                    NetworkProtocol.TCP,
                    NetworkProtocol.UDP,
                ):
                    raise ValueError(
                        "Ports require TCP or UDP."
                    )

        if self.reported_severity is not None:
            validate_integer(
                self.reported_severity, 1, 255
            )

    def payload(self):
        return {
            "schema_version": 1,
            "component_id": self.component_id,
            "formation": self.formation,
            "layer_id": self.layer_id,
            "component_generation": self.component_generation,
            "sensor_id": self.sensor_id,
            "observer_id": self.observer_id,
            "record_digest": self.record_digest,
            "event_at": self.event_at.isoformat(),
            "observed_at": self.observed_at.isoformat(),
            "signature": self.signature.payload(),
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": (
                self.protocol.value
                if self.protocol is not None
                else None
            ),
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "reported_severity": self.reported_severity,
        }

    @property
    def observation_id(self):
        return fingerprint(
            b"VYURAX:THREAT:OBSERVATION:V1",
            self.payload(),
        )
