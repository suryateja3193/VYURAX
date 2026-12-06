"""Non-executing Suricata configuration and readiness contracts."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import PurePosixPath
import hashlib
import json
import re
from uuid import UUID


def _identifier(value):
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value) > 256
        or any(not char.isprintable() for char in value)
    ):
        raise ValueError("Invalid identifier.")

    return value


def _digest(value):
    if (
        type(value) is not str
        or re.fullmatch(r"[0-9a-f]{64}", value) is None
    ):
        raise ValueError("Invalid SHA-256 reference.")

    return value


def _path(value):
    if type(value) is not str or not value.startswith("/"):
        raise ValueError("Absolute path required.")

    path = PurePosixPath(value)

    if (
        value.startswith("//")
        or ".." in path.parts
        or str(path) != value
        or value == "/"
        or any(not char.isprintable() for char in value)
    ):
        raise ValueError("Canonical path required.")

    return value


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required.")

    return value.astimezone(timezone.utc)


def _boot_id(value):
    if type(value) is not str:
        raise ValueError("Invalid boot identity.")

    try:
        parsed = UUID(value)
    except ValueError as error:
        raise ValueError("Invalid boot identity.") from error

    if str(parsed) != value or parsed.int == 0:
        raise ValueError("Canonical nonzero boot identity required.")

    return value


def _network_name(value, limit):
    if (
        type(value) is not str
        or not 1 <= len(value) <= limit
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value) is None
        or value in {"lo", "eth0", "default"}
    ):
        raise ValueError("Invalid laboratory network identity.")

    return value


class BoundaryState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    EVIDENCE_CONSISTENT = "EVIDENCE_CONSISTENT"


@dataclass(frozen=True, slots=True)
class SensorConfigurationReference:
    """Expected values supplied by an independently trusted authority.

    Constructing this reference does not establish its authenticity.
    """

    component_id: str
    reference_id: str
    executable_path: str
    executable_digest: str
    configuration_path: str
    configuration_digest: str
    namespace: str
    interface: str
    boot_id: str

    def __post_init__(self):
        _identifier(self.component_id)
        _identifier(self.reference_id)
        _path(self.executable_path)
        _path(self.configuration_path)
        _digest(self.executable_digest)
        _digest(self.configuration_digest)
        _network_name(self.namespace, 128)
        _network_name(self.interface, 15)
        _boot_id(self.boot_id)

        if self.executable_path == self.configuration_path:
            raise ValueError("Executable and configuration must differ.")

    def payload(self):
        return {
            "schema_version": 1,
            "component_id": self.component_id,
            "reference_id": self.reference_id,
            "executable_path": self.executable_path,
            "executable_digest": self.executable_digest,
            "configuration_path": self.configuration_path,
            "configuration_digest": self.configuration_digest,
            "namespace": self.namespace,
            "interface": self.interface,
            "boot_id": self.boot_id,
        }

    @property
    def fingerprint(self):
        encoded = json.dumps(
            self.payload(),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        return hashlib.sha256(
            b"VYURAX:SURICATA:REFERENCE:V1"
            + bytes([0])
            + encoded
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class SensorBoundaryEvidence:
    """Supplied measurements, not authenticated execution authority."""

    reference_fingerprint: str
    component_id: str
    observer_id: str
    observed_at: datetime
    boot_id: str

    executable_digest: str | None = None
    configuration_digest: str | None = None
    namespace: str | None = None
    interface: str | None = None

    reference_authenticated: bool | None = None
    configuration_schema_valid: bool | None = None
    ownership_permissions_valid: bool | None = None
    namespace_identity_verified: bool | None = None
    interface_identity_verified: bool | None = None
    laboratory_isolation_verified: bool | None = None

    def __post_init__(self):
        _digest(self.reference_fingerprint)
        _identifier(self.component_id)
        _identifier(self.observer_id)
        _boot_id(self.boot_id)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        for value in (
            self.executable_digest,
            self.configuration_digest,
        ):
            if value is not None:
                _digest(value)

        if self.namespace is not None:
            _network_name(self.namespace, 128)

        if self.interface is not None:
            _network_name(self.interface, 15)

        for name in REQUIRED_CHECKS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise ValueError("Invalid boundary measurement.")


REQUIRED_CHECKS = (
    "reference_authenticated",
    "configuration_schema_valid",
    "ownership_permissions_valid",
    "namespace_identity_verified",
    "interface_identity_verified",
    "laboratory_isolation_verified",
)


@dataclass(frozen=True, slots=True)
class SensorBoundaryAssessment:
    reference_fingerprint: str
    state: BoundaryState
    reasons: tuple[str, ...]
    evaluated_at: datetime

    @property
    def execution_authorized(self):
        # Evidence consistency never grants execution authority.
        return False


class SensorExecutionBoundary:
    """Compare supplied evidence without executing a security tool."""

    @staticmethod
    def evaluate(
        reference,
        evidence,
        *,
        evaluated_at,
        max_age,
    ):
        if type(reference) is not SensorConfigurationReference:
            raise ValueError("Invalid configuration reference.")

        if type(evidence) is not SensorBoundaryEvidence:
            raise ValueError("Invalid boundary evidence.")

        evaluated_at = _utc(evaluated_at)

        if (
            type(max_age) is not timedelta
            or max_age <= timedelta(0)
        ):
            raise ValueError("Positive freshness threshold required.")

        blocked = []
        unknown = []

        if evidence.observed_at > evaluated_at:
            blocked.append("FUTURE_EVIDENCE")

        elif evaluated_at - evidence.observed_at > max_age:
            blocked.append("STALE_EVIDENCE")

        for name, actual, expected in (
            (
                "REFERENCE",
                evidence.reference_fingerprint,
                reference.fingerprint,
            ),
            (
                "COMPONENT",
                evidence.component_id,
                reference.component_id,
            ),
            ("BOOT", evidence.boot_id, reference.boot_id),
            (
                "EXECUTABLE",
                evidence.executable_digest,
                reference.executable_digest,
            ),
            (
                "CONFIGURATION",
                evidence.configuration_digest,
                reference.configuration_digest,
            ),
            ("NAMESPACE", evidence.namespace, reference.namespace),
            ("INTERFACE", evidence.interface, reference.interface),
        ):
            if actual is None:
                unknown.append(f"{name}_MISSING")

            elif actual != expected:
                blocked.append(f"{name}_MISMATCH")

        for name in REQUIRED_CHECKS:
            value = getattr(evidence, name)

            if value is False:
                blocked.append(f"{name.upper()}_FAILED")

            elif value is None:
                unknown.append(f"{name.upper()}_UNKNOWN")

        if blocked:
            state = BoundaryState.BLOCKED

        elif unknown:
            state = BoundaryState.INDETERMINATE

        else:
            state = BoundaryState.EVIDENCE_CONSISTENT

        return SensorBoundaryAssessment(
            reference_fingerprint=reference.fingerprint,
            state=state,
            reasons=tuple(blocked + unknown),
            evaluated_at=evaluated_at,
        )
