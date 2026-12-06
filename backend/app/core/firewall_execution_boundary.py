"""Non-executing firewall policy and execution-boundary contracts."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import PurePosixPath
from uuid import UUID
import hashlib
import json
import re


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
        raise ValueError("Invalid SHA-256 fingerprint.")

    return value


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required.")

    return value.astimezone(timezone.utc)


def _path(value):
    if type(value) is not str or not value.startswith("/"):
        raise ValueError("Absolute path required.")

    path = PurePosixPath(value)

    if (
        value.startswith("//")
        or value == "/"
        or ".." in path.parts
        or str(path) != value
        or any(not char.isprintable() for char in value)
    ):
        raise ValueError("Canonical path required.")

    return value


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


def _namespace(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 128
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value) is None
        or value in {"default", "host", "root", "lo", "eth0"}
    ):
        raise ValueError("Invalid laboratory namespace identity.")

    return value


def _positive_integer(value):
    if type(value) is not int or value <= 0:
        raise ValueError("Positive integer identity required.")

    return value


class FirewallBoundaryState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    EVIDENCE_CONSISTENT = "EVIDENCE_CONSISTENT"


REQUIRED_CHECKS = (
    "reference_authenticated",
    "policy_schema_valid",
    "ownership_permissions_valid",
    "namespace_identity_verified",
    "laboratory_isolation_verified",
    "ruleset_provenance_verified",
    "managed_policy_scope_verified",
)


@dataclass(frozen=True, slots=True)
class FirewallPolicyReference:
    """Expected policy identities from an independently trusted source.

    Constructing a reference does not authenticate its origin.
    """

    component_id: str
    reference_id: str
    executable_path: str
    executable_digest: str
    configuration_path: str
    configuration_digest: str
    expected_ruleset_digest: str
    namespace: str
    namespace_inode: int
    boot_id: str

    def __post_init__(self):
        _identifier(self.component_id)
        _identifier(self.reference_id)
        _path(self.executable_path)
        _path(self.configuration_path)
        _digest(self.executable_digest)
        _digest(self.configuration_digest)
        _digest(self.expected_ruleset_digest)
        _namespace(self.namespace)
        _positive_integer(self.namespace_inode)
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
            "expected_ruleset_digest": self.expected_ruleset_digest,
            "namespace": self.namespace,
            "namespace_inode": self.namespace_inode,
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
            b"VYURAX:FIREWALL:POLICY:V1"
            + bytes([0])
            + encoded
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class FirewallBoundaryEvidence:
    """Externally supplied measurements, not execution permission."""

    reference_fingerprint: str
    component_id: str
    observer_id: str
    observed_at: datetime
    boot_id: str

    executable_digest: str | None = None
    configuration_digest: str | None = None
    ruleset_digest: str | None = None
    namespace: str | None = None
    namespace_inode: int | None = None
    host_namespace_inode: int | None = None

    reference_authenticated: bool | None = None
    policy_schema_valid: bool | None = None
    ownership_permissions_valid: bool | None = None
    namespace_identity_verified: bool | None = None
    laboratory_isolation_verified: bool | None = None
    ruleset_provenance_verified: bool | None = None
    managed_policy_scope_verified: bool | None = None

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
            self.ruleset_digest,
        ):
            if value is not None:
                _digest(value)

        if self.namespace is not None:
            _namespace(self.namespace)

        for value in (
            self.namespace_inode,
            self.host_namespace_inode,
        ):
            if value is not None:
                _positive_integer(value)

        for name in REQUIRED_CHECKS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise ValueError("Invalid firewall boundary measurement.")


@dataclass(frozen=True, slots=True)
class FirewallBoundaryAssessment:
    reference_fingerprint: str
    component_id: str
    state: FirewallBoundaryState
    reasons: tuple[str, ...]
    evaluated_at: datetime

    @property
    def execution_authorized(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def enforcement_independently_verified(self):
        return False

    @property
    def evidence_independently_authenticated(self):
        return False


class FirewallExecutionBoundary:
    """Compare supplied policy evidence without executing commands."""

    @staticmethod
    def evaluate(
        reference,
        evidence,
        *,
        evaluated_at,
        max_age,
    ):
        if type(reference) is not FirewallPolicyReference:
            raise ValueError("Invalid firewall policy reference.")

        if type(evidence) is not FirewallBoundaryEvidence:
            raise ValueError("Invalid firewall boundary evidence.")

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
            ("COMPONENT", evidence.component_id, reference.component_id),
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
            (
                "RULESET",
                evidence.ruleset_digest,
                reference.expected_ruleset_digest,
            ),
            ("NAMESPACE", evidence.namespace, reference.namespace),
            (
                "NAMESPACE_INODE",
                evidence.namespace_inode,
                reference.namespace_inode,
            ),
        ):
            if actual is None:
                unknown.append(f"{name}_MISSING")

            elif actual != expected:
                blocked.append(f"{name}_MISMATCH")

        if evidence.host_namespace_inode is None:
            unknown.append("HOST_NAMESPACE_IDENTITY_MISSING")

        elif (
            evidence.host_namespace_inode == reference.namespace_inode
            or evidence.host_namespace_inode == evidence.namespace_inode
        ):
            blocked.append("HOST_NAMESPACE_COLLISION")

        for name in REQUIRED_CHECKS:
            value = getattr(evidence, name)

            if value is False:
                blocked.append(f"{name.upper()}_FAILED")

            elif value is None:
                unknown.append(f"{name.upper()}_UNKNOWN")

        if blocked:
            state = FirewallBoundaryState.BLOCKED

        elif unknown:
            state = FirewallBoundaryState.INDETERMINATE

        else:
            state = FirewallBoundaryState.EVIDENCE_CONSISTENT

        return FirewallBoundaryAssessment(
            reference_fingerprint=reference.fingerprint,
            component_id=reference.component_id,
            state=state,
            reasons=tuple(blocked + unknown),
            evaluated_at=evaluated_at,
        )
