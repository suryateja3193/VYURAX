"""Strict offline Layer 2 tool observation adapters.

The adapter normalizes supplied JSON bytes. It performs no file,
process, socket, operating-system, or security-tool operations.

Schema validation and source-reference equality do not authenticate
the source or establish functional health or operational authority.
"""

import json

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import Formation

from backend.app.core.layer2_membership import (
    MembershipVerificationState,
)

from backend.app.core.layer2_tool_health import (
    ToolAvailability,
    ToolFunction,
    ToolHealthObservation,
    ToolHealthState,
    ToolIdentity,
)

from backend.app.core.layer2_tool_capability import (
    MAX_CAPABILITIES,
    ToolCapability,
    ToolCapabilityObservation,
)


SCHEMA_VERSION = 1
MAX_OBSERVATION_BYTES = 32768
MAX_JSON_DEPTH = 32


class ObservationAdapterState(StrEnum):
    NORMALIZED = "NORMALIZED"
    REJECTED = "REJECTED"


class ObservationSourceKind(StrEnum):
    SYNTHETIC_FIXTURE = "SYNTHETIC_FIXTURE"
    SUPPLIED_REPORT = "SUPPLIED_REPORT"
    RECORDED_OBSERVATION = "RECORDED_OBSERVATION"


@dataclass(frozen=True, slots=True)
class ObservationSourceBinding:
    source_id: str
    source_kind: ObservationSourceKind
    identity: ToolIdentity

    def __post_init__(self):
        _reference(self.source_id)

        if type(self.source_kind) is not ObservationSourceKind:
            raise TypeError("Invalid source kind.")

        if type(self.identity) is not ToolIdentity:
            raise TypeError("Invalid source tool identity.")


@dataclass(frozen=True, slots=True)
class ToolObservationBundle:
    source: ObservationSourceBinding
    health_observation: ToolHealthObservation
    capability_observation: ToolCapabilityObservation

    def __post_init__(self):
        if type(self.source) is not ObservationSourceBinding:
            raise TypeError("Invalid observation source.")

        if type(self.health_observation) is not ToolHealthObservation:
            raise TypeError("Invalid health observation.")

        if (
            type(self.capability_observation)
            is not ToolCapabilityObservation
        ):
            raise TypeError("Invalid capability observation.")

        if not (
            self.source.identity ==
            self.health_observation.identity ==
            self.capability_observation.identity
        ):
            raise ValueError("Observation identity mismatch.")

        if (
            self.health_observation.observation_id
            == self.capability_observation.observation_id
        ):
            raise ValueError("Duplicate observation identity.")

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def live_health_verified(self):
        return False

    @property
    def live_capabilities_verified(self):
        return False


@dataclass(frozen=True, slots=True)
class ObservationAdapterResult:
    state: ObservationAdapterState
    reason_codes: tuple[str, ...]
    bundle: ToolObservationBundle | None = None

    def __post_init__(self):
        if type(self.state) is not ObservationAdapterState:
            raise TypeError("Invalid adapter state.")

        if self.state is ObservationAdapterState.NORMALIZED:
            if type(self.bundle) is not ToolObservationBundle:
                raise ValueError("Normalized result requires a bundle.")

        elif self.bundle is not None:
            raise ValueError("Rejected result cannot contain a bundle.")

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def operational_readiness_verified(self):
        return False

    @property
    def live_health_verified(self):
        return False

    @property
    def live_capabilities_verified(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False


class _InvalidObservation(ValueError):
    pass


def _reference(value):
    if type(value) is not str:
        raise TypeError("Invalid reference type.")

    if (
        not value
        or len(value) > 256
        or not all(33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError("Invalid reference value.")

    return value


def _validate_json_depth(text):
    """Bound structural nesting without counting string contents."""

    stack = []
    in_string = False
    escaped = False

    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False

            continue

        if char == '"':
            in_string = True

        elif char in "{[":
            stack.append(char)

            if len(stack) > MAX_JSON_DEPTH:
                raise _InvalidObservation("INVALID_JSON")

        elif char in "}]":
            expected = "{" if char == "}" else "["

            if not stack or stack[-1] != expected:
                raise _InvalidObservation("INVALID_JSON")

            stack.pop()

    if stack or in_string or escaped:
        raise _InvalidObservation("INVALID_JSON")


def _unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise _InvalidObservation("DUPLICATE_JSON_KEY")

        result[key] = value

    return result


def _reject_constant(value):
    raise _InvalidObservation("NONFINITE_JSON_CONSTANT")


def _schema(value, expected):
    if type(value) is not dict:
        raise _InvalidObservation("INVALID_OBJECT_TYPE")

    if set(value) != set(expected):
        raise _InvalidObservation("INVALID_OBJECT_FIELDS")


def _enum(value, enum_type):
    if type(value) is not str:
        raise TypeError("Invalid enumeration type.")

    return enum_type(value)


def _timestamp(value):
    if type(value) is not str or len(value) > 64:
        raise ValueError("Invalid timestamp type or length.")

    if "T" not in value:
        raise ValueError("Timestamp requires date and time.")

    parsed = datetime.fromisoformat(value)

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Timezone-aware timestamp required.")

    return parsed.astimezone(timezone.utc)


def _revision(value):
    if type(value) is not int:
        raise TypeError("Invalid revision type.")

    if not 1 <= value <= 2**63-1:
        raise ValueError("Invalid revision value.")

    return value


def _authority(value):
    if value is not False:
        raise _InvalidObservation("EXECUTION_AUTHORITY_PROHIBITED")


def normalize_tool_observation(
    payload: bytes,
    *,
    expected_source: ObservationSourceBinding,
) -> ObservationAdapterResult:
    """Normalize bounded supplied bytes into immutable observations."""

    if type(expected_source) is not ObservationSourceBinding:
        raise TypeError("Invalid expected source binding.")

    def reject(code):
        return ObservationAdapterResult(
            state=ObservationAdapterState.REJECTED,
            reason_codes=(code,),
        )

    if type(payload) is not bytes:
        return reject("INVALID_PAYLOAD_TYPE")

    if not payload:
        return reject("EMPTY_PAYLOAD")

    if len(payload) > MAX_OBSERVATION_BYTES:
        return reject("PAYLOAD_SIZE_LIMIT_EXCEEDED")

    try:
        text = payload.decode("utf-8", errors="strict")

        _validate_json_depth(text)

        document = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )

    except _InvalidObservation as error:
        return reject(str(error))

    except UnicodeDecodeError:
        return reject("INVALID_UTF8")

    except (
        json.JSONDecodeError,
        ValueError,
        RecursionError,
        OverflowError,
    ):
        return reject("INVALID_JSON")

    try:
        _schema(
            document,
            (
                "schema_version",
                "source_id",
                "source_kind",
                "identity",
                "health",
                "capability",
                "execution_authorized",
            ),
        )

        if (
            type(document["schema_version"]) is not int
            or document["schema_version"] != SCHEMA_VERSION
        ):
            return reject("UNSUPPORTED_SCHEMA_VERSION")

        _authority(document["execution_authorized"])

        source_id = _reference(document["source_id"])

        source_kind = _enum(
            document["source_kind"],
            ObservationSourceKind,
        )

        if source_id != expected_source.source_id:
            return reject("SOURCE_ID_MISMATCH")

        if source_kind != expected_source.source_kind:
            return reject("SOURCE_KIND_MISMATCH")

        raw_identity = document["identity"]

        _schema(
            raw_identity,
            (
                "tool_id",
                "tool_name",
                "formation",
                "component_id",
                "function",
            ),
        )

        identity = ToolIdentity(
            tool_id=raw_identity["tool_id"],
            tool_name=raw_identity["tool_name"],
            formation=_enum(
                raw_identity["formation"],
                Formation,
            ),
            component_id=raw_identity["component_id"],
            function=_enum(
                raw_identity["function"],
                ToolFunction,
            ),
        )

        if identity != expected_source.identity:
            return reject("SOURCE_TOOL_IDENTITY_MISMATCH")

        raw_health = document["health"]

        _schema(
            raw_health,
            (
                "observation_id",
                "availability",
                "health",
                "version_reference",
                "capability_reference",
                "evidence_reference",
                "observed_at",
                "verification_state",
                "observation_revision",
                "execution_authorized",
            ),
        )

        raw_capability = document["capability"]

        _schema(
            raw_capability,
            (
                "observation_id",
                "availability",
                "declared_capabilities",
                "version_reference",
                "capability_reference",
                "evidence_reference",
                "requirement_revision",
                "observation_revision",
                "observed_at",
                "verification_state",
                "execution_authorized",
            ),
        )

        _authority(raw_health["execution_authorized"])
        _authority(raw_capability["execution_authorized"])

        capabilities = raw_capability["declared_capabilities"]

        if type(capabilities) is not list:
            return reject("INVALID_CAPABILITY_COLLECTION")

        if len(capabilities) > MAX_CAPABILITIES:
            return reject("CAPABILITY_COLLECTION_LIMIT_EXCEEDED")

        normalized_capabilities = tuple(
            _enum(value, ToolCapability)
            for value in capabilities
        )

        if len(set(normalized_capabilities)) != len(
            normalized_capabilities
        ):
            return reject("DUPLICATE_CAPABILITY")

        health = ToolHealthObservation(
            observation_id=raw_health["observation_id"],
            identity=identity,
            availability=_enum(
                raw_health["availability"],
                ToolAvailability,
            ),
            health=_enum(
                raw_health["health"],
                ToolHealthState,
            ),
            version_reference=raw_health["version_reference"],
            capability_reference=raw_health["capability_reference"],
            evidence_reference=raw_health["evidence_reference"],
            observed_at=_timestamp(raw_health["observed_at"]),
            verification_state=_enum(
                raw_health["verification_state"],
                MembershipVerificationState,
            ),
            observation_revision=_revision(
                raw_health["observation_revision"]
            ),
            execution_authorized=False,
        )

        capability = ToolCapabilityObservation(
            observation_id=raw_capability["observation_id"],
            identity=identity,
            availability=_enum(
                raw_capability["availability"],
                ToolAvailability,
            ),
            declared_capabilities=normalized_capabilities,
            version_reference=raw_capability["version_reference"],
            capability_reference=raw_capability["capability_reference"],
            evidence_reference=raw_capability["evidence_reference"],
            requirement_revision=_revision(
                raw_capability["requirement_revision"]
            ),
            observation_revision=_revision(
                raw_capability["observation_revision"]
            ),
            observed_at=_timestamp(raw_capability["observed_at"]),
            verification_state=_enum(
                raw_capability["verification_state"],
                MembershipVerificationState,
            ),
            execution_authorized=False,
        )

        if health.observation_id == capability.observation_id:
            return reject("DUPLICATE_OBSERVATION_IDENTITY")

        bundle = ToolObservationBundle(
            source=expected_source,
            health_observation=health,
            capability_observation=capability,
        )

    except _InvalidObservation as error:
        return reject(str(error))

    except (
        TypeError,
        ValueError,
        OverflowError,
        RecursionError,
    ):
        return reject("INVALID_OBSERVATION_FIELD")

    return ObservationAdapterResult(
        state=ObservationAdapterState.NORMALIZED,
        reason_codes=("SUPPLIED_OBSERVATION_NORMALIZED",),
        bundle=bundle,
    )
