"""Bounded offline normalization of supplied Layer 2 telemetry.

This module does not collect live evidence, authenticate sources,
persist events or perform operational security actions.
"""

import json
import re

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from backend.app.core.layer2_zones import Formation

from backend.app.core.layer2_membership import (
    MembershipVerificationState,
)

from backend.app.core.layer2_tool_health import (
    ToolIdentity,
    ToolFunction,
)

from backend.app.core.layer2_telemetry import (
    TELEMETRY_SCHEMA_VERSION,
    TelemetrySourceKind,
    TelemetryCategory,
    TelemetrySeverity,
    TelemetrySourceIdentity,
    TelemetryEvent,
    TelemetryReference,
    TelemetryAssessment,
    TelemetryAssessmentState,
    assess_telemetry,
)


MAX_TELEMETRY_PAYLOAD_BYTES = 32768
MAX_TELEMETRY_JSON_DEPTH = 32


class TelemetryNormalizationState(StrEnum):
    NORMALIZED = "NORMALIZED"
    REJECTED = "REJECTED"


class TelemetryIngestionState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _InputError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class TelemetryNormalizationResult:
    state: TelemetryNormalizationState
    reason_codes: tuple[str, ...]
    event: TelemetryEvent | None = None

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def collection_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def live_telemetry_verified(self):
        return False

    @property
    def persistence_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class TelemetryIngestionResult:
    state: TelemetryIngestionState
    reason_codes: tuple[str, ...]
    normalization: TelemetryNormalizationResult
    assessment: TelemetryAssessment | None = None

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def collection_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def live_telemetry_verified(self):
        return False

    @property
    def persistence_authorized(self):
        return False

    @property
    def threat_confirmed(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False


def _validate_depth(text):
    """Bound structural nesting before invoking the JSON decoder."""

    stack = []
    quoted = False
    escaped = False

    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False

            continue

        if char == '"':
            quoted = True

        elif char in "[{":
            stack.append(char)

            if len(stack) > MAX_TELEMETRY_JSON_DEPTH:
                raise _InputError("JSON_DEPTH_EXCEEDED")

        elif char in "]}":
            expected = "[" if char == "]" else "{"

            if not stack or stack[-1] != expected:
                raise _InputError("INVALID_JSON")

            stack.pop()

    if quoted or escaped or stack:
        raise _InputError("INVALID_JSON")


def _unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise _InputError("DUPLICATE_JSON_KEY")

        result[key] = value

    return result


def _reject_constant(value):
    raise _InputError("NONFINITE_JSON_NUMBER")


def _parse_integer(value):
    # Reject excessive integer tokens before arbitrary-precision
    # conversion. Valid schema counters are at most signed 63-bit.
    if len(value.lstrip("-")) > 19:
        raise _InputError("INTEGER_TOKEN_TOO_LARGE")

    return int(value)


def _reject_float(value):
    raise _InputError("FLOATING_POINT_NOT_SUPPORTED")


def _object(value, fields):
    if type(value) is not dict:
        raise _InputError("INVALID_OBJECT")

    if set(value) != fields:
        raise _InputError("SCHEMA_FIELDS_MISMATCH")

    return value


def _string(value):
    if type(value) is not str:
        raise _InputError("INVALID_STRING_TYPE")

    return value


_TIMESTAMP_PATTERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
    r"T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?"
    r"(?:Z|[+-][0-9]{2}:[0-9]{2})"
)


def _timestamp(value):
    value = _string(value)

    if _TIMESTAMP_PATTERN.fullmatch(value) is None:
        raise _InputError("INVALID_TIMESTAMP_FORMAT")

    if not value.endswith("Z"):
        hours = int(value[-5:-3])
        minutes = int(value[-2:])

        if hours > 23 or minutes > 59:
            raise _InputError("INVALID_TIMESTAMP_FORMAT")

    # A negative zero offset denotes an unknown local offset
    # in RFC 3339. This reference schema requires a known offset.
    if value.endswith("-00:00"):
        raise _InputError("UNKNOWN_TIMESTAMP_OFFSET")

    try:
        result = datetime.fromisoformat(
            value[:-1]+"+00:00"
            if value.endswith("Z")
            else value
        )
    except (ValueError, OverflowError):
        raise _InputError("INVALID_TIMESTAMP_VALUE") from None

    if result.tzinfo is None or result.utcoffset() is None:
        raise _InputError("TIMESTAMP_OFFSET_REQUIRED")

    return result


_ROOT_FIELDS = frozenset({
    "schema_version",
    "event_id",
    "source",
    "category",
    "severity",
    "sequence",
    "source_revision",
    "observed_at",
    "received_at",
    "evidence_reference",
    "verification_state",
    "execution_authorized",
})

_SOURCE_FIELDS = frozenset({
    "source_id",
    "source_kind",
    "tool_identity",
    "zone_id",
    "stream_id",
})

_TOOL_FIELDS = frozenset({
    "tool_id",
    "tool_name",
    "formation",
    "component_id",
    "function",
})


def normalize_telemetry(
    payload: bytes,
    *,
    expected_source: TelemetrySourceIdentity,
) -> TelemetryNormalizationResult:
    """Normalize strict UTF-8 JSON without authenticating its origin."""

    if type(expected_source) is not TelemetrySourceIdentity:
        raise TypeError("Invalid expected telemetry source.")

    def reject(reason):
        return TelemetryNormalizationResult(
            TelemetryNormalizationState.REJECTED,
            (reason,),
        )

    if type(payload) is not bytes:
        return reject("INVALID_PAYLOAD_TYPE")

    if not payload:
        return reject("EMPTY_PAYLOAD")

    if len(payload) > MAX_TELEMETRY_PAYLOAD_BYTES:
        return reject("PAYLOAD_TOO_LARGE")

    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return reject("INVALID_UTF8")

    if text.startswith("\ufeff"):
        return reject("UTF8_BOM_NOT_SUPPORTED")

    try:
        _validate_depth(text)

        data = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_int=_parse_integer,
            parse_float=_reject_float,
        )

        root = _object(data, _ROOT_FIELDS)

        if (
            type(root["schema_version"]) is not int
            or root["schema_version"] != TELEMETRY_SCHEMA_VERSION
        ):
            raise _InputError("UNSUPPORTED_SCHEMA_VERSION")

        if root["execution_authorized"] is not False:
            raise _InputError("EXECUTION_AUTHORITY_PROHIBITED")

        source_data = _object(root["source"], _SOURCE_FIELDS)

        tool_data = _object(
            source_data["tool_identity"],
            _TOOL_FIELDS,
        )

        tool = ToolIdentity(
            tool_id=_string(tool_data["tool_id"]),
            tool_name=_string(tool_data["tool_name"]),
            formation=Formation(
                _string(tool_data["formation"])
            ),
            component_id=_string(tool_data["component_id"]),
            function=ToolFunction(
                _string(tool_data["function"])
            ),
        )

        source = TelemetrySourceIdentity(
            source_id=_string(source_data["source_id"]),
            source_kind=TelemetrySourceKind(
                _string(source_data["source_kind"])
            ),
            tool_identity=tool,
            zone_id=_string(source_data["zone_id"]),
            stream_id=_string(source_data["stream_id"]),
        )

        if source != expected_source:
            raise _InputError("SOURCE_IDENTITY_MISMATCH")

        event = TelemetryEvent(
            event_id=_string(root["event_id"]),
            source=source,
            category=TelemetryCategory(
                _string(root["category"])
            ),
            severity=TelemetrySeverity(
                _string(root["severity"])
            ),
            sequence=root["sequence"],
            source_revision=root["source_revision"],
            observed_at=_timestamp(root["observed_at"]),
            received_at=_timestamp(root["received_at"]),
            evidence_reference=_string(
                root["evidence_reference"]
            ),
            verification_state=MembershipVerificationState(
                _string(root["verification_state"])
            ),
            schema_version=root["schema_version"],
            execution_authorized=False,
        )

    except _InputError as exc:
        return reject(str(exc))

    except (json.JSONDecodeError, RecursionError):
        return reject("INVALID_JSON")

    except (ValueError, TypeError, OverflowError):
        return reject("INVALID_TELEMETRY_CONTRACT")

    return TelemetryNormalizationResult(
        TelemetryNormalizationState.NORMALIZED,
        ("SUPPLIED_TELEMETRY_NORMALIZED",),
        event,
    )


def assess_telemetry_ingestion(
    payload: bytes,
    *,
    reference: TelemetryReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> TelemetryIngestionResult:
    """Normalize and assess input without accepting live authority."""

    if type(reference) is not TelemetryReference:
        raise TypeError("Invalid telemetry reference.")

    if type(evaluated_at) is not datetime:
        raise TypeError("Invalid evaluation timestamp.")

    if (
        evaluated_at.tzinfo is None
        or evaluated_at.utcoffset() is None
    ):
        raise ValueError("Evaluation timestamp requires offset.")

    if type(maximum_age) is not timedelta:
        raise TypeError("Invalid maximum evidence age.")

    if not timedelta(0) < maximum_age <= timedelta(days=1):
        raise ValueError("Maximum evidence age must be bounded.")

    normalization = normalize_telemetry(
        payload,
        expected_source=reference.source,
    )

    if normalization.state is TelemetryNormalizationState.REJECTED:
        return TelemetryIngestionResult(
            TelemetryIngestionState.REJECTED,
            normalization.reason_codes,
            normalization,
        )

    assessment = assess_telemetry(
        normalization.event,
        reference=reference,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    return TelemetryIngestionResult(
        TelemetryIngestionState(assessment.state.value),
        assessment.reason_codes,
        normalization,
        assessment,
    )
