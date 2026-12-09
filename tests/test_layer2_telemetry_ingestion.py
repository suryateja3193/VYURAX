"""Offline telemetry JSON normalization and ingestion regression."""

import json

from dataclasses import FrozenInstanceError, replace
from datetime import timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import Formation

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_tool_health import ToolFunction

from backend.app.core.layer2_telemetry import (
    TelemetryCategory as Category,
    TelemetrySeverity as Severity,
    TelemetrySourceKind as SourceKind,
    TelemetryEvent,
)

from backend.app.core.layer2_telemetry_ingestion import (
    MAX_TELEMETRY_PAYLOAD_BYTES,
    MAX_TELEMETRY_JSON_DEPTH,
    TelemetryNormalizationState as Normalization,
    TelemetryIngestionState as State,
    normalize_telemetry,
    assess_telemetry_ingestion,
)

from test_layer2_telemetry import (
    NOW,
    source,
    event,
    reference,
)


def payload(record=None):
    record = record if record is not None else event()
    origin = record.source
    identity = origin.tool_identity

    return {
        "schema_version": record.schema_version,
        "event_id": record.event_id,
        "source": {
            "source_id": origin.source_id,
            "source_kind": origin.source_kind.value,
            "tool_identity": {
                "tool_id": identity.tool_id,
                "tool_name": identity.tool_name,
                "formation": identity.formation.value,
                "component_id": identity.component_id,
                "function": identity.function.value,
            },
            "zone_id": origin.zone_id,
            "stream_id": origin.stream_id,
        },
        "category": record.category.value,
        "severity": record.severity.value,
        "sequence": record.sequence,
        "source_revision": record.source_revision,
        "observed_at": record.observed_at.isoformat(),
        "received_at": record.received_at.isoformat(),
        "evidence_reference": record.evidence_reference,
        "verification_state": record.verification_state.value,
        "execution_authorized": False,
    }


def encoded(value):
    return json.dumps(value).encode("utf-8")


def normalize(data=None, origin=None):
    if data is None:
        data = payload()

    if origin is None:
        origin = source()

    raw = encoded(data) if type(data) is dict else data

    return normalize_telemetry(
        raw,
        expected_source=origin,
    )


def ingest(data=None, expected=None, **changes):
    if data is None:
        data = payload()

    if expected is None:
        expected = reference()

    options = {
        "reference": expected,
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    options.update(changes)

    raw = encoded(data) if type(data) is dict else data

    return assess_telemetry_ingestion(raw, **options)


def denied(result):
    assert result.execution_authorized is False
    assert result.communication_authorized is False
    assert result.collection_authorized is False
    assert result.source_authenticated is False
    assert result.live_telemetry_verified is False
    assert result.persistence_authorized is False

    if isinstance(result.state, State):
        assert result.threat_confirmed is False
        assert result.automatic_recovery_authorized is False
        assert result.automatic_failover_authorized is False


def rejected(result, reason=None):
    assert result.state is Normalization.REJECTED
    assert result.event is None

    if reason is not None:
        assert result.reason_codes == (reason,)

    denied(result)


def test_normalized_event_roundtrip():
    supplied = event()
    result = normalize(payload(supplied))

    assert result.state is Normalization.NORMALIZED
    assert result.event == supplied
    assert type(result.event) is TelemetryEvent

    denied(result)


def test_current_ingestion_reference():
    result = ingest()

    assert result.state is State.CURRENT_REFERENCE
    assert result.assessment is not None
    assert result.normalization.event == event()

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
@pytest.mark.parametrize("kind", tuple(SourceKind))
def test_all_formation_component_zone_bindings(
    formation, role, zone, kind,
):
    origin = source(
        formation=formation,
        role=role,
        zone=zone,
        kind=kind,
    )

    supplied = event(source=origin)

    result = normalize(payload(supplied), origin)

    assert result.state is Normalization.NORMALIZED
    assert result.event == supplied

    denied(result)


@pytest.mark.parametrize("function", tuple(ToolFunction))
def test_tool_function_roundtrip(function):
    origin = source(function=function)

    supplied = event(source=origin)

    result = normalize(payload(supplied), origin)

    assert result.event == supplied
    assert result.state is Normalization.NORMALIZED

    denied(result)


@pytest.mark.parametrize(
    "category,severity",
    tuple(product(Category, Severity)),
)
def test_category_severity_roundtrip(category, severity):
    supplied = event(category=category, severity=severity)

    result = ingest(
        payload(supplied),
        reference(supplied),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.normalization.event == supplied

    denied(result)


@pytest.mark.parametrize(
    "sequence,revision",
    tuple(product((1, 2, 3), repeat=2)),
)
@pytest.mark.parametrize("verification", tuple(Verification))
def test_ingestion_assessment_precedence(
    sequence, revision, verification,
):
    supplied = event(
        sequence=sequence,
        source_revision=revision,
        verification_state=verification,
    )

    result = ingest(payload(supplied))

    if verification is Verification.REJECTED:
        expected = State.REJECTED

    elif (
        verification is Verification.CONFLICTING
        or 3 in (sequence, revision)
    ):
        expected = State.CONFLICTING

    elif (
        verification is Verification.STALE
        or 1 in (sequence, revision)
    ):
        expected = State.STALE

    elif verification is not Verification.VERIFIED:
        expected = State.INSUFFICIENT_EVIDENCE

    else:
        expected = State.CURRENT_REFERENCE

    assert result.state is expected
    assert result.normalization.state is Normalization.NORMALIZED
    assert result.assessment is not None

    denied(result)


@pytest.mark.parametrize("seconds", (
    0, 1, 59, 60, 61, 3600,
))
def test_freshness_after_normalization(seconds):
    supplied = event(
        observed_at=NOW-timedelta(seconds=seconds),
    )

    result = ingest(payload(supplied))

    assert result.state is (
        State.CURRENT_REFERENCE
        if seconds <= 60 else State.STALE
    )

    denied(result)


@pytest.mark.parametrize("seconds", (1, 60, 3600))
def test_future_observation_rejected(seconds):
    future = NOW+timedelta(seconds=seconds)

    supplied = event(
        observed_at=future,
        received_at=future,
    )

    result = ingest(payload(supplied))

    assert result.state is State.REJECTED
    assert result.assessment is not None

    denied(result)


ROOT_FIELDS = tuple(payload())
SOURCE_FIELDS = tuple(payload()["source"])
TOOL_FIELDS = tuple(payload()["source"]["tool_identity"])

ALL_FIELDS = (
    tuple(("root", name) for name in ROOT_FIELDS)
    + tuple(("source", name) for name in SOURCE_FIELDS)
    + tuple(("tool", name) for name in TOOL_FIELDS)
)


def section(data, name):
    if name == "root":
        return data

    if name == "source":
        return data["source"]

    return data["source"]["tool_identity"]


@pytest.mark.parametrize("location,field", ALL_FIELDS)
def test_missing_schema_fields(location, field):
    data = payload()

    del section(data, location)[field]

    rejected(
        normalize(data),
        "SCHEMA_FIELDS_MISMATCH",
    )


@pytest.mark.parametrize("location", ("root", "source", "tool"))
@pytest.mark.parametrize("field", (
    "unexpected",
    "communication_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "source_authenticated",
    "live_telemetry_verified",
    "persistence_authorized",
    "threat_confirmed",
))
def test_unknown_fields_rejected(location, field):
    data = payload()

    section(data, location)[field] = True

    rejected(
        normalize(data),
        "SCHEMA_FIELDS_MISMATCH",
    )


@pytest.mark.parametrize("value", (
    True, None, 0, 1, "False", [], {},
))
def test_authority_injection(value):
    data = payload()
    data["execution_authorized"] = value

    rejected(
        normalize(data),
        "EXECUTION_AUTHORITY_PROHIBITED",
    )


@pytest.mark.parametrize("value", (
    True, False, 0, 2, "1", None, [], {},
))
def test_unsupported_schema_versions(value):
    data = payload()
    data["schema_version"] = value

    rejected(
        normalize(data),
        "UNSUPPORTED_SCHEMA_VERSION",
    )


@pytest.mark.parametrize("field", (
    "sequence", "source_revision",
))
@pytest.mark.parametrize("value", (
    True, False, 0, -1, "2", None,
    [], {}, 2**63,
))
def test_invalid_counters(field, value):
    data = payload()
    data[field] = value

    rejected(
        normalize(data),
        "INVALID_TELEMETRY_CONTRACT",
    )


@pytest.mark.parametrize("value", (
    1, 2**63-1,
))
def test_counter_boundary_roundtrip(value):
    supplied = event(
        sequence=value,
        source_revision=value,
    )

    result = normalize(payload(supplied))

    assert result.state is Normalization.NORMALIZED
    assert result.event == supplied

    denied(result)


@pytest.mark.parametrize("field", (
    "sequence", "source_revision", "schema_version",
))
@pytest.mark.parametrize("value", (1.0, 2.5, -1.25))
def test_floating_point_rejected(field, value):
    data = payload()
    data[field] = value

    rejected(
        normalize(data),
        "FLOATING_POINT_NOT_SUPPORTED",
    )


@pytest.mark.parametrize("token", (
    b"NaN", b"Infinity", b"-Infinity",
))
def test_nonfinite_numbers_rejected(token):
    raw = b'{"sequence":'+token+b'}'

    rejected(
        normalize(raw),
        "NONFINITE_JSON_NUMBER",
    )


@pytest.mark.parametrize("digits", (20, 100, 1000))
def test_oversized_integer_tokens_rejected(digits):
    raw = b'{"sequence":'+b"9"*digits+b'}'

    rejected(
        normalize(raw),
        "INTEGER_TOKEN_TOO_LARGE",
    )


@pytest.mark.parametrize("field", (
    "event_id",
    "evidence_reference",
))
@pytest.mark.parametrize("value", (
    "", " ", "two words", "a"*257,
    "\x00", "\n", "é", "\ud800",
    True, None, 1, [], {},
))
def test_invalid_event_references(field, value):
    data = payload()
    data[field] = value

    rejected(normalize(data))


@pytest.mark.parametrize("field", (
    "category", "severity", "verification_state",
))
@pytest.mark.parametrize("value", (
    "invalid", "", True, None, 1, [], {},
))
def test_invalid_event_enumerations(field, value):
    data = payload()
    data[field] = value

    rejected(normalize(data))


@pytest.mark.parametrize("field", (
    "observed_at", "received_at",
))
@pytest.mark.parametrize("value", (
    None,
    True,
    1,
    [],
    {},
    "",
    "2026-01-01",
    "2026-01-01T12:00:00",
    "2026-01-01 12:00:00+00:00",
    "2026-01-01T12:00:00+0060",
    "2026-01-01T12:00:00+00:60",
    "2026-01-01T12:00:00+24:00",
    "2026-01-01T12:00:00-00:00",
    "2026-02-30T12:00:00Z",
    "2026-01-01T25:00:00Z",
    "2026-01-01T12:00:60Z",
    "2026-01-01T12:00:00.1234567Z",
))
def test_invalid_timestamp_inputs(field, value):
    data = payload()
    data[field] = value

    rejected(normalize(data))


@pytest.mark.parametrize("value", (
    "2026-01-01T12:00:00Z",
    "2026-01-01T12:00:00+00:00",
    "2026-01-01T17:30:00+05:30",
    "2026-01-01T07:00:00-05:00",
    "2026-01-01T12:00:00.000000Z",
))
def test_timestamp_normalization(value):
    data = payload()

    data["observed_at"] = value
    data["received_at"] = value

    result = normalize(data)

    assert result.state is Normalization.NORMALIZED
    assert result.event.observed_at == NOW
    assert result.event.received_at == NOW
    assert result.event.observed_at.tzinfo is timezone.utc

    denied(result)


def test_receipt_before_observation_rejected():
    data = payload()

    data["received_at"] = (
        NOW-timedelta(seconds=1)
    ).isoformat()

    rejected(
        normalize(data),
        "INVALID_TELEMETRY_CONTRACT",
    )


@pytest.mark.parametrize("field,value", (
    ("source_id", "other-source"),
    ("stream_id", "other-stream"),
    ("zone_id", "L2-PRIMARY-Z02"),
    ("source_kind", SourceKind.SUPPLIED_RECORD.value),
))
def test_expected_source_mismatch(field, value):
    data = payload()
    data["source"][field] = value

    rejected(
        normalize(data),
        "SOURCE_IDENTITY_MISMATCH",
    )


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
def test_cross_formation_binding_rejected(formation, zone):
    origin = source(formation=formation)

    other = next(
        item for item in Formation
        if item is not formation
    )

    data = payload(event(source=origin))

    data["source"]["zone_id"] = (
        f"L2-{other.value}-Z{zone:02d}"
    )

    rejected(
        normalize(data, origin),
        "INVALID_TELEMETRY_CONTRACT",
    )


@pytest.mark.parametrize("field,value", (
    ("event_id", "different-event"),
    ("evidence_reference", "different-evidence"),
    ("category", Category.INTRUSION_ALERT.value),
    ("severity", Severity.CRITICAL.value),
))
def test_independent_event_reference_conflict(field, value):
    data = payload()
    data[field] = value

    result = ingest(data)

    assert result.state is State.CONFLICTING
    assert result.normalization.event is not None
    assert result.assessment is not None

    denied(result)


@pytest.mark.parametrize("value", (
    None,
    True,
    1,
    "",
    [],
    {},
    bytearray(b"{}"),
    memoryview(b"{}"),
))
def test_nonbytes_payload_rejected(value):
    result = normalize_telemetry(
        value,
        expected_source=source(),
    )

    rejected(result, "INVALID_PAYLOAD_TYPE")


@pytest.mark.parametrize("raw", (
    b"",
    b"\xff",
    b"\xc0\x80",
    b"\xef\xbb\xbf{}",
    b"{",
    b"[}",
    b"{]",
    b'{"x":1,}',
    b'{"x":"unterminated}',
    b"{}{}",
    b"[]",
    b"null",
    b"true",
    b"1",
    b'"text"',
))
def test_malformed_or_nonobject_payload(raw):
    rejected(normalize(raw))


@pytest.mark.parametrize("raw", (
    b'{"x":1,"x":2}',
    b'{"source":{"x":1,"x":2}}',
    b'{"source":{"tool_identity":{"x":1,"x":2}}}',
    b'{"x":1,"\\u0078":2}',
))
def test_duplicate_json_keys(raw):
    rejected(
        normalize(raw),
        "DUPLICATE_JSON_KEY",
    )


@pytest.mark.parametrize("depth", (
    33, 34, 64, 128, 512, 2000,
))
def test_excessive_structural_depth(depth):
    raw = b"["*depth+b"]"*depth

    rejected(
        normalize(raw),
        "JSON_DEPTH_EXCEEDED",
    )


@pytest.mark.parametrize("depth", (1, 31, 32))
def test_depth_boundary_is_not_depth_rejection(depth):
    raw = b"["*depth+b"]"*depth

    rejected(
        normalize(raw),
        "INVALID_OBJECT",
    )


@pytest.mark.parametrize("opening,closing", (
    (b"[", b"}"),
    (b"{", b"]"),
))
def test_mismatched_structural_delimiters(opening, closing):
    rejected(
        normalize(opening+closing),
        "INVALID_JSON",
    )


@pytest.mark.parametrize("value", (
    "["*100,
    "{"*100,
    "]"*100,
    "}"*100,
    '"['*50,
    '\\"{'*40,
))
def test_delimiters_inside_strings_not_structural(value):
    supplied = event(evidence_reference=value)

    result = normalize(payload(supplied))

    assert result.state is Normalization.NORMALIZED
    assert result.event == supplied

    denied(result)


def test_exact_payload_size_boundary():
    raw = encoded(payload())

    padded = raw+b" "*(MAX_TELEMETRY_PAYLOAD_BYTES-len(raw))

    assert len(padded) == MAX_TELEMETRY_PAYLOAD_BYTES

    result = normalize(padded)

    assert result.state is Normalization.NORMALIZED

    denied(result)


@pytest.mark.parametrize("extra", (1, 100, 4096))
def test_oversized_payload_rejected(extra):
    raw = b" "*(MAX_TELEMETRY_PAYLOAD_BYTES+extra)

    rejected(
        normalize(raw),
        "PAYLOAD_TOO_LARGE",
    )


def test_rejected_normalization_blocks_assessment():
    result = ingest(b"{")

    assert result.state is State.REJECTED
    assert result.normalization.event is None
    assert result.assessment is None

    denied(result)


def test_normalization_is_not_verification():
    supplied = event(
        verification_state=Verification.UNKNOWN,
    )

    result = normalize(payload(supplied))

    assert result.state is Normalization.NORMALIZED
    assert result.event == supplied

    denied(result)

    assessed = ingest(payload(supplied))

    assert assessed.state is State.INSUFFICIENT_EVIDENCE

    denied(assessed)


def test_normalization_result_is_immutable():
    result = normalize()

    with pytest.raises(FrozenInstanceError):
        result.event = None


def test_ingestion_result_is_immutable():
    result = ingest()

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


@pytest.mark.parametrize("invalid", (
    None, True, 1, {}, [], "source",
))
def test_invalid_expected_source(invalid):
    with pytest.raises(TypeError):
        normalize_telemetry(
            encoded(payload()),
            expected_source=invalid,
        )


@pytest.mark.parametrize("invalid", (
    None, True, 1, {}, [], "reference",
))
def test_invalid_expected_reference(invalid):
    with pytest.raises(TypeError):
        assess_telemetry_ingestion(
            encoded(payload()),
            reference=invalid,
            evaluated_at=NOW,
            maximum_age=timedelta(seconds=60),
        )


@pytest.mark.parametrize("age", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=2),
))
def test_invalid_freshness_policy_rejected(age):
    with pytest.raises(ValueError):
        ingest(maximum_age=age)


def test_naive_evaluation_timestamp_rejected():
    with pytest.raises(ValueError):
        ingest(evaluated_at=NOW.replace(tzinfo=None))


def test_json_key_order_does_not_change_normalization():
    data = payload()

    first = normalize(encoded(data))
    second = normalize(
        json.dumps(data, sort_keys=True).encode("utf-8")
    )

    assert first == second


def test_no_default_deny_override():
    from backend.app.core.layer2_zones import (
        DEFAULT_DENY_MATRIX,
        ReferenceDecision,
    )

    result = ingest()

    assert result.state is State.CURRENT_REFERENCE
    assert len(DEFAULT_DENY_MATRIX) == 144

    for entry in DEFAULT_DENY_MATRIX.values():
        assert getattr(entry, "decision", entry) is (
            ReferenceDecision.DENY
        )

    denied(result)


def test_contract_limits():
    assert MAX_TELEMETRY_PAYLOAD_BYTES == 32768
    assert MAX_TELEMETRY_JSON_DEPTH == 32
