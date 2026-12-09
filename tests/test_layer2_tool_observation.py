"""Offline tests for strict Layer 2 observation normalization."""

import json

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import Formation

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_tool_health import (
    ToolAvailability as Availability,
    ToolFunction,
    ToolHealthState as Health,
    ToolIdentity,
)

from backend.app.core.layer2_tool_capability import (
    CapabilityAssessmentState as CapabilityState,
    ToolCapability as Capability,
    ToolCapabilityRequirements,
    assess_tool_capability,
)

from backend.app.core.layer2_tool_observation import (
    MAX_OBSERVATION_BYTES,
    ObservationAdapterState as State,
    ObservationSourceBinding,
    ObservationSourceKind as SourceKind,
    ToolObservationBundle,
    normalize_tool_observation,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

REQUIRED = (
    Capability.DEFAULT_DENY,
    Capability.PACKET_FILTERING,
)


def identity(**changes):
    values = {
        "tool_id": "tool-001",
        "tool_name": "synthetic-filter",
        "formation": Formation.PRIMARY,
        "component_id": "L2-PRIMARY-ACTIVE",
        "function": ToolFunction.PACKET_FILTERING,
    }

    values.update(changes)

    return ToolIdentity(**values)


def source(**changes):
    values = {
        "source_id": "synthetic-source-001",
        "source_kind": SourceKind.SYNTHETIC_FIXTURE,
        "identity": identity(),
    }

    values.update(changes)

    return ObservationSourceBinding(**values)


def document(binding=None):
    if binding is None:
        binding = source()

    tool = binding.identity

    return {
        "schema_version": 1,
        "source_id": binding.source_id,
        "source_kind": binding.source_kind.value,
        "identity": {
            "tool_id": tool.tool_id,
            "tool_name": tool.tool_name,
            "formation": tool.formation.value,
            "component_id": tool.component_id,
            "function": tool.function.value,
        },
        "health": {
            "observation_id": "health-observation-001",
            "availability": Availability.AVAILABLE.value,
            "health": Health.HEALTHY.value,
            "version_reference": "version-001",
            "capability_reference": "capability-001",
            "evidence_reference": "health-evidence-001",
            "observed_at": NOW.isoformat(),
            "verification_state": Verification.VERIFIED.value,
            "observation_revision": 2,
            "execution_authorized": False,
        },
        "capability": {
            "observation_id": "capability-observation-001",
            "availability": Availability.AVAILABLE.value,
            "declared_capabilities": [
                value.value for value in REQUIRED
            ],
            "version_reference": "version-001",
            "capability_reference": "capability-001",
            "evidence_reference": "capability-evidence-001",
            "requirement_revision": 2,
            "observation_revision": 2,
            "observed_at": NOW.isoformat(),
            "verification_state": Verification.VERIFIED.value,
            "execution_authorized": False,
        },
        "execution_authorized": False,
    }


def normalize(data=None, binding=None):
    if data is None:
        data = document()

    if binding is None:
        binding = source()

    return normalize_tool_observation(
        json.dumps(data).encode("utf-8"),
        expected_source=binding,
    )


def denied(result):
    assert result.execution_authorized is False
    assert result.communication_authorized is False
    assert result.source_authenticated is False
    assert result.operational_readiness_verified is False
    assert result.live_health_verified is False
    assert result.live_capabilities_verified is False
    assert result.automatic_recovery_authorized is False


def rejected(result, reason=None):
    assert result.state is State.REJECTED
    assert result.bundle is None

    if reason is not None:
        assert result.reason_codes == (reason,)

    denied(result)


def assessed(result):
    assert result.state is State.NORMALIZED

    bundle = result.bundle

    return assess_tool_capability(
        bundle.capability_observation,
        requirements=ToolCapabilityRequirements(
            identity=bundle.source.identity,
            requirement_revision=2,
            required_capabilities=REQUIRED,
        ),
        health_observation=bundle.health_observation,
        expected_observation_revision=2,
        expected_health_revision=2,
        expected_version_reference="version-001",
        expected_capability_reference="capability-001",
        expected_capability_evidence_reference=
            "capability-evidence-001",
        expected_health_evidence_reference=
            "health-evidence-001",
        evaluated_at=NOW,
        maximum_age=timedelta(seconds=60),
    )


def test_complete_normalization():
    result = normalize()

    assert result.state is State.NORMALIZED
    assert type(result.bundle) is ToolObservationBundle

    bundle = result.bundle

    assert bundle.source == source()
    assert bundle.health_observation.identity == identity()
    assert bundle.capability_observation.identity == identity()
    assert bundle.health_observation.health is Health.HEALTHY
    assert bundle.capability_observation.declared_capabilities == REQUIRED

    assert bundle.execution_authorized is False
    assert bundle.communication_authorized is False
    assert bundle.source_authenticated is False
    assert bundle.live_health_verified is False
    assert bundle.live_capabilities_verified is False

    denied(result)


def test_normalized_observations_integrate_with_assessments():
    result = normalize()

    assessment = assessed(result)

    assert assessment.state is CapabilityState.CURRENT_REFERENCE
    assert assessment.requirements_satisfied is True
    assert assessment.effective_health is Health.HEALTHY

    assert assessment.execution_authorized is False
    assert assessment.operational_readiness_verified is False

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("function", tuple(ToolFunction))
@pytest.mark.parametrize("source_kind", tuple(SourceKind))
def test_all_source_formation_component_bindings(
    formation,
    role,
    function,
    source_kind,
):
    tool = identity(
        formation=formation,
        component_id=f"L2-{formation.value}-{role}",
        function=function,
    )

    binding = source(
        identity=tool,
        source_kind=source_kind,
    )

    result = normalize(
        document(binding),
        binding=binding,
    )

    assert result.state is State.NORMALIZED
    assert result.bundle.source == binding
    assert result.bundle.health_observation.identity == tool

    denied(result)


@pytest.mark.parametrize("value", (
    None, True, False, 1, 1.0, "1", [], {},
))
def test_nonbytes_payload_rejected(value):
    result = normalize_tool_observation(
        value,
        expected_source=source(),
    )

    rejected(result, "INVALID_PAYLOAD_TYPE")


@pytest.mark.parametrize("value", (
    bytearray(b"{}"),
    memoryview(b"{}"),
))
def test_mutable_or_view_payload_rejected(value):
    rejected(
        normalize_tool_observation(
            value,
            expected_source=source(),
        ),
        "INVALID_PAYLOAD_TYPE",
    )


def test_empty_payload_rejected():
    rejected(
        normalize_tool_observation(
            b"",
            expected_source=source(),
        ),
        "EMPTY_PAYLOAD",
    )


def test_oversized_payload_rejected():
    rejected(
        normalize_tool_observation(
            b" "*(MAX_OBSERVATION_BYTES+1),
            expected_source=source(),
        ),
        "PAYLOAD_SIZE_LIMIT_EXCEEDED",
    )


def test_exact_payload_size_boundary():
    payload = json.dumps(document()).encode("utf-8")

    payload += b" "*(MAX_OBSERVATION_BYTES-len(payload))

    assert len(payload) == MAX_OBSERVATION_BYTES

    result = normalize_tool_observation(
        payload,
        expected_source=source(),
    )

    assert result.state is State.NORMALIZED

    denied(result)


@pytest.mark.parametrize("payload", (
    b"\xff",
    b'"\xc0\xaf"',
    b'"\xed\xa0\x80"',
))
def test_invalid_utf8_rejected(payload):
    rejected(
        normalize_tool_observation(
            payload,
            expected_source=source(),
        ),
        "INVALID_UTF8",
    )


@pytest.mark.parametrize("payload", (
    b"{",
    b"}",
    b'{"a":}',
    b'{"a":1,}',
    b"{}{}",
    b"true false",
    b"\x00",
    b"not-json",
    b"["*2000+b"]"*2000,
))
def test_malformed_json_rejected(payload):
    rejected(
        normalize_tool_observation(
            payload,
            expected_source=source(),
        ),
        "INVALID_JSON",
    )


@pytest.mark.parametrize("value", (
    None, True, False, 1, "object", [], [1],
))
def test_invalid_root_object(value):
    result = normalize_tool_observation(
        json.dumps(value).encode("utf-8"),
        expected_source=source(),
    )

    rejected(result, "INVALID_OBJECT_TYPE")


@pytest.mark.parametrize("payload", (
    b'{"a":1,"a":2}',
    b'{"outer":{"a":1,"a":2}}',
    b'{"a":1,"\\u0061":2}',
    b'{"a":[{"b":1,"b":2}]}',
))
def test_duplicate_json_keys_rejected(payload):
    rejected(
        normalize_tool_observation(
            payload,
            expected_source=source(),
        ),
        "DUPLICATE_JSON_KEY",
    )


@pytest.mark.parametrize("constant", (
    b"NaN", b"Infinity", b"-Infinity",
))
def test_nonfinite_json_constants_rejected(constant):
    payload = b'{"value":'+constant+b"}"

    rejected(
        normalize_tool_observation(
            payload,
            expected_source=source(),
        ),
        "NONFINITE_JSON_CONSTANT",
    )


ROOT_FIELDS = tuple(document())

IDENTITY_FIELDS = tuple(document()["identity"])

HEALTH_FIELDS = tuple(document()["health"])

CAPABILITY_FIELDS = tuple(document()["capability"])

SCHEMAS = (
    ("root", ROOT_FIELDS),
    ("identity", IDENTITY_FIELDS),
    ("health", HEALTH_FIELDS),
    ("capability", CAPABILITY_FIELDS),
)

FIELD_CASES = tuple(
    (section, field)
    for section, fields in SCHEMAS
    for field in fields
)


@pytest.mark.parametrize("section,field", FIELD_CASES)
def test_every_missing_schema_field(section, field):
    data = document()

    target = data if section == "root" else data[section]

    del target[field]

    rejected(
        normalize(data),
        "INVALID_OBJECT_FIELDS",
    )


@pytest.mark.parametrize("section", (
    "root", "identity", "health", "capability",
))
@pytest.mark.parametrize("field", (
    "unexpected",
    "command",
    "arguments",
    "executable_path",
    "communication_authorized",
    "source_authenticated",
    "automatic_recovery_authorized",
))
def test_unknown_schema_fields_rejected(section, field):
    data = document()

    target = data if section == "root" else data[section]

    target[field] = False

    rejected(
        normalize(data),
        "INVALID_OBJECT_FIELDS",
    )


@pytest.mark.parametrize("section", (
    "identity", "health", "capability",
))
@pytest.mark.parametrize("value", (
    None, True, False, 1, "object", [], [1],
))
def test_invalid_nested_object(section, value):
    data = document()
    data[section] = value

    rejected(
        normalize(data),
        "INVALID_OBJECT_TYPE",
    )


@pytest.mark.parametrize("value", (
    0, -1, 2, True, False, 1.0, "1", None, [], {},
))
def test_unsupported_schema_version(value):
    data = document()
    data["schema_version"] = value

    rejected(
        normalize(data),
        "UNSUPPORTED_SCHEMA_VERSION",
    )


@pytest.mark.parametrize("section", (
    "root", "health", "capability",
))
@pytest.mark.parametrize("value", (
    True, None, 0, 1, "False", [], {},
))
def test_execution_authority_injection(section, value):
    data = document()

    target = data if section == "root" else data[section]

    target["execution_authorized"] = value

    rejected(
        normalize(data),
        "EXECUTION_AUTHORITY_PROHIBITED",
    )


def test_source_reference_mismatch():
    data = document()
    data["source_id"] = "different-source"

    rejected(
        normalize(data),
        "SOURCE_ID_MISMATCH",
    )


def test_source_kind_mismatch():
    data = document()
    data["source_kind"] = SourceKind.SUPPLIED_REPORT.value

    rejected(
        normalize(data),
        "SOURCE_KIND_MISMATCH",
    )


@pytest.mark.parametrize("field,value", (
    ("tool_id", "different-tool"),
    ("tool_name", "different-name"),
    ("component_id", "L2-PRIMARY-STANDBY"),
    ("function", "NETWORK_MONITORING"),
))
def test_source_tool_identity_mismatch(field, value):
    data = document()
    data["identity"][field] = value

    rejected(
        normalize(data),
        "SOURCE_TOOL_IDENTITY_MISMATCH",
    )


def test_cross_formation_source_mismatch():
    data = document()

    data["identity"]["formation"] = "SECONDARY"
    data["identity"]["component_id"] = "L2-SECONDARY-ACTIVE"

    rejected(
        normalize(data),
        "SOURCE_TOOL_IDENTITY_MISMATCH",
    )


def test_invalid_component_formation_association():
    data = document()

    data["identity"]["component_id"] = "L2-SECONDARY-ACTIVE"

    rejected(
        normalize(data),
        "INVALID_OBSERVATION_FIELD",
    )


INVALID_REFERENCES = (
    "",
    " ",
    "two words",
    "leading ",
    "trailing ",
    "line\nbreak",
    "\x00",
    "é",
    "a"*257,
    None,
    True,
    1,
    [],
    {},
)


REFERENCE_CASES = (
    ("root", "source_id"),
    ("identity", "tool_id"),
    ("identity", "tool_name"),
    ("identity", "component_id"),
    ("health", "observation_id"),
    ("health", "version_reference"),
    ("health", "capability_reference"),
    ("health", "evidence_reference"),
    ("capability", "observation_id"),
    ("capability", "version_reference"),
    ("capability", "capability_reference"),
    ("capability", "evidence_reference"),
)


@pytest.mark.parametrize("section,field", REFERENCE_CASES)
@pytest.mark.parametrize("value", INVALID_REFERENCES)
def test_invalid_reference_fields(section, field, value):
    data = document()

    target = data if section == "root" else data[section]

    target[field] = value

    rejected(
        normalize(data),
        "INVALID_OBSERVATION_FIELD",
    )


@pytest.mark.parametrize("value", INVALID_REFERENCES)
def test_invalid_source_binding_reference(value):
    with pytest.raises((TypeError, ValueError)):
        source(source_id=value)


@pytest.mark.parametrize("field,value", (
    ("source_kind", "SYNTHETIC_FIXTURE"),
    ("source_kind", None),
    ("identity", {}),
    ("identity", None),
))
def test_invalid_source_binding_types(field, value):
    with pytest.raises(TypeError):
        source(**{field: value})


@pytest.mark.parametrize("value", (
    None, {}, [], "source", True, 1,
))
def test_invalid_expected_source_object(value):
    with pytest.raises(TypeError):
        normalize_tool_observation(
            b"{}",
            expected_source=value,
        )


ENUM_FIELDS = (
    ("root", "source_kind"),
    ("identity", "formation"),
    ("identity", "function"),
    ("health", "availability"),
    ("health", "health"),
    ("health", "verification_state"),
    ("capability", "availability"),
    ("capability", "verification_state"),
)


@pytest.mark.parametrize("section,field", ENUM_FIELDS)
@pytest.mark.parametrize("value", (
    None, True, 1, [], {}, "", "INVALID_ENUM",
))
def test_invalid_enum_fields(section, field, value):
    data = document()

    target = data if section == "root" else data[section]

    target[field] = value

    rejected(
        normalize(data),
        "INVALID_OBSERVATION_FIELD",
    )


@pytest.mark.parametrize("section,field", (
    ("health", "observation_revision"),
    ("capability", "observation_revision"),
    ("capability", "requirement_revision"),
))
@pytest.mark.parametrize("value", (
    0, -1, True, False, 1.0, "2", None, 2**63, [], {},
))
def test_invalid_revision_fields(section, field, value):
    data = document()
    data[section][field] = value

    rejected(
        normalize(data),
        "INVALID_OBSERVATION_FIELD",
    )


@pytest.mark.parametrize("value", (1, 2**63-1))
def test_valid_revision_boundaries(value):
    data = document()

    data["health"]["observation_revision"] = value
    data["capability"]["observation_revision"] = value
    data["capability"]["requirement_revision"] = value

    result = normalize(data)

    assert result.state is State.NORMALIZED

    assert result.bundle.health_observation.observation_revision == value

    denied(result)


@pytest.mark.parametrize("section", ("health", "capability"))
@pytest.mark.parametrize("value", (
    None,
    True,
    1,
    [],
    {},
    "",
    "2026-01-01",
    "2026-01-01T12:00:00",
    "invalid-timestamp",
    "2026-02-30T12:00:00+00:00",
    "x"*65,
))
def test_invalid_timestamp_fields(section, value):
    data = document()
    data[section]["observed_at"] = value

    rejected(
        normalize(data),
        "INVALID_OBSERVATION_FIELD",
    )


@pytest.mark.parametrize("value", (
    "2026-01-01T12:00:00Z",
    "2026-01-01T12:00:00+00:00",
    "2026-01-01T17:30:00+05:30",
    "2026-01-01T07:00:00-05:00",
))
def test_timestamp_normalization(value):
    data = document()

    data["health"]["observed_at"] = value
    data["capability"]["observed_at"] = value

    result = normalize(data)

    assert result.state is State.NORMALIZED

    assert result.bundle.health_observation.observed_at == NOW

    assert (
        result.bundle.capability_observation.observed_at.tzinfo
        is timezone.utc
    )

    denied(result)


@pytest.mark.parametrize("value", (
    None, True, 1, {}, "DEFAULT_DENY",
))
def test_invalid_capability_collection(value):
    data = document()
    data["capability"]["declared_capabilities"] = value

    rejected(
        normalize(data),
        "INVALID_CAPABILITY_COLLECTION",
    )


def test_capability_collection_limit():
    data = document()

    data["capability"]["declared_capabilities"] = [
        "DEFAULT_DENY"
    ]*65

    rejected(
        normalize(data),
        "CAPABILITY_COLLECTION_LIMIT_EXCEEDED",
    )


@pytest.mark.parametrize("value", (
    None, True, 1, [], {}, "", "INVALID_CAPABILITY",
))
def test_invalid_capability_entries(value):
    data = document()

    data["capability"]["declared_capabilities"] = [value]

    rejected(
        normalize(data),
        "INVALID_OBSERVATION_FIELD",
    )


@pytest.mark.parametrize("capability", tuple(Capability))
def test_duplicate_capability_rejected(capability):
    data = document()

    data["capability"]["declared_capabilities"] = [
        capability.value,
        capability.value,
    ]

    rejected(
        normalize(data),
        "DUPLICATE_CAPABILITY",
    )


@pytest.mark.parametrize("capability", tuple(Capability))
def test_each_capability_normalized(capability):
    data = document()

    data["capability"]["declared_capabilities"] = [
        capability.value,
    ]

    result = normalize(data)

    assert result.state is State.NORMALIZED

    assert (
        result.bundle.capability_observation.declared_capabilities
        == (capability,)
    )

    denied(result)


def test_capability_order_is_canonical():
    first = document()
    second = document()

    second["capability"]["declared_capabilities"].reverse()

    assert normalize(first) == normalize(second)


def test_duplicate_observation_identity_rejected():
    data = document()

    data["capability"]["observation_id"] = (
        data["health"]["observation_id"]
    )

    rejected(
        normalize(data),
        "DUPLICATE_OBSERVATION_IDENTITY",
    )


@pytest.mark.parametrize(
    "health_state,capability_state",
    tuple(product(Verification, repeat=2)),
)
def test_verification_states_preserved(
    health_state,
    capability_state,
):
    data = document()

    data["health"]["verification_state"] = health_state.value

    data["capability"]["verification_state"] = (
        capability_state.value
    )

    result = normalize(data)

    assert result.state is State.NORMALIZED

    assert (
        result.bundle.health_observation.verification_state
        is health_state
    )

    assert (
        result.bundle.capability_observation.verification_state
        is capability_state
    )

    assessment = assessed(result)

    states = (health_state, capability_state)

    if Verification.REJECTED in states:
        expected = CapabilityState.REJECTED

    elif Verification.CONFLICTING in states:
        expected = CapabilityState.CONFLICTING

    elif Verification.STALE in states:
        expected = CapabilityState.STALE

    elif states == (
        Verification.VERIFIED,
        Verification.VERIFIED,
    ):
        expected = CapabilityState.CURRENT_REFERENCE

    else:
        expected = CapabilityState.INSUFFICIENT_EVIDENCE

    assert assessment.state is expected

    denied(result)


@pytest.mark.parametrize(
    "availability,health",
    tuple(product(Availability, Health)),
)
def test_normalization_preserves_health_conflicts(
    availability,
    health,
):
    data = document()

    data["health"]["availability"] = availability.value
    data["health"]["health"] = health.value
    data["capability"]["availability"] = availability.value

    if availability is Availability.UNAVAILABLE:
        data["capability"]["declared_capabilities"] = []

    result = normalize(data)

    assert result.state is State.NORMALIZED

    assert result.bundle.health_observation.availability is availability
    assert result.bundle.health_observation.health is health

    assessment = assessed(result)

    compatible = {
        Availability.UNKNOWN: {Health.UNKNOWN},
        Availability.AVAILABLE: {
            Health.UNKNOWN,
            Health.HEALTHY,
            Health.DEGRADED,
        },
        Availability.UNAVAILABLE: {
            Health.UNKNOWN,
            Health.UNAVAILABLE,
        },
    }

    if health not in compatible[availability]:
        expected = CapabilityState.CONFLICTING

    elif health is Health.UNKNOWN:
        expected = CapabilityState.INSUFFICIENT_EVIDENCE

    elif availability is Availability.UNAVAILABLE:
        expected = CapabilityState.TOOL_UNAVAILABLE

    else:
        expected = CapabilityState.CURRENT_REFERENCE

    assert assessment.state is expected

    denied(result)


@pytest.mark.parametrize("section", ("health", "capability"))
@pytest.mark.parametrize("seconds", (61, 120, 86400))
def test_stale_observations_not_upgraded(section, seconds):
    data = document()

    data[section]["observed_at"] = (
        NOW-timedelta(seconds=seconds)
    ).isoformat()

    result = normalize(data)

    assert result.state is State.NORMALIZED
    assert assessed(result).state is CapabilityState.STALE

    denied(result)


@pytest.mark.parametrize("section", ("health", "capability"))
@pytest.mark.parametrize("seconds", (1, 60))
def test_future_observations_not_upgraded(section, seconds):
    data = document()

    data[section]["observed_at"] = (
        NOW+timedelta(seconds=seconds)
    ).isoformat()

    result = normalize(data)

    assert result.state is State.NORMALIZED
    assert assessed(result).state is CapabilityState.REJECTED

    denied(result)


def test_missing_capabilities_preserved():
    data = document()
    data["capability"]["declared_capabilities"] = []

    result = normalize(data)

    assert result.state is State.NORMALIZED

    assert (
        assessed(result).state
        is CapabilityState.MISSING_REQUIRED_CAPABILITIES
    )

    denied(result)


def test_degraded_health_preserved():
    data = document()
    data["health"]["health"] = "DEGRADED"

    result = normalize(data)

    assert result.state is State.NORMALIZED

    assert assessed(result).effective_health is Health.DEGRADED

    denied(result)


def test_availability_disagreement_preserved():
    data = document()

    data["capability"]["availability"] = "UNAVAILABLE"
    data["capability"]["declared_capabilities"] = []

    result = normalize(data)

    assert result.state is State.NORMALIZED
    assert assessed(result).state is CapabilityState.CONFLICTING

    denied(result)


def test_reference_conflict_preserved():
    data = document()

    data["capability"]["version_reference"] = "different-version"

    result = normalize(data)

    assert result.state is State.NORMALIZED
    assert assessed(result).state is CapabilityState.CONFLICTING

    denied(result)


def test_source_binding_immutable():
    binding = source()

    with pytest.raises(FrozenInstanceError):
        binding.source_id = "modified-source"


def test_bundle_immutable():
    bundle = normalize().bundle

    with pytest.raises(FrozenInstanceError):
        bundle.source = source(source_id="modified-source")


def test_result_immutable():
    result = normalize()

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


def test_rejected_result_cannot_contain_bundle():
    result = normalize()

    with pytest.raises(ValueError):
        replace(result, state=State.REJECTED)


def test_normalized_result_requires_bundle():
    result = normalize()

    with pytest.raises(ValueError):
        replace(result, bundle=None)


def test_bundle_rejects_different_source_identity():
    bundle = normalize().bundle

    other = source(
        identity=identity(tool_id="different-tool"),
    )

    with pytest.raises(ValueError):
        replace(bundle, source=other)


def test_bundle_rejects_duplicate_observation_identity():
    bundle = normalize().bundle

    capability = replace(
        bundle.capability_observation,
        observation_id=bundle.health_observation.observation_id,
    )

    with pytest.raises(ValueError):
        replace(bundle, capability_observation=capability)


def test_normalization_does_not_authenticate_source():
    result = normalize()

    assert result.state is State.NORMALIZED
    assert assessed(result).requirements_satisfied is True

    denied(result)



# Deterministic structural depth regression.
# All original regression tests above remain unchanged.

from backend.app.core.layer2_tool_observation import (
    MAX_JSON_DEPTH,
)


@pytest.mark.parametrize("depth", (1, 16, 31, 32))
def test_bounded_array_depth_reaches_schema_validation(depth):
    payload = b"["*depth+b"]"*depth

    result = normalize_tool_observation(
        payload,
        expected_source=source(),
    )

    rejected(result, "INVALID_OBJECT_TYPE")


@pytest.mark.parametrize("depth", (33, 64, 128, 1000, 2000))
def test_excessive_array_depth_rejected_deterministically(depth):
    payload = b"["*depth+b"]"*depth

    result = normalize_tool_observation(
        payload,
        expected_source=source(),
    )

    rejected(result, "INVALID_JSON")


@pytest.mark.parametrize("depth", (1, 16, 31, 32))
def test_bounded_object_depth_reaches_schema_validation(depth):
    payload = b'{"x":' * depth + b"0" + b"}"*depth

    result = normalize_tool_observation(
        payload,
        expected_source=source(),
    )

    rejected(result, "INVALID_OBJECT_FIELDS")


@pytest.mark.parametrize("depth", (33, 64, 128, 1000))
def test_excessive_object_depth_rejected_deterministically(depth):
    payload = b'{"x":' * depth + b"0" + b"}"*depth

    result = normalize_tool_observation(
        payload,
        expected_source=source(),
    )

    rejected(result, "INVALID_JSON")


@pytest.mark.parametrize("depth", (15, 16))
def test_bounded_mixed_container_depth(depth):
    payload = b'{"x":['*depth+b"0"+b"]}"*depth

    result = normalize_tool_observation(
        payload,
        expected_source=source(),
    )

    rejected(result, "INVALID_OBJECT_FIELDS")


@pytest.mark.parametrize("depth", (17, 32, 64))
def test_excessive_mixed_container_depth(depth):
    payload = b'{"x":['*depth+b"0"+b"]}"*depth

    result = normalize_tool_observation(
        payload,
        expected_source=source(),
    )

    rejected(result, "INVALID_JSON")


@pytest.mark.parametrize("value", (
    "["*100,
    "{"*100,
    "]"*100,
    "}"*100,
    "{"*80+"}"*80,
    "["*80+"]"*80,
    '"'+"["*100,
    "\\"+"{"*100,
    "\\"+'"'+"["*100,
))
def test_structural_characters_inside_strings_not_counted(value):
    data = document()

    data["health"]["evidence_reference"] = value

    result = normalize(data)

    assert result.state is State.NORMALIZED
    assert result.bundle.health_observation.evidence_reference == value

    denied(result)


@pytest.mark.parametrize("payload", (
    b"{]",
    b"[}",
    b'{"x":[}',
    b'{"x":[0}',
    b'{"x":{]',
    b'{"x":[0]',
))
def test_mismatched_or_unclosed_structural_delimiters(payload):
    result = normalize_tool_observation(
        payload,
        expected_source=source(),
    )

    rejected(result, "INVALID_JSON")


def test_depth_limit_is_explicit_and_bounded():
    assert MAX_JSON_DEPTH == 32


def test_depth_rejection_does_not_create_observation_bundle():
    result = normalize_tool_observation(
        b"["*33+b"]"*33,
        expected_source=source(),
    )

    rejected(result, "INVALID_JSON")
