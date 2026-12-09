"""Synthetic, offline Layer 2 tool health contract tests."""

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
    ToolHealthAssessmentState as State,
    ToolHealthObservation,
    ToolHealthState as Health,
    ToolIdentity,
    assess_tool_health,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)


def identity(**changes):
    values = {
        "tool_id": "tool-001",
        "tool_name": "synthetic-security-tool",
        "formation": Formation.PRIMARY,
        "component_id": "L2-PRIMARY-ACTIVE",
        "function": ToolFunction.PACKET_FILTERING,
    }

    values.update(changes)
    return ToolIdentity(**values)


def observation(**changes):
    values = {
        "observation_id": "health-observation-001",
        "identity": identity(),
        "availability": Availability.AVAILABLE,
        "health": Health.HEALTHY,
        "version_reference": "version-reference-001",
        "capability_reference": "capability-reference-001",
        "evidence_reference": "evidence-reference-001",
        "observed_at": NOW,
        "verification_state": Verification.VERIFIED,
        "observation_revision": 2,
        "execution_authorized": False,
    }

    values.update(changes)
    return ToolHealthObservation(**values)


def assess(record=None, **changes):
    if record is None:
        record = observation()

    values = {
        "expected_identity": identity(),
        "expected_revision": 2,
        "expected_version_reference": "version-reference-001",
        "expected_capability_reference": "capability-reference-001",
        "expected_evidence_reference": "evidence-reference-001",
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    values.update(changes)

    return assess_tool_health(record, **values)


def denied(result):
    assert result.communication_authorized is False
    assert result.execution_authorized is False
    assert result.live_health_verified is False
    assert result.automatic_recovery_authorized is False


def test_consistent_healthy_reference():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert result.effective_health is Health.HEALTHY

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("function", tuple(ToolFunction))
def test_all_formation_component_function_bindings(
    formation,
    role,
    function,
):
    tool = identity(
        formation=formation,
        component_id=f"L2-{formation.value}-{role}",
        function=function,
    )

    result = assess(
        observation(identity=tool),
        expected_identity=tool,
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize(
    "formation,component",
    (
        (Formation.PRIMARY, "L2-SECONDARY-ACTIVE"),
        (Formation.PRIMARY, "L2-SECONDARY-STANDBY"),
        (Formation.SECONDARY, "L2-PRIMARY-ACTIVE"),
        (Formation.SECONDARY, "L2-PRIMARY-STANDBY"),
        (Formation.PRIMARY, "L1-PRIMARY-ACTIVE"),
        (Formation.SECONDARY, "L3-SECONDARY-ACTIVE"),
        (Formation.PRIMARY, "UNKNOWN"),
    ),
)
def test_invalid_component_binding(formation, component):
    with pytest.raises((TypeError, ValueError)):
        identity(
            formation=formation,
            component_id=component,
        )


INVALID_IDENTITIES = (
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


@pytest.mark.parametrize("field", ("tool_id", "tool_name"))
@pytest.mark.parametrize("value", INVALID_IDENTITIES)
def test_invalid_tool_identity(field, value):
    with pytest.raises((TypeError, ValueError)):
        identity(**{field: value})


@pytest.mark.parametrize(
    "field",
    (
        "observation_id",
        "version_reference",
        "capability_reference",
        "evidence_reference",
    ),
)
@pytest.mark.parametrize("value", INVALID_IDENTITIES)
def test_invalid_observation_reference(field, value):
    with pytest.raises((TypeError, ValueError)):
        observation(**{field: value})


@pytest.mark.parametrize(
    "field,value",
    (
        ("formation", "PRIMARY"),
        ("formation", None),
        ("formation", True),
        ("function", "PACKET_FILTERING"),
        ("function", None),
        ("function", True),
    ),
)
def test_invalid_identity_enum(field, value):
    with pytest.raises(TypeError):
        identity(**{field: value})


@pytest.mark.parametrize(
    "field,value",
    (
        ("availability", "AVAILABLE"),
        ("availability", None),
        ("health", "HEALTHY"),
        ("health", True),
        ("verification_state", "VERIFIED"),
        ("verification_state", None),
        ("identity", {}),
        ("identity", None),
    ),
)
def test_invalid_observation_enum_or_identity(field, value):
    with pytest.raises(TypeError):
        observation(**{field: value})


@pytest.mark.parametrize(
    "value",
    (0, -1, True, False, 1.0, "2", None, 2**63, [], {}),
)
def test_invalid_observation_revision(value):
    with pytest.raises((TypeError, ValueError)):
        observation(observation_revision=value)


@pytest.mark.parametrize(
    "value",
    (0, -1, True, False, 1.0, "2", None, 2**63, [], {}),
)
def test_invalid_expected_revision(value):
    with pytest.raises((TypeError, ValueError)):
        assess(expected_revision=value)


@pytest.mark.parametrize(
    "value",
    (1, 2**63-1),
)
def test_valid_revision_boundaries(value):
    result = assess(
        observation(observation_revision=value),
        expected_revision=value,
    )

    assert result.state is State.CURRENT_REFERENCE
    denied(result)


@pytest.mark.parametrize(
    "value",
    (True, None, 0, 1, "False", [], {}),
)
def test_execution_authority_cannot_be_injected(value):
    with pytest.raises(ValueError):
        observation(execution_authorized=value)


def test_identity_is_immutable():
    record = identity()

    with pytest.raises(FrozenInstanceError):
        record.tool_id = "changed"


def test_observation_is_immutable():
    record = observation()

    with pytest.raises(FrozenInstanceError):
        record.health = Health.UNAVAILABLE


def test_assessment_is_immutable():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


def test_dataclass_replacement_cannot_authorize_execution():
    with pytest.raises(ValueError):
        replace(
            observation(),
            execution_authorized=True,
        )


@pytest.mark.parametrize(
    "field,value",
    (
        ("tool_id", "different-tool"),
        ("tool_name", "different-tool-name"),
        ("component_id", "L2-PRIMARY-STANDBY"),
        ("function", ToolFunction.INTRUSION_DETECTION),
    ),
)
def test_expected_identity_conflict(field, value):
    result = assess(
        observation(identity=identity(**{field: value})),
    )

    assert result.state is State.CONFLICTING
    assert result.effective_health is Health.UNKNOWN
    assert "TOOL_IDENTITY_MISMATCH" in result.reason_codes

    denied(result)


def test_cross_formation_reference_conflict():
    other = identity(
        formation=Formation.SECONDARY,
        component_id="L2-SECONDARY-ACTIVE",
    )

    result = assess(
        observation(identity=other),
    )

    assert result.state is State.CONFLICTING
    assert result.effective_health is Health.UNKNOWN

    denied(result)


@pytest.mark.parametrize(
    "field,reason",
    (
        (
            "version_reference",
            "VERSION_REFERENCE_MISMATCH",
        ),
        (
            "capability_reference",
            "CAPABILITY_REFERENCE_MISMATCH",
        ),
        (
            "evidence_reference",
            "EVIDENCE_REFERENCE_MISMATCH",
        ),
    ),
)
def test_reference_conflicts(field, reason):
    result = assess(
        observation(**{field: "different-reference"}),
    )

    assert result.state is State.CONFLICTING
    assert result.effective_health is Health.UNKNOWN
    assert reason in result.reason_codes

    denied(result)


@pytest.mark.parametrize(
    "field",
    (
        "expected_version_reference",
        "expected_capability_reference",
        "expected_evidence_reference",
    ),
)
@pytest.mark.parametrize("value", INVALID_IDENTITIES)
def test_invalid_expected_reference(field, value):
    with pytest.raises((TypeError, ValueError)):
        assess(**{field: value})


@pytest.mark.parametrize(
    "availability,health",
    tuple(product(Availability, Health)),
)
def test_complete_availability_health_matrix(
    availability,
    health,
):
    result = assess(
        observation(
            availability=availability,
            health=health,
        ),
    )

    compatible = {
        Availability.UNKNOWN: {
            Health.UNKNOWN,
        },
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
        assert result.state is State.CONFLICTING
        assert result.effective_health is Health.UNKNOWN

    elif health == Health.UNKNOWN:
        assert result.state is State.INSUFFICIENT_EVIDENCE
        assert result.effective_health is Health.UNKNOWN

    else:
        assert result.state is State.CURRENT_REFERENCE
        assert result.effective_health is health

    denied(result)


@pytest.mark.parametrize(
    "verification,availability,health",
    tuple(product(Verification, Availability, Health)),
)
def test_complete_verification_availability_health_matrix(
    verification,
    availability,
    health,
):
    result = assess(
        observation(
            verification_state=verification,
            availability=availability,
            health=health,
        ),
    )

    compatible = {
        Availability.UNKNOWN: {
            Health.UNKNOWN,
        },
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

    if verification == Verification.REJECTED:
        expected = State.REJECTED

    elif (
        verification == Verification.CONFLICTING
        or health not in compatible[availability]
    ):
        expected = State.CONFLICTING

    elif verification == Verification.STALE:
        expected = State.STALE

    elif (
        verification != Verification.VERIFIED
        or health == Health.UNKNOWN
    ):
        expected = State.INSUFFICIENT_EVIDENCE

    else:
        expected = State.CURRENT_REFERENCE

    assert result.state is expected

    if expected != State.CURRENT_REFERENCE:
        assert result.effective_health is Health.UNKNOWN

    else:
        assert result.effective_health is health

    denied(result)


@pytest.mark.parametrize(
    "revision,expected",
    (
        (1, State.STALE),
        (2, State.CURRENT_REFERENCE),
        (3, State.CONFLICTING),
    ),
)
def test_revision_assessment(revision, expected):
    result = assess(
        observation(observation_revision=revision),
    )

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize("seconds", (0, 1, 59, 60))
def test_current_evidence_age_boundary(seconds):
    result = assess(
        observation(
            observed_at=NOW-timedelta(seconds=seconds),
        ),
    )

    assert result.state is State.CURRENT_REFERENCE
    denied(result)


@pytest.mark.parametrize("seconds", (61, 120, 86400))
def test_stale_health_observation(seconds):
    result = assess(
        observation(
            observed_at=NOW-timedelta(seconds=seconds),
        ),
    )

    assert result.state is State.STALE
    assert result.effective_health is Health.UNKNOWN

    denied(result)


@pytest.mark.parametrize("seconds", (1, 60, 86400))
def test_future_health_observation(seconds):
    result = assess(
        observation(
            observed_at=NOW+timedelta(seconds=seconds),
        ),
    )

    assert result.state is State.REJECTED
    assert result.effective_health is Health.UNKNOWN

    denied(result)


@pytest.mark.parametrize(
    "value",
    (
        None,
        "2026-01-01",
        1,
        NOW.replace(tzinfo=None),
    ),
)
def test_invalid_observation_timestamp(value):
    with pytest.raises((TypeError, ValueError)):
        observation(observed_at=value)


@pytest.mark.parametrize(
    "value",
    (
        None,
        "2026-01-01",
        1,
        NOW.replace(tzinfo=None),
    ),
)
def test_invalid_evaluation_timestamp(value):
    with pytest.raises((TypeError, ValueError)):
        assess(evaluated_at=value)


def test_timezone_normalization():
    local = timezone(timedelta(hours=5, minutes=30))

    record = observation(
        observed_at=NOW.astimezone(local),
    )

    assert record.observed_at == NOW
    assert record.observed_at.tzinfo is timezone.utc

    result = assess(record)

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize(
    "maximum_age",
    (
        timedelta(0),
        timedelta(seconds=-1),
        timedelta(days=2),
        None,
        True,
        60,
        "60",
    ),
)
def test_invalid_maximum_age(maximum_age):
    with pytest.raises((TypeError, ValueError)):
        assess(maximum_age=maximum_age)


def test_maximum_age_boundary():
    result = assess(
        observation(
            observed_at=NOW-timedelta(days=1),
        ),
        maximum_age=timedelta(days=1),
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


def test_rejection_precedes_conflict():
    result = assess(
        observation(
            verification_state=Verification.REJECTED,
            version_reference="different-version",
            availability=Availability.UNAVAILABLE,
            health=Health.HEALTHY,
        ),
    )

    assert result.state is State.REJECTED
    assert result.effective_health is Health.UNKNOWN

    denied(result)


def test_future_timestamp_precedes_conflict():
    result = assess(
        observation(
            observed_at=NOW+timedelta(seconds=1),
            version_reference="different-version",
        ),
    )

    assert result.state is State.REJECTED

    denied(result)


def test_conflict_precedes_staleness():
    result = assess(
        observation(
            observation_revision=1,
            capability_reference="different-capability",
        ),
    )

    assert result.state is State.CONFLICTING

    denied(result)


def test_staleness_precedes_unverified_evidence():
    result = assess(
        observation(
            verification_state=Verification.UNVERIFIED,
            observation_revision=1,
        ),
    )

    assert result.state is State.STALE

    denied(result)


def test_multiple_conflicts_preserved():
    result = assess(
        observation(
            version_reference="different-version",
            capability_reference="different-capability",
            evidence_reference="different-evidence",
            observation_revision=3,
            availability=Availability.UNAVAILABLE,
            health=Health.HEALTHY,
        ),
    )

    assert result.state is State.CONFLICTING

    assert result.reason_codes == (
        "VERSION_REFERENCE_MISMATCH",
        "CAPABILITY_REFERENCE_MISMATCH",
        "EVIDENCE_REFERENCE_MISMATCH",
        "UNEXPECTED_FUTURE_HEALTH_REVISION",
        "AVAILABILITY_HEALTH_CONFLICT",
    )

    denied(result)


def test_multiple_stale_reasons_preserved():
    result = assess(
        observation(
            observation_revision=1,
            observed_at=NOW-timedelta(seconds=61),
            verification_state=Verification.STALE,
        ),
    )

    assert result.state is State.STALE

    assert result.reason_codes == (
        "STALE_HEALTH_REVISION",
        "STALE_HEALTH_OBSERVATION",
        "DECLARED_STALE_HEALTH_EVIDENCE",
    )

    denied(result)


def test_availability_alone_does_not_establish_health():
    result = assess(
        observation(
            availability=Availability.AVAILABLE,
            health=Health.UNKNOWN,
        ),
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.effective_health is Health.UNKNOWN

    denied(result)


def test_consistent_degraded_tool_reference():
    result = assess(
        observation(health=Health.DEGRADED),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.effective_health is Health.DEGRADED

    denied(result)


def test_consistent_unavailable_tool_reference():
    result = assess(
        observation(
            availability=Availability.UNAVAILABLE,
            health=Health.UNAVAILABLE,
        ),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.effective_health is Health.UNAVAILABLE

    denied(result)


@pytest.mark.parametrize(
    "value",
    (None, True, {}, [], "tool-identity"),
)
def test_invalid_expected_identity_object(value):
    with pytest.raises(TypeError):
        assess(expected_identity=value)


@pytest.mark.parametrize(
    "value",
    (None, True, {}, [], "health-observation"),
)
def test_invalid_observation_object(value):
    with pytest.raises(TypeError):
        assess_tool_health(
            value,
            expected_identity=identity(),
            expected_revision=2,
            expected_version_reference="version-reference-001",
            expected_capability_reference="capability-reference-001",
            expected_evidence_reference="evidence-reference-001",
            evaluated_at=NOW,
            maximum_age=timedelta(seconds=60),
        )


def test_current_reference_is_not_live_health_verification():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert result.effective_health is Health.HEALTHY
    assert result.reason_codes == (
        "SUPPLIED_HEALTH_REFERENCES_CONSISTENT",
    )

    denied(result)
