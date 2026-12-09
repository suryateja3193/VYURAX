"""Synthetic Layer 2 capability and availability tests."""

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
    ToolHealthObservation,
    ToolHealthState as Health,
    ToolIdentity,
)

from backend.app.core.layer2_tool_capability import (
    CapabilityAssessmentState as State,
    MAX_CAPABILITIES,
    ToolCapability as Capability,
    ToolCapabilityObservation,
    ToolCapabilityRequirements,
    assess_tool_capability,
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


def requirements(**changes):
    values = {
        "identity": identity(),
        "requirement_revision": 2,
        "required_capabilities": REQUIRED,
    }

    values.update(changes)

    return ToolCapabilityRequirements(**values)


def observation(**changes):
    values = {
        "observation_id": "capability-observation-001",
        "identity": identity(),
        "availability": Availability.AVAILABLE,
        "declared_capabilities": REQUIRED,
        "version_reference": "version-001",
        "capability_reference": "capability-001",
        "evidence_reference": "capability-evidence-001",
        "requirement_revision": 2,
        "observation_revision": 2,
        "observed_at": NOW,
        "verification_state": Verification.VERIFIED,
    }

    values.update(changes)

    return ToolCapabilityObservation(**values)


def health(**changes):
    values = {
        "observation_id": "health-observation-001",
        "identity": identity(),
        "availability": Availability.AVAILABLE,
        "health": Health.HEALTHY,
        "version_reference": "version-001",
        "capability_reference": "capability-001",
        "evidence_reference": "health-evidence-001",
        "observed_at": NOW,
        "verification_state": Verification.VERIFIED,
        "observation_revision": 2,
    }

    values.update(changes)

    return ToolHealthObservation(**values)


def assess(record=None, **changes):
    if record is None:
        record = observation()

    values = {
        "requirements": requirements(),
        "health_observation": health(),
        "expected_observation_revision": 2,
        "expected_health_revision": 2,
        "expected_version_reference": "version-001",
        "expected_capability_reference": "capability-001",
        "expected_capability_evidence_reference":
            "capability-evidence-001",
        "expected_health_evidence_reference":
            "health-evidence-001",
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    values.update(changes)

    return assess_tool_capability(record, **values)


def denied(result):
    assert result.communication_authorized is False
    assert result.execution_authorized is False
    assert result.live_capabilities_verified is False
    assert result.live_health_verified is False
    assert result.operational_readiness_verified is False
    assert result.automatic_recovery_authorized is False


def uncertain(result):
    assert result.effective_availability is Availability.UNKNOWN
    assert result.effective_health is Health.UNKNOWN
    assert result.requirements_satisfied is False
    assert result.matched_capabilities == ()
    assert result.missing_capabilities == ()
    assert result.additional_capabilities == ()
    denied(result)


def test_consistent_capability_reference():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert result.requirements_satisfied is True
    assert result.effective_availability is Availability.AVAILABLE
    assert result.effective_health is Health.HEALTHY
    assert result.matched_capabilities == REQUIRED
    assert result.missing_capabilities == ()
    assert result.additional_capabilities == ()

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("function", tuple(ToolFunction))
def test_formation_component_function_integration(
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
        requirements=requirements(identity=tool),
        health_observation=health(identity=tool),
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("capability", tuple(Capability))
def test_individual_capability_requirement(capability):
    result = assess(
        observation(
            declared_capabilities=(capability,),
        ),
        requirements=requirements(
            required_capabilities=(capability,),
        ),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.matched_capabilities == (capability,)

    denied(result)


@pytest.mark.parametrize(
    "required,declared",
    tuple(product(Capability, repeat=2)),
)
def test_capability_matching_matrix(required, declared):
    result = assess(
        observation(
            declared_capabilities=(declared,),
        ),
        requirements=requirements(
            required_capabilities=(required,),
        ),
    )

    if required is declared:
        assert result.state is State.CURRENT_REFERENCE
        assert result.matched_capabilities == (required,)
        assert result.requirements_satisfied is True

    else:
        assert result.state is State.MISSING_REQUIRED_CAPABILITIES
        assert result.missing_capabilities == (required,)
        assert result.additional_capabilities == (declared,)
        assert result.matched_capabilities == ()
        assert result.requirements_satisfied is False

    denied(result)


def test_partial_capability_coverage():
    result = assess(
        observation(
            declared_capabilities=(
                Capability.PACKET_FILTERING,
            ),
        ),
    )

    assert result.state is State.MISSING_REQUIRED_CAPABILITIES
    assert result.missing_capabilities == (
        Capability.DEFAULT_DENY,
    )

    assert result.matched_capabilities == (
        Capability.PACKET_FILTERING,
    )

    assert result.requirements_satisfied is False

    denied(result)


def test_empty_declarations_do_not_satisfy_requirements():
    result = assess(
        observation(declared_capabilities=()),
    )

    assert result.state is State.MISSING_REQUIRED_CAPABILITIES
    assert result.missing_capabilities == REQUIRED
    assert result.matched_capabilities == ()

    denied(result)


def test_additional_capabilities_do_not_grant_authority():
    result = assess(
        observation(
            declared_capabilities=REQUIRED+(
                Capability.ZONE_ISOLATION,
            ),
        ),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.additional_capabilities == (
        Capability.ZONE_ISOLATION,
    )

    denied(result)


def test_all_capabilities_supported_as_references():
    result = assess(
        observation(
            declared_capabilities=tuple(Capability),
        ),
        requirements=requirements(
            required_capabilities=tuple(Capability),
        ),
    )

    assert result.requirements_satisfied is True
    assert len(result.matched_capabilities) == len(Capability)
    assert result.missing_capabilities == ()

    denied(result)


def test_canonical_capability_ordering():
    first = observation(
        declared_capabilities=REQUIRED,
    )

    second = observation(
        declared_capabilities=REQUIRED[::-1],
    )

    assert first == second
    assert assess(first) == assess(second)

    assert requirements(
        required_capabilities=REQUIRED,
    ) == requirements(
        required_capabilities=REQUIRED[::-1],
    )


def test_degraded_health_preserved_separately():
    result = assess(
        health_observation=health(
            health=Health.DEGRADED,
        ),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.requirements_satisfied is True
    assert result.effective_health is Health.DEGRADED

    denied(result)


def test_matching_capabilities_without_health_evidence():
    result = assess(
        health_observation=health(
            health=Health.UNKNOWN,
        ),
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE

    uncertain(result)


def test_consistent_unavailable_tool():
    result = assess(
        observation(
            availability=Availability.UNAVAILABLE,
            declared_capabilities=(),
        ),
        health_observation=health(
            availability=Availability.UNAVAILABLE,
            health=Health.UNAVAILABLE,
        ),
    )

    assert result.state is State.TOOL_UNAVAILABLE
    assert result.effective_availability is Availability.UNAVAILABLE
    assert result.effective_health is Health.UNAVAILABLE
    assert result.requirements_satisfied is False

    denied(result)


def test_unknown_availability():
    result = assess(
        observation(
            availability=Availability.UNKNOWN,
        ),
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE

    uncertain(result)


def test_unavailable_tool_cannot_claim_active_capabilities():
    result = assess(
        observation(
            availability=Availability.UNAVAILABLE,
        ),
        health_observation=health(
            availability=Availability.UNAVAILABLE,
            health=Health.UNAVAILABLE,
        ),
    )

    assert result.state is State.CONFLICTING

    assert (
        "UNAVAILABLE_TOOL_DECLARES_ACTIVE_CAPABILITIES"
        in result.reason_codes
    )

    uncertain(result)


@pytest.mark.parametrize(
    "capability_availability,health_availability",
    tuple(product(Availability, repeat=2)),
)
def test_availability_correlation_matrix(
    capability_availability,
    health_availability,
):
    effective_health = {
        Availability.UNKNOWN: Health.UNKNOWN,
        Availability.AVAILABLE: Health.HEALTHY,
        Availability.UNAVAILABLE: Health.UNAVAILABLE,
    }[health_availability]

    declared = (
        ()
        if capability_availability is Availability.UNAVAILABLE
        else REQUIRED
    )

    result = assess(
        observation(
            availability=capability_availability,
            declared_capabilities=declared,
        ),
        health_observation=health(
            availability=health_availability,
            health=effective_health,
        ),
    )

    if (
        capability_availability is Availability.UNKNOWN
        or health_availability is Availability.UNKNOWN
    ):
        assert result.state is State.INSUFFICIENT_EVIDENCE

        uncertain(result)

    elif capability_availability != health_availability:
        assert result.state is State.CONFLICTING

        uncertain(result)

    elif capability_availability is Availability.UNAVAILABLE:
        assert result.state is State.TOOL_UNAVAILABLE

    else:
        assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize(
    "capability_verification,health_verification",
    tuple(product(Verification, repeat=2)),
)
def test_verification_state_propagation(
    capability_verification,
    health_verification,
):
    result = assess(
        observation(
            verification_state=capability_verification,
        ),
        health_observation=health(
            verification_state=health_verification,
        ),
    )

    states = (
        capability_verification,
        health_verification,
    )

    if Verification.REJECTED in states:
        expected = State.REJECTED

    elif Verification.CONFLICTING in states:
        expected = State.CONFLICTING

    elif Verification.STALE in states:
        expected = State.STALE

    elif all(item is Verification.VERIFIED for item in states):
        expected = State.CURRENT_REFERENCE

    else:
        expected = State.INSUFFICIENT_EVIDENCE

    assert result.state is expected

    if expected is not State.CURRENT_REFERENCE:
        uncertain(result)

    denied(result)


@pytest.mark.parametrize(
    "capability_revision,requirement_revision,health_revision",
    tuple(product((1, 2, 3), repeat=3)),
)
def test_revision_consistency_matrix(
    capability_revision,
    requirement_revision,
    health_revision,
):
    result = assess(
        observation(
            observation_revision=capability_revision,
            requirement_revision=requirement_revision,
        ),
        health_observation=health(
            observation_revision=health_revision,
        ),
    )

    revisions = (
        capability_revision,
        requirement_revision,
        health_revision,
    )

    if 3 in revisions:
        expected = State.CONFLICTING

    elif 1 in revisions:
        expected = State.STALE

    else:
        expected = State.CURRENT_REFERENCE

    assert result.state is expected

    if expected is not State.CURRENT_REFERENCE:
        uncertain(result)

    denied(result)


@pytest.mark.parametrize(
    "field,reason",
    (
        (
            "version_reference",
            "CAPABILITY_VERSION_REFERENCE_MISMATCH",
        ),
        (
            "capability_reference",
            "CAPABILITY_REFERENCE_MISMATCH",
        ),
        (
            "evidence_reference",
            "CAPABILITY_EVIDENCE_REFERENCE_MISMATCH",
        ),
    ),
)
def test_capability_reference_conflict(field, reason):
    result = assess(
        observation(**{field: "different-reference"}),
    )

    assert result.state is State.CONFLICTING
    assert reason in result.reason_codes

    uncertain(result)


@pytest.mark.parametrize(
    "field",
    (
        "version_reference",
        "capability_reference",
        "evidence_reference",
    ),
)
def test_health_reference_conflict(field):
    result = assess(
        health_observation=health(
            **{field: "different-reference"},
        ),
    )

    assert result.state is State.CONFLICTING

    uncertain(result)


def test_capability_identity_mismatch():
    result = assess(
        observation(
            identity=identity(tool_id="different-tool"),
        ),
    )

    assert result.state is State.CONFLICTING

    assert (
        "CAPABILITY_TOOL_IDENTITY_MISMATCH"
        in result.reason_codes
    )

    uncertain(result)


def test_cross_formation_health_identity_mismatch():
    other = identity(
        formation=Formation.SECONDARY,
        component_id="L2-SECONDARY-ACTIVE",
    )

    result = assess(
        health_observation=health(identity=other),
    )

    assert result.state is State.CONFLICTING

    uncertain(result)


def test_distinct_capability_and_health_evidence_references():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE

    assert (
        observation().evidence_reference
        != health().evidence_reference
    )

    denied(result)


@pytest.mark.parametrize("side", ("capability", "health"))
@pytest.mark.parametrize("seconds", (0, 1, 59, 60))
def test_freshness_boundary(side, seconds):
    observed = NOW-timedelta(seconds=seconds)

    if side == "capability":
        result = assess(
            observation(observed_at=observed),
        )

    else:
        result = assess(
            health_observation=health(observed_at=observed),
        )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("side", ("capability", "health"))
@pytest.mark.parametrize("seconds", (61, 120, 86400))
def test_stale_evidence(side, seconds):
    observed = NOW-timedelta(seconds=seconds)

    if side == "capability":
        result = assess(
            observation(observed_at=observed),
        )

    else:
        result = assess(
            health_observation=health(observed_at=observed),
        )

    assert result.state is State.STALE

    uncertain(result)


@pytest.mark.parametrize("side", ("capability", "health"))
@pytest.mark.parametrize("seconds", (1, 60))
def test_future_evidence(side, seconds):
    observed = NOW+timedelta(seconds=seconds)

    if side == "capability":
        result = assess(
            observation(observed_at=observed),
        )

    else:
        result = assess(
            health_observation=health(observed_at=observed),
        )

    assert result.state is State.REJECTED

    uncertain(result)


def test_timezone_normalization():
    local = timezone(timedelta(hours=5, minutes=30))

    record = observation(
        observed_at=NOW.astimezone(local),
    )

    assert record.observed_at == NOW
    assert record.observed_at.tzinfo is timezone.utc

    assert assess(record).state is State.CURRENT_REFERENCE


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


@pytest.mark.parametrize(
    "field",
    (
        "observation_id",
        "version_reference",
        "capability_reference",
        "evidence_reference",
    ),
)
@pytest.mark.parametrize("value", INVALID_REFERENCES)
def test_invalid_observation_reference(field, value):
    with pytest.raises((TypeError, ValueError)):
        observation(**{field: value})


@pytest.mark.parametrize(
    "field",
    (
        "expected_version_reference",
        "expected_capability_reference",
        "expected_capability_evidence_reference",
        "expected_health_evidence_reference",
    ),
)
@pytest.mark.parametrize("value", INVALID_REFERENCES)
def test_invalid_expected_reference(field, value):
    with pytest.raises((TypeError, ValueError)):
        assess(**{field: value})


INVALID_REVISIONS = (
    0,
    -1,
    True,
    False,
    1.0,
    "2",
    None,
    2**63,
    [],
    {},
)


@pytest.mark.parametrize("value", INVALID_REVISIONS)
def test_invalid_requirement_revision(value):
    with pytest.raises((TypeError, ValueError)):
        requirements(requirement_revision=value)


@pytest.mark.parametrize(
    "field",
    (
        "requirement_revision",
        "observation_revision",
    ),
)
@pytest.mark.parametrize("value", INVALID_REVISIONS)
def test_invalid_observation_revision(field, value):
    with pytest.raises((TypeError, ValueError)):
        observation(**{field: value})


@pytest.mark.parametrize(
    "field",
    (
        "expected_observation_revision",
        "expected_health_revision",
    ),
)
@pytest.mark.parametrize("value", INVALID_REVISIONS)
def test_invalid_expected_revision(field, value):
    with pytest.raises((TypeError, ValueError)):
        assess(**{field: value})


@pytest.mark.parametrize("value", (1, 2**63-1))
def test_valid_revision_boundaries(value):
    result = assess(
        observation(
            requirement_revision=value,
            observation_revision=value,
        ),
        requirements=requirements(
            requirement_revision=value,
        ),
        health_observation=health(
            observation_revision=value,
        ),
        expected_observation_revision=value,
        expected_health_revision=value,
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize(
    "value",
    (
        None,
        [],
        {},
        set(),
        frozenset(),
        "PACKET_FILTERING",
        (True,),
        (None,),
        ("PACKET_FILTERING",),
        (Capability.DEFAULT_DENY, Capability.DEFAULT_DENY),
        (Capability.DEFAULT_DENY,)*(MAX_CAPABILITIES+1),
    ),
)
def test_invalid_capability_collections(value):
    with pytest.raises((TypeError, ValueError)):
        requirements(required_capabilities=value)

    with pytest.raises((TypeError, ValueError)):
        observation(declared_capabilities=value)


def test_empty_requirement_collection_rejected():
    with pytest.raises(ValueError):
        requirements(required_capabilities=())


@pytest.mark.parametrize(
    "value",
    (True, None, 0, 1, "False", [], {}),
)
def test_execution_authority_injection_rejected(value):
    with pytest.raises(ValueError):
        observation(execution_authorized=value)


@pytest.mark.parametrize(
    "field,value",
    (
        ("identity", None),
        ("identity", {}),
        ("availability", "AVAILABLE"),
        ("availability", None),
        ("verification_state", "VERIFIED"),
        ("verification_state", True),
    ),
)
def test_invalid_observation_types(field, value):
    with pytest.raises(TypeError):
        observation(**{field: value})


@pytest.mark.parametrize(
    "field",
    ("requirements", "health_observation"),
)
@pytest.mark.parametrize(
    "value",
    (None, True, {}, [], "invalid"),
)
def test_invalid_assessment_contracts(field, value):
    with pytest.raises(TypeError):
        assess(**{field: value})


@pytest.mark.parametrize(
    "value",
    (None, True, {}, [], "invalid"),
)
def test_invalid_requirement_identity(value):
    with pytest.raises(TypeError):
        requirements(identity=value)


@pytest.mark.parametrize(
    "value",
    (None, True, {}, [], "invalid"),
)
def test_invalid_capability_observation_object(value):
    with pytest.raises(TypeError):
        assess_tool_capability(
            value,
            requirements=requirements(),
            health_observation=health(),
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


@pytest.mark.parametrize(
    "value",
    (
        None,
        "2026-01-01",
        1,
        NOW.replace(tzinfo=None),
    ),
)
def test_invalid_timestamps(value):
    with pytest.raises((TypeError, ValueError)):
        observation(observed_at=value)

    with pytest.raises((TypeError, ValueError)):
        assess(evaluated_at=value)


@pytest.mark.parametrize(
    "value",
    (
        timedelta(0),
        timedelta(seconds=-1),
        timedelta(days=2),
        None,
        True,
        "60",
    ),
)
def test_invalid_maximum_age(value):
    with pytest.raises((TypeError, ValueError)):
        assess(maximum_age=value)


def test_maximum_age_boundary():
    observed = NOW-timedelta(days=1)

    result = assess(
        observation(observed_at=observed),
        health_observation=health(observed_at=observed),
        maximum_age=timedelta(days=1),
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


def test_requirements_immutable():
    record = requirements()

    with pytest.raises(FrozenInstanceError):
        record.requirement_revision = 3


def test_observation_immutable():
    record = observation()

    with pytest.raises(FrozenInstanceError):
        record.availability = Availability.UNAVAILABLE


def test_assessment_immutable():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


def test_replacement_cannot_authorize_execution():
    with pytest.raises(ValueError):
        replace(
            observation(),
            execution_authorized=True,
        )


def test_rejection_precedes_conflict():
    result = assess(
        observation(
            evidence_reference="different-reference",
        ),
        health_observation=health(
            verification_state=Verification.REJECTED,
        ),
    )

    assert result.state is State.REJECTED

    uncertain(result)


def test_conflict_precedes_staleness():
    result = assess(
        observation(
            observation_revision=1,
        ),
        health_observation=health(
            capability_reference="different-reference",
        ),
    )

    assert result.state is State.CONFLICTING

    uncertain(result)


def test_staleness_precedes_unverified_evidence():
    result = assess(
        observation(
            verification_state=Verification.UNVERIFIED,
        ),
        health_observation=health(
            observation_revision=1,
        ),
    )

    assert result.state is State.STALE

    uncertain(result)


def test_missing_capabilities_do_not_establish_unhealthy_tool():
    result = assess(
        observation(declared_capabilities=()),
    )

    assert result.state is State.MISSING_REQUIRED_CAPABILITIES
    assert result.effective_health is Health.HEALTHY

    denied(result)


def test_matching_version_does_not_establish_capability():
    result = assess(
        observation(
            declared_capabilities=(),
        ),
    )

    assert result.state is State.MISSING_REQUIRED_CAPABILITIES

    denied(result)


def test_available_healthy_tool_does_not_grant_execution():
    result = assess()

    assert result.requirements_satisfied is True
    assert result.effective_health is Health.HEALTHY
    assert result.effective_availability is Availability.AVAILABLE

    denied(result)
