from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import (
    Formation,
    SECURITY_ZONES,
)

from backend.app.core.layer2_membership import (
    MembershipAssessmentState,
    MembershipVerificationState,
    ZoneMembership,
    assess_membership,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)


def membership(**changes):
    values = {
        "membership_id": "membership-001",
        "resource_id": "resource-001",
        "formation": Formation.PRIMARY,
        "zone_id": "L2-PRIMARY-Z01",
        "component_id": "L2-PRIMARY-ACTIVE",
        "binding_reference": "binding-001",
        "policy_revision": 2,
        "observed_at": NOW,
        "evidence_reference": "evidence-001",
        "verification_state": MembershipVerificationState.VERIFIED,
        "membership_generation": 2,
        "execution_authorized": False,
    }
    values.update(changes)
    return ZoneMembership(**values)


def assess(record, **changes):
    values = {
        "expected_resource_id": record.resource_id,
        "expected_formation": record.formation,
        "expected_zone_id": record.zone_id,
        "expected_component_id": record.component_id,
        "expected_binding_reference": record.binding_reference,
        "expected_policy_revision": 2,
        "expected_generation": 2,
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }
    values.update(changes)
    return assess_membership(record, **values)


def denied(result):
    assert result.communication_authorized is False
    assert result.execution_authorized is False


def test_exact_contract_fields():
    from dataclasses import fields

    assert {field.name for field in fields(ZoneMembership)} == {
        "membership_id", "resource_id", "formation",
        "zone_id", "component_id", "binding_reference",
        "policy_revision", "observed_at", "evidence_reference",
        "verification_state", "membership_generation",
        "execution_authorized",
    }


@pytest.mark.parametrize("zone_id", tuple(SECURITY_ZONES))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
def test_valid_formation_membership(zone_id, role):
    zone = SECURITY_ZONES[zone_id]
    prefix = zone_id.rsplit("-", 1)[0]

    record = membership(
        formation=zone.formation,
        zone_id=zone_id,
        component_id=f"{prefix}-{role}",
    )

    assert record.formation == zone.formation
    assert record.execution_authorized is False

    result = assess(record)

    assert result.state is MembershipAssessmentState.CURRENT_REFERENCE
    denied(result)


@pytest.mark.parametrize("zone_id", tuple(SECURITY_ZONES))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
def test_cross_formation_component_rejected(zone_id, role):
    zone = SECURITY_ZONES[zone_id]

    other = (
        "SECONDARY"
        if zone.formation == Formation.PRIMARY
        else "PRIMARY"
    )

    with pytest.raises(ValueError):
        membership(
            formation=zone.formation,
            zone_id=zone_id,
            component_id=f"L2-{other}-{role}",
        )


@pytest.mark.parametrize("zone_id", tuple(SECURITY_ZONES))
def test_cross_formation_zone_rejected(zone_id):
    zone = SECURITY_ZONES[zone_id]

    other = (
        Formation.SECONDARY
        if zone.formation == Formation.PRIMARY
        else Formation.PRIMARY
    )

    other_name = (
        "SECONDARY"
        if other == Formation.SECONDARY
        else "PRIMARY"
    )

    with pytest.raises(ValueError):
        membership(
            formation=other,
            zone_id=zone_id,
            component_id=f"L2-{other_name}-ACTIVE",
        )


@pytest.mark.parametrize(
    "field",
    (
        "membership_id", "resource_id",
        "binding_reference", "evidence_reference",
    ),
)
@pytest.mark.parametrize(
    "value",
    (
        "", " ", "leading ", " trailing", "two words",
        "line\nbreak", "\x00", "é",
        "a"*257, None, True, 1, [], {},
    ),
)
def test_invalid_identity_rejected(field, value):
    with pytest.raises((ValueError, TypeError)):
        membership(**{field: value})


@pytest.mark.parametrize(
    "field", ("membership_generation", "policy_revision")
)
@pytest.mark.parametrize(
    "value", (0, -1, 2**63, True, False, 1.0, "2", None, [], {})
)
def test_invalid_generation_rejected(field, value):
    with pytest.raises((TypeError, ValueError)):
        membership(**{field: value})


@pytest.mark.parametrize(
    "field", ("membership_generation", "policy_revision")
)
@pytest.mark.parametrize("value", (1, 2**63-1))
def test_revision_boundaries(field, value):
    record = membership(**{field: value})
    assert getattr(record, field) == value


@pytest.mark.parametrize(
    "value", (True, None, 0, 1, "False", [], {})
)
def test_execution_authority_rejected(value):
    with pytest.raises(ValueError):
        membership(execution_authorized=value)


@pytest.mark.parametrize(
    "value", ("PRIMARY", "UNKNOWN", None, True, 1)
)
def test_invalid_formation_rejected(value):
    with pytest.raises(TypeError):
        membership(formation=value)


@pytest.mark.parametrize(
    "value", ("VERIFIED", "UNKNOWN", None, True, 1)
)
def test_invalid_verification_type_rejected(value):
    with pytest.raises(TypeError):
        membership(verification_state=value)


@pytest.mark.parametrize(
    "value", (None, "2026-01-01", 1, NOW.replace(tzinfo=None))
)
def test_invalid_observation_timestamp(value):
    with pytest.raises((TypeError, ValueError)):
        membership(observed_at=value)


def test_observation_timestamp_normalized():
    other = timezone(timedelta(hours=5, minutes=30))

    record = membership(observed_at=NOW.astimezone(other))

    assert record.observed_at == NOW
    assert record.observed_at.tzinfo is timezone.utc


def test_membership_immutable():
    record = membership()

    with pytest.raises(FrozenInstanceError):
        record.resource_id = "changed"


@pytest.mark.parametrize(
    "state,expected",
    (
        (
            MembershipVerificationState.UNKNOWN,
            MembershipAssessmentState.INSUFFICIENT_EVIDENCE,
        ),
        (
            MembershipVerificationState.UNVERIFIED,
            MembershipAssessmentState.INSUFFICIENT_EVIDENCE,
        ),
        (
            MembershipVerificationState.VERIFIED,
            MembershipAssessmentState.CURRENT_REFERENCE,
        ),
        (
            MembershipVerificationState.STALE,
            MembershipAssessmentState.STALE,
        ),
        (
            MembershipVerificationState.CONFLICTING,
            MembershipAssessmentState.CONFLICTING,
        ),
        (
            MembershipVerificationState.REJECTED,
            MembershipAssessmentState.REJECTED,
        ),
    ),
)
def test_verification_state_assessment(state, expected):
    result = assess(membership(verification_state=state))

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize(
    "field,expected,reason",
    (
        ("expected_resource_id", "other", "RESOURCE_MISMATCH"),
        ("expected_binding_reference", "other", "BINDING_MISMATCH"),
        ("expected_zone_id", "L2-PRIMARY-Z02", "ZONE_MISMATCH"),
        (
            "expected_component_id",
            "L2-PRIMARY-STANDBY",
            "COMPONENT_MISMATCH",
        ),
    ),
)
def test_reference_conflicts(field, expected, reason):
    result = assess(membership(), **{field: expected})

    assert result.state is MembershipAssessmentState.CONFLICTING
    assert reason in result.reason_codes
    denied(result)


def test_expected_formation_conflict():
    result = assess(
        membership(),
        expected_formation=Formation.SECONDARY,
        expected_zone_id="L2-SECONDARY-Z01",
        expected_component_id="L2-SECONDARY-ACTIVE",
    )

    assert result.state is MembershipAssessmentState.CONFLICTING
    assert "FORMATION_MISMATCH" in result.reason_codes
    denied(result)


@pytest.mark.parametrize(
    "field,reason",
    (
        ("membership_generation", "STALE_MEMBERSHIP_GENERATION"),
        ("policy_revision", "STALE_POLICY_REVISION"),
    ),
)
def test_stale_revisions(field, reason):
    result = assess(membership(**{field: 1}))

    assert result.state is MembershipAssessmentState.STALE
    assert reason in result.reason_codes
    denied(result)


@pytest.mark.parametrize(
    "field,reason",
    (
        (
            "membership_generation",
            "UNEXPECTED_FUTURE_GENERATION",
        ),
        (
            "policy_revision",
            "UNEXPECTED_FUTURE_POLICY_REVISION",
        ),
    ),
)
def test_future_revision_conflicts(field, reason):
    result = assess(membership(**{field: 3}))

    assert result.state is MembershipAssessmentState.CONFLICTING
    assert reason in result.reason_codes
    denied(result)


@pytest.mark.parametrize("seconds", (0, 1, 59, 60))
def test_current_observation_boundary(seconds):
    result = assess(
        membership(observed_at=NOW-timedelta(seconds=seconds))
    )

    assert result.state is MembershipAssessmentState.CURRENT_REFERENCE
    denied(result)


@pytest.mark.parametrize("seconds", (61, 120, 86400))
def test_stale_observation(seconds):
    result = assess(
        membership(observed_at=NOW-timedelta(seconds=seconds))
    )

    assert result.state is MembershipAssessmentState.STALE
    assert "STALE_OBSERVATION" in result.reason_codes
    denied(result)


@pytest.mark.parametrize("seconds", (1, 60, 86400))
def test_future_observation(seconds):
    result = assess(
        membership(observed_at=NOW+timedelta(seconds=seconds))
    )

    assert result.state is MembershipAssessmentState.REJECTED
    assert "FUTURE_OBSERVATION" in result.reason_codes
    denied(result)


@pytest.mark.parametrize(
    "value",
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
def test_invalid_evidence_age(value):
    with pytest.raises((ValueError, TypeError)):
        assess(membership(), maximum_age=value)


def test_multiple_stale_reasons():
    result = assess(
        membership(
            membership_generation=1,
            policy_revision=1,
            observed_at=NOW-timedelta(seconds=61),
        )
    )

    assert result.state is MembershipAssessmentState.STALE

    assert set(result.reason_codes) == {
        "STALE_MEMBERSHIP_GENERATION",
        "STALE_POLICY_REVISION",
        "STALE_OBSERVATION",
    }

    denied(result)


def test_quarantine_does_not_authorize_access():
    result = assess(membership(zone_id="L2-PRIMARY-Z06"))
    denied(result)


def test_assessment_is_immutable():
    result = assess(membership())

    with pytest.raises(FrozenInstanceError):
        result.state = MembershipAssessmentState.REJECTED


def test_replacement_cannot_enable_execution():
    with pytest.raises(ValueError):
        replace(membership(), execution_authorized=True)


def test_naive_evaluation_timestamp_rejected():
    with pytest.raises(ValueError):
        assess(membership(), evaluated_at=NOW.replace(tzinfo=None))


def test_inconsistent_expected_zone_formation():
    with pytest.raises(ValueError):
        assess(
            membership(),
            expected_zone_id="L2-SECONDARY-Z01",
        )


def test_inconsistent_expected_component_formation():
    with pytest.raises(ValueError):
        assess(
            membership(),
            expected_component_id="L2-SECONDARY-ACTIVE",
        )


@pytest.mark.parametrize(
    "zone_id",
    ("UNKNOWN", "L1-PRIMARY-Z01", "L2-PRIMARY-Z07"),
)
def test_unknown_zone_rejected(zone_id):
    with pytest.raises(ValueError):
        membership(zone_id=zone_id)


@pytest.mark.parametrize(
    "component_id",
    ("UNKNOWN", "L1-PRIMARY-ACTIVE", "L2-PRIMARY-Z01"),
)
def test_unknown_component_rejected(component_id):
    with pytest.raises(ValueError):
        membership(component_id=component_id)


@pytest.mark.parametrize(
    "state",
    tuple(MembershipVerificationState),
)
@pytest.mark.parametrize(
    "generation,revision",
    tuple(product((1, 2, 3), repeat=2)),
)
def test_no_state_or_revision_grants_authority(
    state, generation, revision
):
    result = assess(
        membership(
            verification_state=state,
            membership_generation=generation,
            policy_revision=revision,
        )
    )

    denied(result)


def test_identity_maximum_length():
    record = membership(resource_id="a"*256)

    assert len(record.resource_id) == 256


def test_maximum_evidence_age_boundary():
    result = assess(
        membership(observed_at=NOW-timedelta(days=1)),
        maximum_age=timedelta(days=1),
    )

    assert result.state is MembershipAssessmentState.CURRENT_REFERENCE
    denied(result)


@pytest.mark.parametrize(
    "field",
    ("expected_generation", "expected_policy_revision"),
)
@pytest.mark.parametrize("value", (True, 0, -1, None, "2"))
def test_invalid_expected_revision(field, value):
    with pytest.raises((ValueError, TypeError)):
        assess(membership(), **{field: value})
