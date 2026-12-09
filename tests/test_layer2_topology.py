from dataclasses import FrozenInstanceError, fields, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import Formation, SECURITY_ZONES

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
    ZoneMembership,
)

from backend.app.core.layer2_topology import (
    TopologyObservation,
    TopologyAssessmentState as State,
    assess_topology,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

REFERENCE_FIELDS = (
    "topology_id",
    "resource_id",
    "resource_type",
    "namespace_reference",
    "interface_reference",
    "network_address_reference",
    "policy_reference",
    "ownership_reference",
    "observation_reference",
)


def observation(**changes):
    values = {
        "topology_id": "topology-001",
        "topology_revision": 2,
        "formation": Formation.PRIMARY,
        "zone_id": "L2-PRIMARY-Z01",
        "resource_id": "resource-001",
        "resource_type": "INTERFACE",
        "component_binding": "L2-PRIMARY-ACTIVE",
        "namespace_reference": "namespace-001",
        "interface_reference": "interface-001",
        "network_address_reference": "address-001",
        "policy_reference": "policy-002",
        "ownership_reference": "ownership-001",
        "observation_reference": "observation-001",
        "observed_at": NOW,
        "verification_state": Verification.VERIFIED,
        "execution_authorized": False,
    }

    values.update(changes)

    return TopologyObservation(**values)


def membership(record=None, **changes):
    if record is None:
        record = observation()

    values = {
        "membership_id": "membership-001",
        "resource_id": record.resource_id,
        "formation": record.formation,
        "zone_id": record.zone_id,
        "component_id": record.component_binding,
        "binding_reference": "binding-001",
        "policy_revision": 2,
        "observed_at": NOW,
        "evidence_reference": "evidence-001",
        "verification_state": Verification.VERIFIED,
        "membership_generation": 2,
        "execution_authorized": False,
    }

    values.update(changes)

    return ZoneMembership(**values)


def assess(record, **changes):
    values = {
        "expected": observation(),
        "membership": membership(),
        "expected_membership_binding": "binding-001",
        "expected_membership_generation": 2,
        "expected_policy_revision": 2,
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    values.update(changes)

    return assess_topology(record, **values)


def denied(result):
    assert result.communication_authorized is False
    assert result.execution_authorized is False
    assert result.live_topology_verified is False


def test_exact_topology_contract():
    assert {field.name for field in fields(TopologyObservation)} == {
        "topology_id",
        "topology_revision",
        "formation",
        "zone_id",
        "resource_id",
        "resource_type",
        "component_binding",
        "namespace_reference",
        "interface_reference",
        "network_address_reference",
        "policy_reference",
        "ownership_reference",
        "observation_reference",
        "observed_at",
        "verification_state",
        "execution_authorized",
    }


@pytest.mark.parametrize("zone_id", tuple(SECURITY_ZONES))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
def test_all_zone_component_bindings(zone_id, role):
    zone = SECURITY_ZONES[zone_id]
    prefix = zone_id.rsplit("-", 1)[0]

    record = observation(
        formation=zone.formation,
        zone_id=zone_id,
        component_binding=f"{prefix}-{role}",
    )

    result = assess(
        record,
        expected=record,
        membership=membership(record),
    )

    assert result.state is State.CURRENT_REFERENCE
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
        observation(
            formation=zone.formation,
            zone_id=zone_id,
            component_binding=f"L2-{other}-{role}",
        )


@pytest.mark.parametrize("zone_id", tuple(SECURITY_ZONES))
def test_cross_formation_zone_rejected(zone_id):
    zone = SECURITY_ZONES[zone_id]

    other = (
        Formation.SECONDARY
        if zone.formation == Formation.PRIMARY
        else Formation.PRIMARY
    )

    with pytest.raises(ValueError):
        observation(
            formation=other,
            zone_id=zone_id,
        )


@pytest.mark.parametrize("field", REFERENCE_FIELDS)
@pytest.mark.parametrize(
    "value",
    (
        "", " ", "two words", "leading ",
        " trailing", "line\nbreak", "\x00",
        "é", "a"*257, None, True, 1, [], {},
    ),
)
def test_invalid_reference_rejected(field, value):
    with pytest.raises((TypeError, ValueError)):
        observation(**{field: value})


@pytest.mark.parametrize("field", REFERENCE_FIELDS)
def test_reference_length_boundary(field):
    record = observation(**{field: "a"*256})
    assert len(getattr(record, field)) == 256


@pytest.mark.parametrize(
    "value",
    (0, -1, 2**63, True, False, 1.0, "2", None, [], {}),
)
def test_invalid_topology_revision(value):
    with pytest.raises((TypeError, ValueError)):
        observation(topology_revision=value)


@pytest.mark.parametrize("value", (1, 2**63-1))
def test_revision_boundary(value):
    assert observation(topology_revision=value).topology_revision == value


@pytest.mark.parametrize(
    "value",
    (True, None, 0, 1, "False", [], {}),
)
def test_execution_authority_rejected(value):
    with pytest.raises(ValueError):
        observation(execution_authorized=value)


@pytest.mark.parametrize(
    "value",
    ("PRIMARY", "UNKNOWN", None, True, 1),
)
def test_invalid_formation(value):
    with pytest.raises(TypeError):
        observation(formation=value)


@pytest.mark.parametrize(
    "value",
    ("VERIFIED", "UNKNOWN", None, True, 1),
)
def test_invalid_verification_state(value):
    with pytest.raises(TypeError):
        observation(verification_state=value)


@pytest.mark.parametrize(
    "value",
    (None, "2026-01-01", 1, NOW.replace(tzinfo=None)),
)
def test_invalid_observation_timestamp(value):
    with pytest.raises((TypeError, ValueError)):
        observation(observed_at=value)


def test_timestamp_normalized_to_utc():
    local = timezone(timedelta(hours=5, minutes=30))
    record = observation(observed_at=NOW.astimezone(local))

    assert record.observed_at == NOW
    assert record.observed_at.tzinfo is timezone.utc


def test_topology_immutable():
    record = observation()

    with pytest.raises(FrozenInstanceError):
        record.resource_id = "changed"


def test_assessment_immutable():
    result = assess(observation())

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


def test_replacement_cannot_enable_execution():
    with pytest.raises(ValueError):
        replace(observation(), execution_authorized=True)


@pytest.mark.parametrize("field", REFERENCE_FIELDS)
def test_reference_mismatch_detected(field):
    record = observation(**{field: "different-reference"})

    result = assess(record)

    assert result.state is State.CONFLICTING
    assert f"{field.upper()}_MISMATCH" in result.reason_codes
    denied(result)


@pytest.mark.parametrize(
    "changes,reason",
    (
        (
            {"zone_id": "L2-PRIMARY-Z02"},
            "ZONE_ID_MISMATCH",
        ),
        (
            {"component_binding": "L2-PRIMARY-STANDBY"},
            "COMPONENT_BINDING_MISMATCH",
        ),
        (
            {
                "formation": Formation.SECONDARY,
                "zone_id": "L2-SECONDARY-Z01",
                "component_binding": "L2-SECONDARY-ACTIVE",
            },
            "FORMATION_MISMATCH",
        ),
    ),
)
def test_formation_zone_and_component_conflicts(changes, reason):
    result = assess(observation(**changes))

    assert result.state is State.CONFLICTING
    assert reason in result.reason_codes
    denied(result)


@pytest.mark.parametrize(
    "verification,expected_state",
    (
        (Verification.UNKNOWN, State.INSUFFICIENT_EVIDENCE),
        (Verification.UNVERIFIED, State.INSUFFICIENT_EVIDENCE),
        (Verification.VERIFIED, State.CURRENT_REFERENCE),
        (Verification.STALE, State.STALE),
        (Verification.CONFLICTING, State.CONFLICTING),
        (Verification.REJECTED, State.REJECTED),
    ),
)
def test_observation_state_assessment(verification, expected_state):
    result = assess(
        observation(verification_state=verification)
    )

    assert result.state is expected_state
    denied(result)


@pytest.mark.parametrize(
    "verification,expected_state",
    (
        (Verification.UNKNOWN, State.INSUFFICIENT_EVIDENCE),
        (Verification.UNVERIFIED, State.INSUFFICIENT_EVIDENCE),
        (Verification.VERIFIED, State.CURRENT_REFERENCE),
        (Verification.STALE, State.STALE),
        (Verification.CONFLICTING, State.CONFLICTING),
        (Verification.REJECTED, State.REJECTED),
    ),
)
def test_expected_reference_state(verification, expected_state):
    result = assess(
        observation(),
        expected=observation(
            verification_state=verification
        ),
    )

    assert result.state is expected_state
    denied(result)


@pytest.mark.parametrize(
    "verification,expected_state",
    (
        (Verification.UNKNOWN, State.INSUFFICIENT_EVIDENCE),
        (Verification.UNVERIFIED, State.INSUFFICIENT_EVIDENCE),
        (Verification.VERIFIED, State.CURRENT_REFERENCE),
        (Verification.STALE, State.STALE),
        (Verification.CONFLICTING, State.CONFLICTING),
        (Verification.REJECTED, State.REJECTED),
    ),
)
def test_membership_state_correlation(verification, expected_state):
    result = assess(
        observation(),
        membership=membership(
            verification_state=verification
        ),
    )

    assert result.state is expected_state
    denied(result)


@pytest.mark.parametrize(
    "revision,expected_state",
    (
        (1, State.STALE),
        (2, State.CURRENT_REFERENCE),
        (3, State.CONFLICTING),
    ),
)
def test_topology_revision_correlation(revision, expected_state):
    result = assess(
        observation(topology_revision=revision)
    )

    assert result.state is expected_state
    denied(result)


@pytest.mark.parametrize("seconds", (0, 1, 59, 60))
def test_current_topology_timestamp(seconds):
    result = assess(
        observation(
            observed_at=NOW-timedelta(seconds=seconds)
        )
    )

    assert result.state is State.CURRENT_REFERENCE
    denied(result)


@pytest.mark.parametrize("seconds", (61, 120, 86400))
def test_stale_topology_timestamp(seconds):
    result = assess(
        observation(
            observed_at=NOW-timedelta(seconds=seconds)
        )
    )

    assert result.state is State.STALE
    assert "STALE_TOPOLOGY_OBSERVATION" in result.reason_codes
    denied(result)


@pytest.mark.parametrize("seconds", (1, 60, 86400))
def test_future_topology_timestamp(seconds):
    result = assess(
        observation(
            observed_at=NOW+timedelta(seconds=seconds)
        )
    )

    assert result.state is State.REJECTED
    denied(result)


def test_stale_expected_reference():
    result = assess(
        observation(),
        expected=observation(
            observed_at=NOW-timedelta(seconds=61)
        ),
    )

    assert result.state is State.STALE
    assert "STALE_EXPECTED_REFERENCE" in result.reason_codes
    denied(result)


def test_future_expected_reference():
    result = assess(
        observation(),
        expected=observation(
            observed_at=NOW+timedelta(seconds=1)
        ),
    )

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize(
    "field,value",
    (
        ("resource_id", "different-resource"),
        ("zone_id", "L2-PRIMARY-Z02"),
        ("component_id", "L2-PRIMARY-STANDBY"),
        ("binding_reference", "different-binding"),
    ),
)
def test_membership_reference_conflict(field, value):
    result = assess(
        observation(),
        membership=membership(**{field: value}),
    )

    assert result.state is State.CONFLICTING
    denied(result)


def test_cross_formation_membership_conflict():
    other = observation(
        formation=Formation.SECONDARY,
        zone_id="L2-SECONDARY-Z01",
        component_binding="L2-SECONDARY-ACTIVE",
    )

    result = assess(
        observation(),
        membership=membership(other),
    )

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize(
    "field,value,expected_state",
    (
        ("membership_generation", 1, State.STALE),
        ("membership_generation", 3, State.CONFLICTING),
        ("policy_revision", 1, State.STALE),
        ("policy_revision", 3, State.CONFLICTING),
    ),
)
def test_membership_revision_correlation(field, value, expected_state):
    result = assess(
        observation(),
        membership=membership(**{field: value}),
    )

    assert result.state is expected_state
    denied(result)


def test_stale_membership_observation():
    result = assess(
        observation(),
        membership=membership(
            observed_at=NOW-timedelta(seconds=61)
        ),
    )

    assert result.state is State.STALE
    denied(result)


def test_future_membership_observation():
    result = assess(
        observation(),
        membership=membership(
            observed_at=NOW+timedelta(seconds=1)
        ),
    )

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize(
    "value",
    (
        timedelta(0),
        timedelta(seconds=-1),
        timedelta(days=2),
        None, True, 60, "60",
    ),
)
def test_invalid_maximum_age(value):
    with pytest.raises((TypeError, ValueError)):
        assess(observation(), maximum_age=value)


@pytest.mark.parametrize(
    "field",
    (
        "expected_membership_generation",
        "expected_policy_revision",
    ),
)
@pytest.mark.parametrize(
    "value",
    (0, -1, True, None, "2"),
)
def test_invalid_expected_membership_revision(field, value):
    with pytest.raises((TypeError, ValueError)):
        assess(observation(), **{field: value})


@pytest.mark.parametrize(
    "field",
    ("expected", "membership"),
)
@pytest.mark.parametrize("value", (None, True, {}, "reference"))
def test_invalid_reference_objects(field, value):
    with pytest.raises(TypeError):
        assess(observation(), **{field: value})


@pytest.mark.parametrize("value", (None, True, {}, "observation"))
def test_invalid_observation_object(value):
    with pytest.raises(TypeError):
        assess(value)


def test_naive_evaluation_timestamp():
    with pytest.raises(ValueError):
        assess(
            observation(),
            evaluated_at=NOW.replace(tzinfo=None),
        )


@pytest.mark.parametrize(
    "observed_state,expected_state,membership_state",
    tuple(product(Verification, repeat=3)),
)
def test_all_verification_combinations_fail_closed(
    observed_state, expected_state, membership_state
):
    result = assess(
        observation(verification_state=observed_state),
        expected=observation(
            verification_state=expected_state
        ),
        membership=membership(
            verification_state=membership_state
        ),
    )

    denied(result)

    if result.state is State.CURRENT_REFERENCE:
        assert (
            observed_state
            == expected_state
            == membership_state
            == Verification.VERIFIED
        )


@pytest.mark.parametrize(
    "revision,generation,policy_revision",
    tuple(product((1, 2, 3), repeat=3)),
)
def test_revision_combinations_fail_closed(
    revision, generation, policy_revision
):
    result = assess(
        observation(topology_revision=revision),
        membership=membership(
            membership_generation=generation,
            policy_revision=policy_revision,
        ),
    )

    denied(result)

    if result.state is State.CURRENT_REFERENCE:
        assert revision == generation == policy_revision == 2


@pytest.mark.parametrize(
    "zone_id",
    ("UNKNOWN", "L1-PRIMARY-Z01", "L2-PRIMARY-Z07"),
)
def test_unknown_zone_rejected(zone_id):
    with pytest.raises(ValueError):
        observation(zone_id=zone_id)


@pytest.mark.parametrize(
    "component",
    ("UNKNOWN", "L1-PRIMARY-ACTIVE", "L2-PRIMARY-Z01"),
)
def test_unknown_component_rejected(component):
    with pytest.raises(ValueError):
        observation(component_binding=component)


def test_quarantine_topology_grants_no_authority():
    record = observation(zone_id="L2-PRIMARY-Z06")

    result = assess(
        record,
        expected=record,
        membership=membership(record),
    )

    assert result.state is State.CURRENT_REFERENCE
    denied(result)


def test_reference_consistency_is_not_live_verification():
    result = assess(observation())

    assert result.state is State.CURRENT_REFERENCE

    assert result.reason_codes == (
        "SUPPLIED_TOPOLOGY_AND_MEMBERSHIP_CONSISTENT",
    )

    denied(result)


def test_maximum_observation_age_boundary():
    record = observation(
        observed_at=NOW-timedelta(days=1)
    )

    result = assess(
        record,
        maximum_age=timedelta(days=1),
    )

    assert result.state is State.CURRENT_REFERENCE
    denied(result)
