from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import Formation, SECURITY_ZONES

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
    ZoneMembership,
)

from backend.app.core.layer2_topology import TopologyObservation

from backend.app.core.layer2_inventory import (
    MAX_INVENTORY_RECORDS,
    InventoryReference,
    InventoryState as State,
    TopologyInventorySnapshot,
    assess_inventory,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)


def observation(number=1, **changes):
    values = {
        "topology_id": f"topology-{number}",
        "topology_revision": 2,
        "formation": Formation.PRIMARY,
        "zone_id": "L2-PRIMARY-Z01",
        "resource_id": f"resource-{number}",
        "resource_type": "INTERFACE",
        "component_binding": "L2-PRIMARY-ACTIVE",
        "namespace_reference": f"namespace-{number}",
        "interface_reference": f"interface-{number}",
        "network_address_reference": f"address-{number}",
        "policy_reference": "policy-002",
        "ownership_reference": f"ownership-{number}",
        "observation_reference": f"observation-{number}",
        "observed_at": NOW,
        "verification_state": Verification.VERIFIED,
        "execution_authorized": False,
    }

    values.update(changes)
    return TopologyObservation(**values)


def membership(record=None, number=1, **changes):
    if record is None:
        record = observation(number)

    values = {
        "membership_id": f"membership-{number}",
        "resource_id": record.resource_id,
        "formation": record.formation,
        "zone_id": record.zone_id,
        "component_id": record.component_binding,
        "binding_reference": f"binding-{number}",
        "policy_revision": 2,
        "observed_at": NOW,
        "evidence_reference": f"evidence-{number}",
        "verification_state": Verification.VERIFIED,
        "membership_generation": 2,
        "execution_authorized": False,
    }

    values.update(changes)
    return ZoneMembership(**values)


def reference(record=None, number=1, **changes):
    if record is None:
        record = observation(number)

    values = {
        "observation": record,
        "membership_id": f"membership-{number}",
        "membership_binding": f"binding-{number}",
        "membership_generation": 2,
        "policy_revision": 2,
    }

    values.update(changes)
    return InventoryReference(**values)


def snapshot(**changes):
    values = {
        "inventory_id": "inventory-001",
        "inventory_revision": 2,
        "collected_at": NOW,
        "observations": (observation(),),
        "memberships": (membership(),),
        "execution_authorized": False,
    }

    values.update(changes)
    return TopologyInventorySnapshot(**values)


def assess(record=None, **changes):
    if record is None:
        record = snapshot()

    values = {
        "expected_inventory_id": "inventory-001",
        "expected_inventory_revision": 2,
        "expected_references": (reference(),),
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    values.update(changes)
    return assess_inventory(record, **values)


def denied(result):
    assert result.communication_authorized is False
    assert result.execution_authorized is False
    assert result.live_inventory_verified is False


def test_current_single_resource_inventory():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert result.expected_resources == 1
    assert result.observed_resources == 1
    assert result.consistent_resources == 1
    assert result.missing_resources == ()
    assert result.unexpected_resources == ()

    denied(result)


@pytest.mark.parametrize("zone_id", tuple(SECURITY_ZONES))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
def test_all_formation_zone_component_inventories(zone_id, role):
    zone = SECURITY_ZONES[zone_id]
    prefix = zone_id.rsplit("-", 1)[0]

    record = observation(
        formation=zone.formation,
        zone_id=zone_id,
        component_binding=f"{prefix}-{role}",
    )

    result = assess(
        snapshot(
            observations=(record,),
            memberships=(membership(record),),
        ),
        expected_references=(reference(record),),
    )

    assert result.state is State.CURRENT_REFERENCE
    denied(result)


def test_complete_twelve_zone_inventory():
    observations = []
    memberships = []
    references = []

    for number, zone_id in enumerate(SECURITY_ZONES, 1):
        zone = SECURITY_ZONES[zone_id]
        prefix = zone_id.rsplit("-", 1)[0]

        record = observation(
            number,
            formation=zone.formation,
            zone_id=zone_id,
            component_binding=f"{prefix}-ACTIVE",
        )

        observations.append(record)
        memberships.append(membership(record, number))
        references.append(reference(record, number))

    result = assess(
        snapshot(
            observations=tuple(observations),
            memberships=tuple(memberships),
        ),
        expected_references=tuple(references),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.consistent_resources == 12

    denied(result)


def test_inventory_order_independence():
    observations = tuple(observation(i) for i in range(1, 5))
    memberships = tuple(membership(number=i) for i in range(1, 5))
    references = tuple(reference(number=i) for i in range(1, 5))

    first = assess(
        snapshot(
            observations=observations,
            memberships=memberships,
        ),
        expected_references=references,
    )

    second = assess(
        snapshot(
            observations=observations[::-1],
            memberships=memberships[::-1],
        ),
        expected_references=references[::-1],
    )

    assert first == second
    denied(first)
    denied(second)


@pytest.mark.parametrize(
    "value",
    (
        "", " ", "two words", "leading ",
        "trailing ", "line\nbreak", "\x00",
        "é", "a"*257, None, True, 1, [], {},
    ),
)
def test_invalid_inventory_identity(value):
    with pytest.raises((TypeError, ValueError)):
        snapshot(inventory_id=value)


@pytest.mark.parametrize(
    "field",
    ("membership_id", "membership_binding"),
)
@pytest.mark.parametrize(
    "value",
    (
        "", " ", "two words", "line\nbreak",
        "\x00", "é", "a"*257, None, True, 1,
    ),
)
def test_invalid_membership_reference(field, value):
    with pytest.raises((TypeError, ValueError)):
        reference(**{field: value})


@pytest.mark.parametrize(
    "value",
    (0, -1, 2**63, True, False, 1.0, "2", None, [], {}),
)
def test_invalid_inventory_revision(value):
    with pytest.raises((TypeError, ValueError)):
        snapshot(inventory_revision=value)


@pytest.mark.parametrize(
    "field",
    ("membership_generation", "policy_revision"),
)
@pytest.mark.parametrize(
    "value",
    (0, -1, 2**63, True, False, 1.0, "2", None, [], {}),
)
def test_invalid_reference_revision(field, value):
    with pytest.raises((TypeError, ValueError)):
        reference(**{field: value})


@pytest.mark.parametrize(
    "field",
    ("observations", "memberships"),
)
@pytest.mark.parametrize("value", ([], {}, None, True, "record"))
def test_mutable_or_invalid_inventory_collections(field, value):
    with pytest.raises(TypeError):
        snapshot(**{field: value})


@pytest.mark.parametrize(
    "field",
    ("observations", "memberships"),
)
@pytest.mark.parametrize("value", (None, True, {}, "record"))
def test_invalid_inventory_record_type(field, value):
    with pytest.raises(TypeError):
        snapshot(**{field: (value,)})


@pytest.mark.parametrize(
    "value",
    (True, None, 0, 1, "False", [], {}),
)
def test_inventory_execution_authority_rejected(value):
    with pytest.raises(ValueError):
        snapshot(execution_authorized=value)


@pytest.mark.parametrize(
    "value",
    (None, "2026-01-01", 1, NOW.replace(tzinfo=None)),
)
def test_invalid_collection_timestamp(value):
    with pytest.raises((ValueError, TypeError)):
        snapshot(collected_at=value)


def test_collection_timestamp_normalized():
    local = timezone(timedelta(hours=5, minutes=30))
    record = snapshot(collected_at=NOW.astimezone(local))

    assert record.collected_at == NOW
    assert record.collected_at.tzinfo is timezone.utc


def test_snapshot_immutable():
    record = snapshot()

    with pytest.raises(FrozenInstanceError):
        record.inventory_id = "changed"


def test_expected_reference_immutable():
    record = reference()

    with pytest.raises(FrozenInstanceError):
        record.membership_id = "changed"


def test_assessment_immutable():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


def test_replacement_cannot_authorize_execution():
    with pytest.raises(ValueError):
        replace(snapshot(), execution_authorized=True)


def test_duplicate_expected_resource_identity():
    result = assess(
        expected_references=(
            reference(),
            reference(
                observation(topology_id="other-topology"),
                number=2,
            ),
        ),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_EXPECTED_RESOURCE_ID" in result.reason_codes
    assert result.resource_assessments == ()

    denied(result)


def test_duplicate_expected_topology_identity():
    result = assess(
        expected_references=(
            reference(),
            reference(
                observation(2, topology_id="topology-1"),
                number=2,
            ),
        ),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_EXPECTED_TOPOLOGY_ID" in result.reason_codes
    denied(result)


def test_duplicate_expected_membership_identity():
    result = assess(
        expected_references=(
            reference(),
            reference(
                number=2,
                membership_id="membership-1",
            ),
        ),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_EXPECTED_MEMBERSHIP_ID" in result.reason_codes
    denied(result)


def test_duplicate_observed_resource_identity():
    result = assess(
        snapshot(
            observations=(
                observation(),
                observation(topology_id="other-topology"),
            ),
        ),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_OBSERVED_RESOURCE_ID" in result.reason_codes
    assert result.resource_assessments == ()

    denied(result)


def test_duplicate_observed_topology_identity():
    result = assess(
        snapshot(
            observations=(
                observation(),
                observation(2, topology_id="topology-1"),
            ),
        ),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_OBSERVED_TOPOLOGY_ID" in result.reason_codes
    denied(result)


def test_duplicate_membership_resource_identity():
    result = assess(
        snapshot(
            memberships=(
                membership(),
                membership(membership_id="other-membership"),
            ),
        ),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_MEMBERSHIP_RESOURCE_ID" in result.reason_codes
    assert result.resource_assessments == ()

    denied(result)


def test_duplicate_membership_identity():
    result = assess(
        snapshot(
            memberships=(
                membership(),
                membership(
                    number=2,
                    membership_id="membership-1",
                ),
            ),
        ),
    )

    assert result.state is State.CONFLICTING
    assert "DUPLICATE_MEMBERSHIP_ID" in result.reason_codes
    denied(result)


def test_exact_duplicate_observation_not_silently_deduplicated():
    record = observation()

    result = assess(
        snapshot(observations=(record, record))
    )

    assert result.state is State.CONFLICTING
    assert result.consistent_resources == 0
    denied(result)


def test_missing_resource():
    result = assess(
        expected_references=(
            reference(),
            reference(number=2),
        ),
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.missing_resources == ("resource-2",)
    assert result.consistent_resources == 1
    denied(result)


def test_unexpected_resource():
    result = assess(
        snapshot(
            observations=(observation(), observation(2)),
            memberships=(membership(), membership(number=2)),
        ),
    )

    assert result.state is State.CONFLICTING
    assert result.unexpected_resources == ("resource-2",)
    denied(result)


def test_missing_membership():
    result = assess(snapshot(memberships=()))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert "MISSING_RESOURCE_MEMBERSHIPS" in result.reason_codes
    denied(result)


def test_orphan_membership():
    result = assess(
        snapshot(
            memberships=(membership(), membership(number=2)),
        )
    )

    assert result.state is State.CONFLICTING
    assert "MEMBERSHIP_WITHOUT_OBSERVATION" in result.reason_codes
    denied(result)


def test_empty_inventory_cannot_be_current():
    result = assess(
        snapshot(observations=(), memberships=()),
        expected_references=(),
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.consistent_resources == 0
    denied(result)


def test_membership_identity_mismatch():
    result = assess(
        snapshot(
            memberships=(
                membership(membership_id="different-membership"),
            ),
        ),
    )

    assert result.state is State.CONFLICTING
    assert result.resource_assessments[0][2] == (
        "MEMBERSHIP_ID_MISMATCH",
    )

    denied(result)


def test_inventory_identity_mismatch():
    result = assess(
        expected_inventory_id="different-inventory",
    )

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize(
    "revision,expected",
    (
        (1, State.STALE),
        (2, State.CURRENT_REFERENCE),
        (3, State.CONFLICTING),
    ),
)
def test_inventory_revision_assessment(revision, expected):
    result = assess(snapshot(inventory_revision=revision))

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize("seconds", (0, 1, 59, 60))
def test_current_collection_boundary(seconds):
    collected = NOW-timedelta(seconds=seconds)

    observed = observation(observed_at=collected)
    member = membership(observed_at=collected)

    result = assess(
        snapshot(
            collected_at=collected,
            observations=(observed,),
            memberships=(member,),
        ),
    )

    assert result.state is State.CURRENT_REFERENCE
    denied(result)


@pytest.mark.parametrize("seconds", (61, 120, 86400))
def test_stale_collection(seconds):
    collected = NOW-timedelta(seconds=seconds)

    result = assess(
        snapshot(
            collected_at=collected,
            observations=(
                observation(observed_at=collected),
            ),
            memberships=(
                membership(observed_at=collected),
            ),
        ),
    )

    assert result.state is State.STALE
    assert "STALE_INVENTORY_COLLECTION" in result.reason_codes
    denied(result)


@pytest.mark.parametrize("seconds", (1, 60, 86400))
def test_future_collection(seconds):
    result = assess(
        snapshot(collected_at=NOW+timedelta(seconds=seconds)),
    )

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("kind", ("observation", "membership"))
def test_resource_observed_after_collection(kind):
    collected = NOW-timedelta(seconds=1)

    observed = observation(
        observed_at=NOW if kind == "observation" else collected
    )

    member = membership(
        observed_at=NOW if kind == "membership" else collected
    )

    result = assess(
        snapshot(
            collected_at=collected,
            observations=(observed,),
            memberships=(member,),
        ),
    )

    assert result.state is State.REJECTED
    assert "OBSERVATION_AFTER_COLLECTION" in result.reason_codes

    denied(result)


@pytest.mark.parametrize(
    "field",
    (
        "topology_id",
        "resource_type",
        "namespace_reference",
        "interface_reference",
        "network_address_reference",
        "policy_reference",
        "ownership_reference",
        "observation_reference",
    ),
)
def test_resource_reference_conflicts(field):
    result = assess(
        snapshot(
            observations=(
                observation(**{field: "changed-reference"}),
            ),
        ),
    )

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize(
    "changes",
    (
        {"binding_reference": "different-binding"},
        {"component_id": "L2-PRIMARY-STANDBY"},
        {"zone_id": "L2-PRIMARY-Z02"},
        {
            "formation": Formation.SECONDARY,
            "zone_id": "L2-SECONDARY-Z01",
            "component_id": "L2-SECONDARY-ACTIVE",
        },
    ),
)
def test_membership_binding_conflicts(changes):
    result = assess(
        snapshot(
            memberships=(membership(**changes),),
        ),
    )

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize(
    "field,value,expected",
    (
        ("membership_generation", 1, State.STALE),
        ("membership_generation", 3, State.CONFLICTING),
        ("policy_revision", 1, State.STALE),
        ("policy_revision", 3, State.CONFLICTING),
    ),
)
def test_membership_revision_consistency(field, value, expected):
    result = assess(
        snapshot(
            memberships=(
                membership(**{field: value}),
            ),
        ),
    )

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize(
    "observed,expected,member",
    tuple(product(Verification, repeat=3)),
)
def test_all_evidence_state_combinations(
    observed, expected, member
):
    result = assess(
        snapshot(
            observations=(
                observation(verification_state=observed),
            ),
            memberships=(
                membership(verification_state=member),
            ),
        ),
        expected_references=(
            reference(
                observation(verification_state=expected),
            ),
        ),
    )

    denied(result)

    if result.state is State.CURRENT_REFERENCE:
        assert observed == expected == member == Verification.VERIFIED

    if observed == expected == member == Verification.VERIFIED:
        assert result.state is State.CURRENT_REFERENCE


@pytest.mark.parametrize(
    "inventory_revision,topology_revision,generation,policy_revision",
    tuple(product((1, 2, 3), repeat=4)),
)
def test_all_revision_combinations(
    inventory_revision,
    topology_revision,
    generation,
    policy_revision,
):
    result = assess(
        snapshot(
            inventory_revision=inventory_revision,
            observations=(
                observation(topology_revision=topology_revision),
            ),
            memberships=(
                membership(
                    membership_generation=generation,
                    policy_revision=policy_revision,
                ),
            ),
        ),
    )

    denied(result)

    if result.state is State.CURRENT_REFERENCE:
        assert (
            inventory_revision
            == topology_revision
            == generation
            == policy_revision
            == 2
        )

    if (
        inventory_revision
        == topology_revision
        == generation
        == policy_revision
        == 2
    ):
        assert result.state is State.CURRENT_REFERENCE


@pytest.mark.parametrize(
    "maximum_age",
    (
        timedelta(0),
        timedelta(seconds=-1),
        timedelta(days=2),
        None, True, 60, "60",
    ),
)
def test_invalid_inventory_evidence_age(maximum_age):
    with pytest.raises((TypeError, ValueError)):
        assess(maximum_age=maximum_age)


@pytest.mark.parametrize(
    "value",
    (None, True, {}, [], "reference"),
)
def test_invalid_expected_references(value):
    with pytest.raises(TypeError):
        assess(expected_references=value)


@pytest.mark.parametrize(
    "value",
    (None, True, {}, "reference"),
)
def test_invalid_reference_record(value):
    with pytest.raises(TypeError):
        reference(observation=value)


def test_inventory_size_limit():
    with pytest.raises(ValueError):
        snapshot(
            observations=(observation(),)*(MAX_INVENTORY_RECORDS+1),
        )


def test_membership_size_limit():
    with pytest.raises(ValueError):
        snapshot(
            memberships=(membership(),)*(MAX_INVENTORY_RECORDS+1),
        )


def test_expected_reference_size_limit():
    with pytest.raises(ValueError):
        assess(
            expected_references=(reference(),)*(MAX_INVENTORY_RECORDS+1),
        )


def test_inventory_size_boundary():
    records = (observation(),)*MAX_INVENTORY_RECORDS
    result = snapshot(observations=records)

    assert len(result.observations) == MAX_INVENTORY_RECORDS


def test_rejection_precedence_over_conflict():
    result = assess(
        snapshot(
            inventory_id="different-inventory",
            collected_at=NOW+timedelta(seconds=1),
        ),
    )

    assert result.state is State.REJECTED
    denied(result)


def test_conflict_precedence_over_staleness():
    result = assess(
        snapshot(
            inventory_id="different-inventory",
            inventory_revision=1,
        ),
    )

    assert result.state is State.CONFLICTING
    denied(result)


def test_missing_and_unexpected_resources():
    result = assess(
        snapshot(
            observations=(observation(2),),
            memberships=(membership(number=2),),
        ),
    )

    assert result.state is State.CONFLICTING
    assert result.missing_resources == ("resource-1",)
    assert result.unexpected_resources == ("resource-2",)
    denied(result)


def test_current_inventory_is_not_live_verification():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert result.reason_codes == (
        "SUPPLIED_INVENTORY_REFERENCES_CONSISTENT",
    )

    denied(result)


@pytest.mark.parametrize("value", (None, True, {}, "snapshot"))
def test_invalid_snapshot_objects(value):
    with pytest.raises(TypeError):
        assess_inventory(
            value,
            expected_inventory_id="inventory-001",
            expected_inventory_revision=2,
            expected_references=(reference(),),
            evaluated_at=NOW,
            maximum_age=timedelta(seconds=60),
        )


@pytest.mark.parametrize(
    "value",
    (0, -1, True, None, "2", 2**63),
)
def test_invalid_expected_inventory_revision(value):
    with pytest.raises((ValueError, TypeError)):
        assess(expected_inventory_revision=value)


def test_naive_evaluation_timestamp():
    with pytest.raises(ValueError):
        assess(evaluated_at=NOW.replace(tzinfo=None))


def test_expected_inventory_identity_validation():
    with pytest.raises(ValueError):
        assess(expected_inventory_id="invalid identity")


def test_maximum_age_boundary():
    collected = NOW-timedelta(days=1)

    result = assess(
        snapshot(
            collected_at=collected,
            observations=(
                observation(observed_at=collected),
            ),
            memberships=(
                membership(observed_at=collected),
            ),
        ),
        maximum_age=timedelta(days=1),
    )

    assert result.state is State.CURRENT_REFERENCE
    denied(result)
