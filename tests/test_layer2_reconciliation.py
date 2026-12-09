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
    InventoryReference,
    TopologyInventorySnapshot,
)

from backend.app.core.layer2_reconciliation import (
    ChangeKind,
    ReconciliationState as State,
    reconcile_inventory,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
BEFORE = NOW-timedelta(seconds=10)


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
        "observed_at": BEFORE,
        "verification_state": Verification.VERIFIED,
        "execution_authorized": False,
    }

    values.update(changes)

    return TopologyObservation(**values)


def membership(record, number=1, **changes):
    values = {
        "membership_id": f"membership-{number}",
        "resource_id": record.resource_id,
        "formation": record.formation,
        "zone_id": record.zone_id,
        "component_id": record.component_binding,
        "binding_reference": f"binding-{number}",
        "policy_revision": 2,
        "observed_at": record.observed_at,
        "evidence_reference": f"evidence-{number}",
        "verification_state": Verification.VERIFIED,
        "membership_generation": 2,
        "execution_authorized": False,
    }

    values.update(changes)

    return ZoneMembership(**values)


def snapshot(
    observations=None,
    memberships=None,
    revision=2,
    collected_at=BEFORE,
    inventory_id="inventory-001",
):
    if observations is None:
        observations = (observation(),)

    if memberships is None:
        memberships = tuple(
            membership(record, number)
            for number, record in enumerate(observations, 1)
        )

    return TopologyInventorySnapshot(
        inventory_id=inventory_id,
        inventory_revision=revision,
        collected_at=collected_at,
        observations=observations,
        memberships=memberships,
    )


def references(record):
    members = {
        member.resource_id: member
        for member in record.memberships
    }

    return tuple(
        InventoryReference(
            observation=item,
            membership_id=members[item.resource_id].membership_id,
            membership_binding=members[item.resource_id].binding_reference,
            membership_generation=members[item.resource_id].membership_generation,
            policy_revision=members[item.resource_id].policy_revision,
        )
        for item in record.observations
        if item.resource_id in members
    )


def assess(previous=None, current=None, **changes):
    if previous is None:
        previous = snapshot()

    if current is None:
        current = snapshot(collected_at=NOW)

    values = {
        "expected_inventory_id": "inventory-001",
        "expected_previous_revision": previous.inventory_revision,
        "expected_current_revision": current.inventory_revision,
        "previous_references": references(previous),
        "current_references": references(current),
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    values.update(changes)

    return reconcile_inventory(previous, current, **values)


def denied(result):
    assert result.execution_authorized is False
    assert result.communication_authorized is False
    assert result.live_topology_verified is False
    assert result.automatic_reconciliation_authorized is False

    for change in result.changes:
        assert change.execution_authorized is False


def test_unchanged_reference():
    result = assess()

    assert result.state is State.UNCHANGED_REFERENCE
    assert result.changes == ()
    denied(result)


def test_identical_snapshot_reassessment():
    record = snapshot()

    result = assess(record, record)

    assert result.state is State.UNCHANGED_REFERENCE
    denied(result)


def test_timestamp_refresh_is_not_resource_change():
    current = snapshot(
        observations=(observation(observed_at=NOW),),
        collected_at=NOW,
    )

    result = assess(current=current)

    assert result.state is State.UNCHANGED_REFERENCE
    assert result.changes == ()
    denied(result)


def test_inventory_revision_only_advance():
    result = assess(
        current=snapshot(revision=3, collected_at=NOW)
    )

    assert result.state is State.ADVANCED_REFERENCE
    assert result.changes == ()
    denied(result)


def test_inventory_revision_regression():
    result = assess(
        current=snapshot(revision=1, collected_at=NOW)
    )

    assert result.state is State.CONFLICTING
    assert "INVENTORY_REVISION_REGRESSION" in result.reason_codes
    denied(result)


def test_collection_timestamp_regression():
    earlier = BEFORE-timedelta(seconds=1)

    current = snapshot(
        observations=(observation(observed_at=earlier),),
        collected_at=earlier,
    )

    result = assess(current=current)

    assert result.state is State.CONFLICTING
    assert "COLLECTION_TIME_REGRESSION" in result.reason_codes
    denied(result)


def test_inventory_identity_change():
    result = assess(
        current=snapshot(
            collected_at=NOW,
            inventory_id="different-inventory",
        ),
    )

    assert result.state is State.CONFLICTING
    denied(result)


def test_revision_advance_requires_collection_advance():
    result = assess(
        current=snapshot(revision=3, collected_at=BEFORE)
    )

    assert result.state is State.CONFLICTING
    denied(result)


def test_resource_addition():
    current = snapshot(
        observations=(observation(), observation(2)),
        revision=3,
        collected_at=NOW,
    )

    result = assess(current=current)

    assert result.state is State.CHANGE_DETECTED
    assert result.added_resources == ("resource-2",)
    assert result.removed_resources == ()
    assert result.modified_resources == ()
    assert result.changes[0].kind is ChangeKind.ADDED
    denied(result)


def test_resource_removal():
    previous = snapshot(
        observations=(observation(), observation(2)),
    )

    current = snapshot(revision=3, collected_at=NOW)

    result = assess(previous, current)

    assert result.state is State.CHANGE_DETECTED
    assert result.removed_resources == ("resource-2",)
    assert result.changes[0].kind is ChangeKind.REMOVED
    denied(result)


def test_added_resource_without_inventory_revision():
    current = snapshot(
        observations=(observation(), observation(2)),
        collected_at=NOW,
    )

    result = assess(current=current)

    assert result.state is State.CONFLICTING
    assert (
        "CHANGE_WITHOUT_INVENTORY_REVISION_ADVANCE"
        in result.reason_codes
    )
    denied(result)


def test_removed_resource_without_inventory_revision():
    previous = snapshot(
        observations=(observation(), observation(2)),
    )

    result = assess(
        previous,
        snapshot(collected_at=NOW),
    )

    assert result.state is State.CONFLICTING
    denied(result)


def test_resource_change_without_collection_advance():
    current = snapshot(
        observations=(observation(), observation(2)),
        revision=3,
    )

    result = assess(current=current)

    assert result.state is State.CONFLICTING
    assert (
        "CHANGE_WITHOUT_COLLECTION_TIME_ADVANCE"
        in result.reason_codes
    )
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
@pytest.mark.parametrize("advance", (False, True))
def test_topology_reference_change(field, advance):
    changed = observation(
        topology_revision=3 if advance else 2,
        **{field: "changed-reference"},
    )

    current = snapshot(
        observations=(changed,),
        revision=3,
        collected_at=NOW,
    )

    result = assess(current=current)

    assert result.modified_resources == ("resource-1",)
    assert field in result.changes[0].topology_fields

    if advance:
        assert result.state is State.CHANGE_DETECTED

    else:
        assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize(
    "field,value",
    (
        ("membership_id", "changed-membership"),
        ("binding_reference", "changed-binding"),
        ("policy_revision", 3),
        ("evidence_reference", "changed-evidence"),
    ),
)
@pytest.mark.parametrize("advance", (False, True))
def test_membership_reference_change(field, value, advance):
    record = observation()

    member = membership(
        record,
        membership_generation=3 if advance else 2,
        **{field: value},
    )

    current = snapshot(
        observations=(record,),
        memberships=(member,),
        revision=3,
        collected_at=NOW,
    )

    result = assess(current=current)

    assert result.modified_resources == ("resource-1",)
    assert field in result.changes[0].membership_fields

    if advance:
        assert result.state is State.CHANGE_DETECTED

    else:
        assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("zone_id", tuple(SECURITY_ZONES))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
def test_formation_zone_component_transitions(zone_id, role):
    zone = SECURITY_ZONES[zone_id]
    prefix = zone_id.rsplit("-", 1)[0]

    changed = observation(
        formation=zone.formation,
        zone_id=zone_id,
        component_binding=f"{prefix}-{role}",
        topology_revision=3,
    )

    member = membership(
        changed,
        membership_generation=3,
    )

    result = assess(
        current=snapshot(
            observations=(changed,),
            memberships=(member,),
            revision=3,
            collected_at=NOW,
        ),
    )

    assert result.state is State.CHANGE_DETECTED
    assert result.modified_resources == ("resource-1",)

    expected_boundary_change = zone_id != "L2-PRIMARY-Z01"

    assert (
        result.changes[0].formation_or_zone_changed
        is expected_boundary_change
    )

    denied(result)


def test_topology_revision_regression():
    current = snapshot(
        observations=(observation(topology_revision=1),),
        revision=3,
        collected_at=NOW,
    )

    result = assess(current=current)

    assert result.state is State.CONFLICTING
    assert (
        "TOPOLOGY_REVISION_REGRESSION:resource-1"
        in result.reason_codes
    )
    denied(result)


@pytest.mark.parametrize(
    "field,reason",
    (
        (
            "membership_generation",
            "MEMBERSHIP_GENERATION_REGRESSION:resource-1",
        ),
        (
            "policy_revision",
            "POLICY_REVISION_REGRESSION:resource-1",
        ),
    ),
)
def test_membership_revision_regression(field, reason):
    member = membership(
        observation(),
        **{field: 1},
    )

    current = snapshot(
        memberships=(member,),
        revision=3,
        collected_at=NOW,
    )

    result = assess(current=current)

    assert result.state is State.CONFLICTING
    assert reason in result.reason_codes
    denied(result)


def test_topology_observation_time_regression():
    older = BEFORE-timedelta(seconds=1)

    current = snapshot(
        observations=(observation(observed_at=older),),
        revision=3,
        collected_at=NOW,
    )

    result = assess(current=current)

    assert result.state is State.CONFLICTING
    assert (
        "TOPOLOGY_OBSERVATION_TIME_REGRESSION:resource-1"
        in result.reason_codes
    )
    denied(result)


def test_membership_observation_time_regression():
    member = membership(
        observation(),
        observed_at=BEFORE-timedelta(seconds=1),
    )

    result = assess(
        current=snapshot(
            memberships=(member,),
            revision=3,
            collected_at=NOW,
        ),
    )

    assert result.state is State.CONFLICTING
    assert (
        "MEMBERSHIP_OBSERVATION_TIME_REGRESSION:resource-1"
        in result.reason_codes
    )
    denied(result)


@pytest.mark.parametrize("side", ("previous", "current"))
def test_duplicate_observation_blocks_comparison(side):
    duplicate = snapshot(
        observations=(observation(), observation()),
        memberships=(membership(observation()),),
    )

    normal = snapshot()

    if side == "previous":
        result = assess(duplicate, normal)

    else:
        result = assess(normal, duplicate)

    assert result.state is State.CONFLICTING
    assert result.changes == ()
    denied(result)


@pytest.mark.parametrize("side", ("previous", "current"))
def test_missing_membership_blocks_comparison(side):
    incomplete = snapshot(memberships=())
    normal = snapshot()

    if side == "previous":
        result = assess(
            incomplete,
            normal,
            previous_references=references(normal),
        )

    else:
        result = assess(
            normal,
            incomplete,
            current_references=references(normal),
        )

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.changes == ()
    denied(result)


@pytest.mark.parametrize("side", ("previous", "current"))
def test_empty_inventory_does_not_establish_removal(side):
    empty = snapshot(observations=(), memberships=())

    if side == "previous":
        result = assess(empty, snapshot())

    else:
        result = assess(snapshot(), empty)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.changes == ()
    denied(result)


def test_future_collection_rejected():
    result = assess(
        current=snapshot(
            collected_at=NOW+timedelta(seconds=1),
        ),
    )

    assert result.state is State.REJECTED
    assert result.changes == ()
    denied(result)


def test_stale_previous_snapshot():
    old = NOW-timedelta(seconds=61)

    previous = snapshot(
        observations=(observation(observed_at=old),),
        collected_at=old,
    )

    result = assess(previous=previous)

    assert result.state is State.STALE
    assert result.changes == ()
    denied(result)


@pytest.mark.parametrize(
    "previous_state,current_state",
    tuple(product(Verification, repeat=2)),
)
def test_all_topology_evidence_combinations(
    previous_state,
    current_state,
):
    previous = snapshot(
        observations=(
            observation(verification_state=previous_state),
        ),
    )

    current = snapshot(
        observations=(
            observation(verification_state=current_state),
        ),
        collected_at=NOW,
    )

    result = assess(previous, current)

    denied(result)

    if (
        previous_state == Verification.VERIFIED
        and current_state == Verification.VERIFIED
    ):
        assert result.state is State.UNCHANGED_REFERENCE

    else:
        assert result.state not in {
            State.UNCHANGED_REFERENCE,
            State.ADVANCED_REFERENCE,
            State.CHANGE_DETECTED,
        }

        assert result.changes == ()


@pytest.mark.parametrize(
    "previous_state,current_state",
    tuple(product(Verification, repeat=2)),
)
def test_all_membership_evidence_combinations(
    previous_state,
    current_state,
):
    previous = snapshot(
        memberships=(
            membership(
                observation(),
                verification_state=previous_state,
            ),
        ),
    )

    current = snapshot(
        memberships=(
            membership(
                observation(),
                verification_state=current_state,
            ),
        ),
        collected_at=NOW,
    )

    result = assess(previous, current)

    denied(result)

    if (
        previous_state == Verification.VERIFIED
        and current_state == Verification.VERIFIED
    ):
        assert result.state is State.UNCHANGED_REFERENCE

    else:
        assert result.state not in {
            State.UNCHANGED_REFERENCE,
            State.ADVANCED_REFERENCE,
            State.CHANGE_DETECTED,
        }


@pytest.mark.parametrize(
    "previous_revision,current_revision",
    tuple(product((1, 2, 3), repeat=2)),
)
def test_inventory_revision_combinations(
    previous_revision,
    current_revision,
):
    previous = snapshot(revision=previous_revision)

    current = snapshot(
        revision=current_revision,
        collected_at=NOW,
    )

    result = assess(previous, current)

    if current_revision < previous_revision:
        expected = State.CONFLICTING

    elif current_revision > previous_revision:
        expected = State.ADVANCED_REFERENCE

    else:
        expected = State.UNCHANGED_REFERENCE

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize(
    "topology_revision,generation,policy_revision",
    tuple(product((1, 2, 3), repeat=3)),
)
def test_resource_revision_combinations(
    topology_revision,
    generation,
    policy_revision,
):
    changed = observation(
        topology_revision=topology_revision,
    )

    member = membership(
        changed,
        membership_generation=generation,
        policy_revision=policy_revision,
    )

    current = snapshot(
        observations=(changed,),
        memberships=(member,),
        revision=3,
        collected_at=NOW,
    )

    result = assess(current=current)

    denied(result)

    if (
        topology_revision < 2
        or generation < 2
        or policy_revision < 2
        or (policy_revision != 2 and generation == 2)
    ):
        assert result.state is State.CONFLICTING

    elif topology_revision == generation == policy_revision == 2:
        assert result.state is State.ADVANCED_REFERENCE

    else:
        assert result.state is State.CHANGE_DETECTED


def test_deterministic_change_ordering():
    previous = snapshot(
        observations=(observation(1), observation(2)),
        memberships=(
            membership(observation(1), 1),
            membership(observation(2), 2),
        ),
    )

    current = snapshot(
        observations=(observation(2), observation(3)),
        memberships=(
            membership(observation(2), 2),
            membership(observation(3), 3),
        ),
        revision=3,
        collected_at=NOW,
    )

    first = assess(previous, current)

    second = assess(
        replace(
            previous,
            observations=previous.observations[::-1],
            memberships=previous.memberships[::-1],
        ),
        replace(
            current,
            observations=current.observations[::-1],
            memberships=current.memberships[::-1],
        ),
    )

    assert first == second
    assert first.removed_resources == ("resource-1",)
    assert first.added_resources == ("resource-3",)

    denied(first)
    denied(second)


@pytest.mark.parametrize(
    "value",
    (None, True, {}, [], "snapshot"),
)
@pytest.mark.parametrize("side", ("previous", "current"))
def test_invalid_snapshot_type(value, side):
    normal = snapshot()

    values = {
        "expected_inventory_id": "inventory-001",
        "expected_previous_revision": 2,
        "expected_current_revision": 2,
        "previous_references": references(normal),
        "current_references": references(normal),
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    with pytest.raises(TypeError):
        if side == "previous":
            reconcile_inventory(value, normal, **values)

        else:
            reconcile_inventory(normal, value, **values)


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
def test_invalid_evidence_age(value):
    with pytest.raises((TypeError, ValueError)):
        assess(maximum_age=value)


@pytest.mark.parametrize(
    "field",
    (
        "expected_previous_revision",
        "expected_current_revision",
    ),
)
@pytest.mark.parametrize(
    "value",
    (0, -1, True, None, "2", 2**63),
)
def test_invalid_expected_revision(field, value):
    with pytest.raises((TypeError, ValueError)):
        assess(**{field: value})


def test_naive_evaluation_timestamp():
    with pytest.raises(ValueError):
        assess(evaluated_at=NOW.replace(tzinfo=None))


def test_assessment_immutable():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


def test_change_record_immutable():
    current = snapshot(
        observations=(observation(), observation(2)),
        revision=3,
        collected_at=NOW,
    )

    result = assess(current=current)

    with pytest.raises(FrozenInstanceError):
        result.changes[0].resource_id = "different-resource"


def test_rejected_evidence_precedes_chronology_conflict():
    current = snapshot(
        revision=1,
        collected_at=NOW+timedelta(seconds=1),
    )

    result = assess(current=current)

    assert result.state is State.REJECTED
    denied(result)


def test_conflicting_evidence_precedes_staleness():
    old = NOW-timedelta(seconds=61)

    previous = snapshot(
        observations=(observation(observed_at=old),),
        collected_at=old,
    )

    current = snapshot(
        inventory_id="different-inventory",
        collected_at=NOW,
    )

    result = assess(previous, current)

    assert result.state is State.CONFLICTING
    denied(result)


def test_no_automatic_network_changes():
    current = snapshot(
        observations=(observation(), observation(2)),
        revision=3,
        collected_at=NOW,
    )

    result = assess(current=current)

    assert result.state is State.CHANGE_DETECTED
    assert result.added_resources == ("resource-2",)
    denied(result)
