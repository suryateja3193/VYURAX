"""Cross-module Layer 2 offline acceptance tests.

All topology, membership and inventory evidence is synthetic.
No operating-system resources or network changes are involved.
"""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import (
    Formation,
    SECURITY_ZONES,
    DEFAULT_DENY_MATRIX,
    component_matches_zone,
    reference_decision,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
    MembershipAssessmentState,
    ZoneMembership,
    assess_membership,
)

from backend.app.core.layer2_topology import (
    TopologyObservation,
    TopologyAssessmentState,
    assess_topology,
)

from backend.app.core.layer2_inventory import (
    InventoryReference,
    InventoryState,
    TopologyInventorySnapshot,
    assess_inventory,
)

from backend.app.core.layer2_reconciliation import (
    ChangeKind,
    ReconciliationState,
    reconcile_inventory,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
BEFORE = NOW-timedelta(seconds=10)
MAX_AGE = timedelta(seconds=60)


def build_resource(
    number,
    zone_id,
    role="ACTIVE",
    revision=2,
    generation=2,
    policy_revision=2,
    observed_at=BEFORE,
    topology_state=Verification.VERIFIED,
    membership_state=Verification.VERIFIED,
):
    zone = SECURITY_ZONES[zone_id]
    prefix = zone_id.rsplit("-", 1)[0]
    component = f"{prefix}-{role}"

    observation = TopologyObservation(
        topology_id=f"topology-{number}",
        topology_revision=revision,
        formation=zone.formation,
        zone_id=zone_id,
        resource_id=f"resource-{number}",
        resource_type="INTERFACE",
        component_binding=component,
        namespace_reference=f"namespace-{number}",
        interface_reference=f"interface-{number}",
        network_address_reference=f"address-{number}",
        policy_reference=f"policy-{policy_revision}",
        ownership_reference=f"ownership-{number}",
        observation_reference=f"observation-{number}",
        observed_at=observed_at,
        verification_state=topology_state,
    )

    membership = ZoneMembership(
        membership_id=f"membership-{number}",
        resource_id=observation.resource_id,
        formation=zone.formation,
        zone_id=zone_id,
        component_id=component,
        binding_reference=f"binding-{number}",
        policy_revision=policy_revision,
        observed_at=observed_at,
        evidence_reference=f"evidence-{number}",
        verification_state=membership_state,
        membership_generation=generation,
    )

    expected = InventoryReference(
        observation=observation,
        membership_id=membership.membership_id,
        membership_binding=membership.binding_reference,
        membership_generation=generation,
        policy_revision=policy_revision,
    )

    return observation, membership, expected


def build_snapshot(resources, revision=2, collected_at=BEFORE):
    return TopologyInventorySnapshot(
        inventory_id="integration-inventory",
        inventory_revision=revision,
        collected_at=collected_at,
        observations=tuple(item[0] for item in resources),
        memberships=tuple(item[1] for item in resources),
    )


def expected_references(resources):
    return tuple(item[2] for item in resources)


def inventory_result(snapshot, resources, revision=2):
    return assess_inventory(
        snapshot,
        expected_inventory_id="integration-inventory",
        expected_inventory_revision=revision,
        expected_references=expected_references(resources),
        evaluated_at=NOW,
        maximum_age=MAX_AGE,
    )


def reconciliation_result(
    previous,
    current,
    previous_resources,
    current_resources,
    previous_revision=2,
    current_revision=2,
):
    return reconcile_inventory(
        previous,
        current,
        expected_inventory_id="integration-inventory",
        expected_previous_revision=previous_revision,
        expected_current_revision=current_revision,
        previous_references=expected_references(previous_resources),
        current_references=expected_references(current_resources),
        evaluated_at=NOW,
        maximum_age=MAX_AGE,
    )


def assert_no_authority(result):
    assert result.communication_authorized is False
    assert result.execution_authorized is False


def assert_reconciliation_no_authority(result):
    assert_no_authority(result)
    assert result.live_topology_verified is False
    assert result.automatic_reconciliation_authorized is False

    for change in result.changes:
        assert change.execution_authorized is False


def assert_reference_deny(source, destination):
    decision = reference_decision(source, destination)

    assert decision.value == "DENY"


def test_architectural_zone_inventory():
    assert len(SECURITY_ZONES) == 12
    assert len(DEFAULT_DENY_MATRIX) == 144

    primary = {
        zone.zone_id for zone in SECURITY_ZONES.values()
        if zone.formation == Formation.PRIMARY
    }

    secondary = {
        zone.zone_id for zone in SECURITY_ZONES.values()
        if zone.formation == Formation.SECONDARY
    }

    assert len(primary) == 6
    assert len(secondary) == 6
    assert primary.isdisjoint(secondary)


@pytest.mark.parametrize(
    "source_zone,destination_zone",
    tuple(product(SECURITY_ZONES, repeat=2)),
)
def test_reference_consistency_never_overrides_default_deny(
    source_zone,
    destination_zone,
):
    resources = (
        build_resource(1, source_zone),
        build_resource(2, destination_zone),
    )

    previous = build_snapshot(resources)

    current = build_snapshot(
        resources,
        collected_at=NOW,
    )

    assessed = inventory_result(previous, resources)

    assert assessed.state is InventoryState.CURRENT_REFERENCE
    assert assessed.consistent_resources == 2
    assert assessed.live_inventory_verified is False
    assert_no_authority(assessed)

    reconciled = reconciliation_result(
        previous,
        current,
        resources,
        resources,
    )

    assert reconciled.state is ReconciliationState.UNCHANGED_REFERENCE
    assert_reconciliation_no_authority(reconciled)

    assert_reference_deny(source_zone, destination_zone)


@pytest.mark.parametrize("zone_id", tuple(SECURITY_ZONES))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
def test_complete_resource_reference_chain(zone_id, role):
    observation, membership, expected = build_resource(
        1, zone_id, role,
    )

    assert component_matches_zone(
        observation.component_binding,
        zone_id,
    )

    member_result = assess_membership(
        membership,
        expected_resource_id=observation.resource_id,
        expected_formation=observation.formation,
        expected_zone_id=zone_id,
        expected_component_id=observation.component_binding,
        expected_binding_reference=expected.membership_binding,
        expected_policy_revision=expected.policy_revision,
        expected_generation=expected.membership_generation,
        evaluated_at=NOW,
        maximum_age=MAX_AGE,
    )

    assert member_result.state is MembershipAssessmentState.CURRENT_REFERENCE
    assert_no_authority(member_result)

    topology_result = assess_topology(
        observation,
        expected=expected.observation,
        membership=membership,
        expected_membership_binding=expected.membership_binding,
        expected_membership_generation=expected.membership_generation,
        expected_policy_revision=expected.policy_revision,
        evaluated_at=NOW,
        maximum_age=MAX_AGE,
    )

    assert topology_result.state is TopologyAssessmentState.CURRENT_REFERENCE
    assert topology_result.live_topology_verified is False
    assert_no_authority(topology_result)

    resources = ((observation, membership, expected),)

    snapshot = build_snapshot(resources)

    assessed = inventory_result(snapshot, resources)

    assert assessed.state is InventoryState.CURRENT_REFERENCE
    assert assessed.consistent_resources == 1
    assert_no_authority(assessed)

    reconciled = reconciliation_result(
        snapshot,
        snapshot,
        resources,
        resources,
    )

    assert reconciled.state is ReconciliationState.UNCHANGED_REFERENCE
    assert_reconciliation_no_authority(reconciled)

    assert_reference_deny(zone_id, zone_id)


@pytest.mark.parametrize(
    "source_zone,destination_zone",
    tuple(product(SECURITY_ZONES, repeat=2)),
)
def test_zone_transition_remains_an_offline_reference_change(
    source_zone,
    destination_zone,
):
    previous_resources = (
        build_resource(1, source_zone),
    )

    current_resources = (
        build_resource(
            1,
            destination_zone,
            revision=3,
            generation=3,
            observed_at=NOW,
        ),
    )

    previous = build_snapshot(previous_resources)

    current = build_snapshot(
        current_resources,
        revision=3,
        collected_at=NOW,
    )

    result = reconciliation_result(
        previous,
        current,
        previous_resources,
        current_resources,
        current_revision=3,
    )

    assert result.state is ReconciliationState.CHANGE_DETECTED
    assert result.modified_resources == ("resource-1",)
    assert len(result.changes) == 1

    change = result.changes[0]

    assert change.kind is ChangeKind.MODIFIED
    assert change.formation_or_zone_changed == (
        source_zone != destination_zone
    )

    assert_reconciliation_no_authority(result)

    assert_reference_deny(source_zone, destination_zone)
    assert_reference_deny(destination_zone, source_zone)


@pytest.mark.parametrize(
    "topology_state,membership_state",
    tuple(product(Verification, repeat=2)),
)
def test_evidence_state_propagation(
    topology_state,
    membership_state,
):
    previous_resources = (
        build_resource(1, "L2-PRIMARY-Z01"),
    )

    current_resources = (
        build_resource(
            1,
            "L2-PRIMARY-Z01",
            topology_state=topology_state,
            membership_state=membership_state,
            observed_at=NOW,
        ),
    )

    previous = build_snapshot(previous_resources)

    current = build_snapshot(
        current_resources,
        collected_at=NOW,
    )

    assessed = inventory_result(
        current,
        current_resources,
    )

    result = reconciliation_result(
        previous,
        current,
        previous_resources,
        current_resources,
    )

    if topology_state == membership_state == Verification.VERIFIED:
        assert assessed.state is InventoryState.CURRENT_REFERENCE
        assert result.state is ReconciliationState.UNCHANGED_REFERENCE

    else:
        assert assessed.state is not InventoryState.CURRENT_REFERENCE

        assert result.state not in {
            ReconciliationState.UNCHANGED_REFERENCE,
            ReconciliationState.ADVANCED_REFERENCE,
            ReconciliationState.CHANGE_DETECTED,
        }

        assert result.changes == ()

    assert_no_authority(assessed)
    assert_reconciliation_no_authority(result)

    assert_reference_deny(
        "L2-PRIMARY-Z01",
        "L2-SECONDARY-Z01",
    )


@pytest.mark.parametrize("zone_id", tuple(SECURITY_ZONES))
@pytest.mark.parametrize(
    "failure",
    (
        "missing-membership",
        "duplicate-observation",
        "duplicate-membership",
        "stale-collection",
        "future-collection",
        "unexpected-resource",
    ),
)
def test_invalid_inventory_cannot_become_current(zone_id, failure):
    resources = (build_resource(1, zone_id),)

    previous = build_snapshot(resources)
    current = build_snapshot(resources, collected_at=NOW)

    if failure == "missing-membership":
        current = replace(current, memberships=())

    elif failure == "duplicate-observation":
        current = replace(
            current,
            observations=current.observations*2,
        )

    elif failure == "duplicate-membership":
        current = replace(
            current,
            memberships=current.memberships*2,
        )

    elif failure == "stale-collection":
        old = NOW-timedelta(seconds=61)

        observed = replace(
            current.observations[0],
            observed_at=old,
        )

        member = replace(
            current.memberships[0],
            observed_at=old,
        )

        current = replace(
            current,
            collected_at=old,
            observations=(observed,),
            memberships=(member,),
        )

    elif failure == "future-collection":
        current = replace(
            current,
            collected_at=NOW+timedelta(seconds=1),
        )

    elif failure == "unexpected-resource":
        extra = build_resource(2, zone_id)

        current = replace(
            current,
            observations=current.observations+(extra[0],),
            memberships=current.memberships+(extra[1],),
        )

    assessed = inventory_result(current, resources)

    assert assessed.state is not InventoryState.CURRENT_REFERENCE
    assert_no_authority(assessed)

    result = reconciliation_result(
        previous,
        current,
        resources,
        resources,
    )

    assert result.state not in {
        ReconciliationState.UNCHANGED_REFERENCE,
        ReconciliationState.ADVANCED_REFERENCE,
        ReconciliationState.CHANGE_DETECTED,
    }

    assert result.changes == ()
    assert_reconciliation_no_authority(result)

    assert_reference_deny(zone_id, zone_id)


def test_full_two_formation_inventory():
    resources = tuple(
        build_resource(number, zone_id, role)
        for number, (zone_id, role) in enumerate(
            product(SECURITY_ZONES, ("ACTIVE", "STANDBY")),
            1,
        )
    )

    snapshot = build_snapshot(resources)

    assessed = inventory_result(snapshot, resources)

    assert assessed.state is InventoryState.CURRENT_REFERENCE
    assert assessed.expected_resources == 24
    assert assessed.observed_resources == 24
    assert assessed.consistent_resources == 24

    assert_no_authority(assessed)

    result = reconciliation_result(
        snapshot,
        snapshot,
        resources,
        resources,
    )

    assert result.state is ReconciliationState.UNCHANGED_REFERENCE
    assert result.changes == ()

    assert_reconciliation_no_authority(result)

    for source, destination in product(SECURITY_ZONES, repeat=2):
        assert_reference_deny(source, destination)


@pytest.mark.parametrize(
    "revision,generation,policy_revision",
    tuple(product((1, 2, 3), repeat=3)),
)
def test_revision_constraints_across_modules(
    revision,
    generation,
    policy_revision,
):
    previous_resources = (
        build_resource(1, "L2-PRIMARY-Z01"),
    )

    current_resources = (
        build_resource(
            1,
            "L2-PRIMARY-Z01",
            revision=revision,
            generation=generation,
            policy_revision=policy_revision,
            observed_at=NOW,
        ),
    )

    previous = build_snapshot(previous_resources)

    current = build_snapshot(
        current_resources,
        revision=3,
        collected_at=NOW,
    )

    result = reconciliation_result(
        previous,
        current,
        previous_resources,
        current_resources,
        current_revision=3,
    )

    if (
        revision < 2
        or generation < 2
        or policy_revision < 2
        or (
            policy_revision != 2
            and (generation == 2 or revision == 2)
        )
    ):
        assert result.state is ReconciliationState.CONFLICTING

    elif revision == generation == policy_revision == 2:
        assert result.state is ReconciliationState.ADVANCED_REFERENCE

    else:
        assert result.state is ReconciliationState.CHANGE_DETECTED

    assert_reconciliation_no_authority(result)

    assert_reference_deny(
        "L2-PRIMARY-Z01",
        "L2-SECONDARY-Z01",
    )


def test_resource_addition_does_not_provision_resource():
    original = (
        build_resource(1, "L2-PRIMARY-Z01"),
    )

    expanded = original + (
        build_resource(2, "L2-SECONDARY-Z06"),
    )

    previous = build_snapshot(original)

    current = build_snapshot(
        expanded,
        revision=3,
        collected_at=NOW,
    )

    result = reconciliation_result(
        previous,
        current,
        original,
        expanded,
        current_revision=3,
    )

    assert result.state is ReconciliationState.CHANGE_DETECTED
    assert result.added_resources == ("resource-2",)

    assert_reconciliation_no_authority(result)

    assert_reference_deny(
        "L2-PRIMARY-Z01",
        "L2-SECONDARY-Z06",
    )


def test_resource_removal_does_not_authorize_teardown():
    original = (
        build_resource(1, "L2-PRIMARY-Z01"),
        build_resource(2, "L2-PRIMARY-Z06"),
    )

    reduced = (original[0],)

    previous = build_snapshot(original)

    current = build_snapshot(
        reduced,
        revision=3,
        collected_at=NOW,
    )

    result = reconciliation_result(
        previous,
        current,
        original,
        reduced,
        current_revision=3,
    )

    assert result.state is ReconciliationState.CHANGE_DETECTED
    assert result.removed_resources == ("resource-2",)

    assert_reconciliation_no_authority(result)


def test_empty_inventory_does_not_establish_complete_removal():
    resources = (
        build_resource(1, "L2-PRIMARY-Z01"),
    )

    previous = build_snapshot(resources)

    current = build_snapshot(
        (),
        revision=3,
        collected_at=NOW,
    )

    result = reconciliation_result(
        previous,
        current,
        resources,
        (),
        current_revision=3,
    )

    assert result.state is ReconciliationState.INSUFFICIENT_EVIDENCE
    assert result.removed_resources == ()

    assert_reconciliation_no_authority(result)


@pytest.mark.parametrize(
    "field",
    (
        "namespace_reference",
        "interface_reference",
        "network_address_reference",
        "ownership_reference",
        "policy_reference",
        "observation_reference",
    ),
)
def test_expected_reference_mismatch_propagates(field):
    resources = (
        build_resource(1, "L2-PRIMARY-Z01"),
    )

    previous = build_snapshot(resources)

    changed = replace(
        previous.observations[0],
        **{field: "different-reference"},
    )

    current = replace(
        previous,
        observations=(changed,),
        collected_at=NOW,
    )

    assessed = inventory_result(current, resources)

    assert assessed.state is InventoryState.CONFLICTING
    assert_no_authority(assessed)

    result = reconciliation_result(
        previous,
        current,
        resources,
        resources,
    )

    assert result.state is ReconciliationState.CONFLICTING
    assert result.changes == ()

    assert_reconciliation_no_authority(result)


@pytest.mark.parametrize("zone_id", tuple(SECURITY_ZONES))
def test_authority_cannot_be_injected_into_records(zone_id):
    observation, membership, expected = build_resource(
        1, zone_id,
    )

    snapshot = build_snapshot(
        ((observation, membership, expected),)
    )

    for record in (observation, membership, snapshot):
        with pytest.raises(ValueError):
            replace(record, execution_authorized=True)


def test_unknown_zones_remain_default_deny():
    assert_reference_deny(
        "UNKNOWN",
        "L2-PRIMARY-Z01",
    )

    assert_reference_deny(
        "L2-PRIMARY-Z01",
        "UNKNOWN",
    )

    assert_reference_deny("UNKNOWN", "UNKNOWN")
