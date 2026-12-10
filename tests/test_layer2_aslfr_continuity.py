"""Layer 2 offline recovery continuity regression."""

from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
)

from backend.app.core.layer2_zones import (
    SECURITY_ZONES,
    DEFAULT_DENY_MATRIX,
    ReferenceDecision,
)

from backend.app.core.layer2_membership import (
    ZoneMembership,
    MembershipVerificationState,
)

from backend.app.core.layer2_topology import (
    TopologyObservation,
)

from backend.app.core.layer2_aslfr_continuity import (
    ContinuityState as State,
    ZonePolicyReference,
    ZoneContinuityReference,
    SegmentationContinuityReference,
    default_deny_inventory,
    assess_recovery_continuity,
)

from test_layer2_aslfr_ownership import case as ownership_case
from test_layer2_aslfr_health import NOW, AGE


def build(
    formation=RuntimeFormation.PRIMARY,
    reverse=False,
):
    value = ownership_case(formation, reverse)

    bindings = []

    for index, zone in enumerate(
        SECURITY_ZONES.values(), 1
    ):
        component = f"L2-{zone.formation.value}-ACTIVE"

        if (
            zone.formation
            is value["pair_reference"].active.formation
        ):
            component = (
                value["pair_reference"].active.component_id
            )

        resource = f"resource-{index}"

        membership = ZoneMembership(
            membership_id=f"membership-{index}",
            resource_id=resource,
            formation=zone.formation,
            zone_id=zone.zone_id,
            component_id=component,
            binding_reference=f"binding-{index}",
            policy_revision=7,
            observed_at=NOW-timedelta(seconds=2),
            evidence_reference=f"membership-evidence-{index}",
            verification_state=MembershipVerificationState.VERIFIED,
            membership_generation=3,
        )

        topology = TopologyObservation(
            topology_id=f"topology-{index}",
            topology_revision=11,
            formation=zone.formation,
            zone_id=zone.zone_id,
            resource_id=resource,
            resource_type="zone-reference",
            component_binding=component,
            namespace_reference=f"namespace-{index}",
            interface_reference=f"interface-{index}",
            network_address_reference=f"address-{index}",
            policy_reference=f"policy-{index}",
            ownership_reference=f"ownership-{index}",
            observation_reference=f"observation-{index}",
            observed_at=NOW-timedelta(seconds=2),
            verification_state=MembershipVerificationState.VERIFIED,
        )

        bindings.append(
            ZoneContinuityReference(membership, topology)
        )

    reference = SegmentationContinuityReference(
        operation_id=value["operation_id"],
        pair=value["pair_reference"],
        observer_id="continuity-observer",
        observed_at=NOW-timedelta(seconds=1),
        topology_revision=11,
        policy_revision=7,
        policy_sha256="c"*64,
        evidence_sha256="d"*64,
        zone_bindings=tuple(bindings),
        policy_pairs=default_deny_inventory(),
        quarantine_isolation_reported=True,
        formation_isolation_reported=True,
    )

    value.update({
        "continuity": reference,
        "expected_continuity": reference,
        "expected_continuity_observer":
            "continuity-observer",
    })

    return value


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for name in (
        "execution_authorized",
        "recovery_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "communication_authorized",
        "network_mutation_authorized",
        "firewall_modification_authorized",
        "routing_modification_authorized",
        "component_mutation_authorized",
        "standby_promotion_authorized",
        "durable_ownership_verified",
        "operational_fencing_verified",
        "operational_evidence_authenticated",
        "live_segmentation_verified",
        "live_topology_verified",
        "operational_continuity_established",
    ):
        assert getattr(result, name) is False


def change(value, **changes):
    current = replace(value["continuity"], **changes)

    value["continuity"] = current
    value["expected_continuity"] = current


def change_binding(value, index, kind, **changes):
    bindings = list(value["continuity"].zone_bindings)
    item = bindings[index]

    bindings[index] = replace(
        item,
        **{
            kind: replace(getattr(item, kind), **changes)
        },
    )

    change(value, zone_bindings=tuple(bindings))


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_continuity(formation, reverse):
    value = build(formation, reverse)
    result = assess_recovery_continuity(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable

    denied(result)
    denied(value["continuity"])


def test_complete_zone_policy_inventory():
    value = build()["continuity"]

    assert len(value.zone_bindings) == 12
    assert len(value.policy_pairs) == 144

    assert {
        (item.source_zone, item.destination_zone)
        for item in value.policy_pairs
    } == set(DEFAULT_DENY_MATRIX)

    for item in value.policy_pairs:
        assert item.decision is ReferenceDecision.DENY
        denied(item)


@pytest.mark.parametrize("index", range(12))
def test_missing_zone(index):
    value = build()
    bindings = value["continuity"].zone_bindings

    change(
        value,
        zone_bindings=bindings[:index]+bindings[index+1:],
    )

    result = assess_recovery_continuity(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("index", range(144))
def test_missing_policy_pair(index):
    value = build()
    pairs = value["continuity"].policy_pairs

    change(
        value,
        policy_pairs=pairs[:index]+pairs[index+1:],
    )

    result = assess_recovery_continuity(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("field", (
    "formation_isolation_reported",
    "quarantine_isolation_reported",
))
@pytest.mark.parametrize("assertion", (False, None))
def test_isolation_assertions(field, assertion):
    value = build()
    change(value, **{field: assertion})

    result = assess_recovery_continuity(**value)

    assert result.state is (
        State.REJECTED
        if assertion is False
        else State.INSUFFICIENT_EVIDENCE
    )

    denied(result)


@pytest.mark.parametrize("index", range(12))
@pytest.mark.parametrize("kind", ("membership", "topology"))
def test_stale_observation(index, kind):
    value = build()

    change_binding(
        value,
        index,
        kind,
        observed_at=NOW-AGE,
    )

    result = assess_recovery_continuity(**value)

    assert result.state is State.STALE
    denied(result)


@pytest.mark.parametrize("index", range(12))
@pytest.mark.parametrize("kind", ("membership", "topology"))
def test_future_observation(index, kind):
    value = build()

    change_binding(
        value,
        index,
        kind,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_recovery_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("index", range(12))
@pytest.mark.parametrize("kind", ("membership", "topology"))
def test_unverified_observation(index, kind):
    value = build()

    change_binding(
        value,
        index,
        kind,
        verification_state=MembershipVerificationState.UNVERIFIED,
    )

    result = assess_recovery_continuity(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("index", range(12))
def test_policy_revision_mismatch(index):
    value = build()

    change_binding(
        value,
        index,
        "membership",
        policy_revision=8,
    )

    result = assess_recovery_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(12))
def test_topology_revision_mismatch(index):
    value = build()

    change_binding(
        value,
        index,
        "topology",
        topology_revision=12,
    )

    result = assess_recovery_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(12))
def test_membership_topology_resource_conflict(index):
    value = build()

    binding = value["continuity"].zone_bindings[index]

    with pytest.raises(ValueError):
        replace(
            binding,
            membership=replace(
                binding.membership,
                resource_id="different-resource",
            ),
        )


@pytest.mark.parametrize("field", (
    "policy_sha256",
    "evidence_sha256",
))
def test_reference_digest_conflict(field):
    value = build()

    value["continuity"] = replace(
        value["continuity"], **{field: "f"*64}
    )

    result = assess_recovery_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("age", (60, 61, 120, 300))
def test_stale_continuity(age):
    value = build()

    change(
        value,
        observed_at=NOW-timedelta(seconds=age),
        zone_bindings=tuple(
            replace(
                item,
                membership=replace(
                    item.membership,
                    observed_at=NOW-timedelta(seconds=age),
                ),
                topology=replace(
                    item.topology,
                    observed_at=NOW-timedelta(seconds=age),
                ),
            )
            for item in value["continuity"].zone_bindings
        ),
    )

    result = assess_recovery_continuity(**value)

    assert result.state is State.STALE
    denied(result)


def test_missing_continuity():
    value = build()
    value["continuity"] = None

    result = assess_recovery_continuity(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


def test_operation_identity_mismatch():
    value = build()
    change(value, operation_id="other-recovery")

    result = assess_recovery_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_pair_identity_mismatch():
    value = build()
    other = build(RuntimeFormation.SECONDARY)

    change(value, pair=other["pair_reference"])

    result = assess_recovery_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("observer_field", (
    "expected_ownership_observer",
    "expected_fencing_observer",
))
def test_observer_collision(observer_field):
    value = build()

    observer = value[observer_field]

    value["expected_continuity_observer"] = observer
    change(value, observer_id=observer)

    result = assess_recovery_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("role", ("active", "standby"))
def test_generation_conflict(role):
    value = build()

    value[role] = replace(
        value[role],
        component_generation=(
            value[role].component_generation+1
        ),
    )

    result = assess_recovery_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", (
    "active_participation_excluded",
    "generation_fence_consistent",
    "standby_assignment_consistent",
    "replacement_configuration_consistent",
))
def test_recovery_fencing_reassessment(field):
    value = build()

    fencing = replace(
        value["fencing"], **{field: False}
    )

    value["fencing"] = fencing
    value["expected_fencing"] = fencing

    result = assess_recovery_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_duplicate_zone():
    value = build()
    bindings = value["continuity"].zone_bindings

    with pytest.raises(ValueError):
        replace(
            value["continuity"],
            zone_bindings=(bindings[0], bindings[0]),
        )


def test_duplicate_policy_pair():
    value = build()
    pairs = value["continuity"].policy_pairs

    with pytest.raises(ValueError):
        replace(
            value["continuity"],
            policy_pairs=(pairs[0], pairs[0]),
        )


@pytest.mark.parametrize("decision", (
    "ALLOW", "DENY", True, False, None,
))
def test_invalid_policy_authority(decision):
    pair = default_deny_inventory()[0]

    with pytest.raises(ValueError):
        replace(pair, decision=decision)


@pytest.mark.parametrize("field", (
    "topology_revision", "policy_revision",
))
@pytest.mark.parametrize("invalid", (
    0, -1, 2**63, True, None, "1",
))
def test_invalid_revision(field, invalid):
    value = build()

    with pytest.raises(ValueError):
        replace(value["continuity"], **{field: invalid})


def test_canonical_inventory():
    value = build()["continuity"]

    assert replace(
        value,
        zone_bindings=tuple(reversed(value.zone_bindings)),
        policy_pairs=tuple(reversed(value.policy_pairs)),
    ) == value


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "recovery_authorized",
    "communication_authorized",
    "network_mutation_authorized",
    "firewall_modification_authorized",
    "live_segmentation_verified",
    "live_topology_verified",
    "operational_continuity_established",
))
@pytest.mark.parametrize("kind", (
    "assessment", "continuity", "binding", "policy",
))
def test_authority_immutable(field, kind):
    value = build()

    result = {
        "assessment": assess_recovery_continuity(**value),
        "continuity": value["continuity"],
        "binding": value["continuity"].zone_bindings[0],
        "policy": value["continuity"].policy_pairs[0],
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False
