"""Offline CADR segmentation continuity regression."""

from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
    ComponentStatus,
)

from backend.app.core.layer2_zones import (
    SECURITY_ZONES,
    DEFAULT_DENY_MATRIX,
    ReferenceDecision,
)

from backend.app.core.layer2_aslfr_ownership import (
    OperationKind,
    OperationClaimReference,
)

from backend.app.core.layer2_aslfr_continuity import (
    ZoneContinuityReference,
)

from backend.app.core.layer2_cadr_continuity import (
    RotationContinuityState as State,
    RotationContinuityReference,
    CONTINUITY_ASSERTIONS,
    assess_rotation_continuity,
)

from test_layer2_cadr_ownership import (
    scenario as ownership_scenario,
    NOW,
    AGE,
)

from test_layer2_aslfr_continuity import (
    build as recovery_continuity_fixture,
)


AUTHORITY_FIELDS = (
    "execution_authorized",
    "rotation_authorized",
    "automatic_rotation_authorized",
    "communication_authorized",
    "strategy_mutation_authorized",
    "configuration_mutation_authorized",
    "component_mutation_authorized",
    "network_mutation_authorized",
    "firewall_modification_authorized",
    "routing_modification_authorized",
    "ownership_acquisition_authorized",
    "ownership_release_authorized",
    "rollback_execution_authorized",
    "durable_ownership_verified",
    "durable_revision_verified",
    "operational_evidence_authenticated",
    "operational_coordination_established",
    "operational_eligibility_established",
    "operational_continuity_established",
    "operational_rotation_completed",
    "live_configuration_verified",
    "live_segmentation_verified",
    "live_topology_verified",
    "live_policy_verified",
)


def scenario(
    formation=RuntimeFormation.PRIMARY,
    reverse=False,
):
    value = ownership_scenario(formation, reverse)

    rotation = value["reference"]

    recovery = recovery_continuity_fixture(
        formation, reverse
    )["continuity"]

    continuity = RotationContinuityReference(
        rotation=rotation,
        observer_id="continuity-observer",
        observed_at=NOW-timedelta(seconds=1),
        topology_revision=recovery.topology_revision,
        policy_revision=recovery.policy_revision,
        policy_sha256=recovery.policy_sha256,
        evidence_sha256="f"*64,
        current_configuration_sha256=
            rotation.revision.configuration_sha256,
        target_configuration_sha256=
            rotation.target_configuration_sha256,
        rollback_configuration_sha256=
            rotation.revision.configuration_sha256,
        zone_bindings=recovery.zone_bindings,
        policy_pairs=recovery.policy_pairs,
        **{name: True for name in CONTINUITY_ASSERTIONS},
    )

    value.update({
        "continuity": continuity,
        "expected_continuity": continuity,
        "expected_continuity_observer":
            "continuity-observer",
    })

    return value


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


def change(value, **updates):
    item = replace(value["continuity"], **updates)

    value["continuity"] = item
    value["expected_continuity"] = item


def change_binding(value, index, **updates):
    bindings = list(value["continuity"].zone_bindings)

    bindings[index] = replace(
        bindings[index], **updates
    )

    change(value, zone_bindings=tuple(bindings))


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_rotation_continuity(formation, reverse):
    value = scenario(formation, reverse)

    result = assess_rotation_continuity(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.reference == value["reference"]
    assert len(value["continuity"].zone_bindings) == 12
    assert len(value["continuity"].policy_pairs) == 144

    denied(result)
    denied(value["continuity"])


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("index", range(12))
def test_missing_zone(formation, index):
    value = scenario(formation)

    bindings = value["continuity"].zone_bindings

    change(
        value,
        zone_bindings=bindings[:index]+bindings[index+1:],
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("index", range(144))
def test_missing_directed_policy_pair(index):
    value = scenario()

    pairs = value["continuity"].policy_pairs

    change(
        value,
        policy_pairs=pairs[:index]+pairs[index+1:],
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("name", CONTINUITY_ASSERTIONS)
@pytest.mark.parametrize("assertion", (False, None))
def test_continuity_assertion(name, assertion):
    value = scenario()

    change(value, **{name: assertion})

    result = assess_rotation_continuity(**value)

    assert result.state is (
        State.REJECTED
        if assertion is False
        else State.INSUFFICIENT_EVIDENCE
    )

    denied(result)


@pytest.mark.parametrize("name", CONTINUITY_ASSERTIONS)
@pytest.mark.parametrize("invalid", (0, 1, "true"))
def test_invalid_continuity_assertion(name, invalid):
    value = scenario()

    with pytest.raises(TypeError):
        replace(
            value["continuity"],
            **{name: invalid},
        )


@pytest.mark.parametrize("name", (
    "current_configuration_sha256",
    "target_configuration_sha256",
    "rollback_configuration_sha256",
))
def test_configuration_reference_conflict(name):
    value = scenario()

    change(value, **{name: "9"*64})

    result = assess_rotation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", (
    "topology_revision",
    "policy_revision",
))
def test_inventory_revision_conflict(name):
    value = scenario()

    change(
        value,
        **{name: getattr(value["continuity"], name)+1},
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", (
    "policy_sha256",
    "evidence_sha256",
))
def test_reference_digest_conflict(name):
    value = scenario()

    value["continuity"] = replace(
        value["continuity"],
        **{name: "9"*64},
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(12))
@pytest.mark.parametrize("kind", ("membership", "topology"))
def test_stale_zone_observations(index, kind):
    value = scenario()

    binding = value["continuity"].zone_bindings[index]

    observation = replace(
        getattr(binding, kind),
        observed_at=NOW-AGE,
    )

    change_binding(
        value, index, **{kind: observation}
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.STALE
    denied(result)


@pytest.mark.parametrize("index", range(12))
@pytest.mark.parametrize("kind", ("membership", "topology"))
def test_observation_postdates_reference(index, kind):
    value = scenario()

    binding = value["continuity"].zone_bindings[index]

    observation = replace(
        getattr(binding, kind),
        observed_at=NOW,
    )

    change_binding(
        value, index, **{kind: observation}
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_wrong_participating_component(formation, reverse):
    value = scenario(formation, reverse)

    rotation = value["reference"]

    bindings = value["continuity"].zone_bindings

    index = next(
        index for index, item in enumerate(bindings)
        if item.membership.formation is rotation.component.formation
    )

    binding = bindings[index]

    current_id = rotation.component.component_id

    alternate = (
        current_id.removesuffix("-ACTIVE")+"-STANDBY"
        if current_id.endswith("-ACTIVE")
        else current_id.removesuffix("-STANDBY")+"-ACTIVE"
    )

    member = replace(
        binding.membership,
        component_id=alternate,
    )

    topology = replace(
        binding.topology,
        component_binding=alternate,
    )

    change_binding(
        value,
        index,
        membership=member,
        topology=topology,
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.REJECTED
    assert any(
        "ROTATION_BINDING_MISMATCH" in reason
        for reason in result.reason_codes
    )
    denied(result)


@pytest.mark.parametrize("observer", (
    "expected_readiness_observer",
    "expected_timing_observer",
    "expected_ownership_observer",
    "expected_coordination_observer",
))
def test_observer_collision(observer):
    value = scenario()

    identity = value[observer]

    value["expected_continuity_observer"] = identity

    change(value, observer_id=identity)

    result = assess_rotation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_missing_continuity_reference():
    value = scenario()
    value["continuity"] = None

    result = assess_rotation_continuity(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


def test_stale_continuity_reference():
    value = scenario()

    change(
        value,
        observed_at=NOW-AGE,
        zone_bindings=tuple(
            ZoneContinuityReference(
                replace(
                    item.membership,
                    observed_at=NOW-AGE,
                ),
                replace(
                    item.topology,
                    observed_at=NOW-AGE,
                ),
            )
            for item in value["continuity"].zone_bindings
        ),
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.STALE
    denied(result)


def test_future_continuity_reference():
    value = scenario()

    change(
        value,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_rotation_identity_mismatch():
    value = scenario()

    change(
        value,
        rotation=replace(
            value["reference"],
            operation_id="different-rotation",
        ),
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_duplicate_zone_binding():
    value = scenario()
    reference = value["continuity"]

    bindings = (
        reference.zone_bindings[:-1]
        +(reference.zone_bindings[0],)
    )

    with pytest.raises(ValueError):
        replace(reference, zone_bindings=bindings)


def test_duplicate_policy_pair():
    value = scenario()
    reference = value["continuity"]

    pairs = (
        reference.policy_pairs[:-1]
        +(reference.policy_pairs[0],)
    )

    with pytest.raises(ValueError):
        replace(reference, policy_pairs=pairs)


def test_canonical_inventory_order():
    value = scenario()
    reference = value["continuity"]

    reversed_reference = replace(
        reference,
        zone_bindings=tuple(
            reversed(reference.zone_bindings)
        ),
        policy_pairs=tuple(
            reversed(reference.policy_pairs)
        ),
    )

    assert reversed_reference == reference


def test_exact_default_deny_inventory():
    reference = scenario()["continuity"]

    assert {
        (item.source_zone, item.destination_zone)
        for item in reference.policy_pairs
    } == set(DEFAULT_DENY_MATRIX)

    assert all(
        item.decision is ReferenceDecision.DENY
        for item in reference.policy_pairs
    )

    assert {
        item.membership.zone_id
        for item in reference.zone_bindings
    } == set(SECURITY_ZONES)


@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_shared_ownership_reassessment(kind):
    value = scenario()

    ownership = replace(
        value["ownership"],
        claims=(
            OperationClaimReference(
                operation_id="competing-operation",
                operation_kind=kind,
                components=(value["reference"].component,),
            ),
        ),
    )

    value["ownership"] = ownership
    value["expected_ownership"] = ownership

    result = assess_rotation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_health_reassessment():
    value = scenario()

    value["component"] = replace(
        value["component"],
        status=ComponentStatus.UNAVAILABLE,
    )

    result = assess_rotation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_timing_reassessment():
    value = scenario()

    timing = replace(
        value["timing"],
        last_completed_rotation_at=
            NOW-timedelta(seconds=10),
    )

    value["timing"] = timing
    value["expected_timing"] = timing

    result = assess_rotation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_coordination_reassessment():
    value = scenario()

    coordination = replace(
        value["coordination"],
        preparation_consistent=False,
    )

    value["coordination"] = coordination
    value["expected_coordination"] = coordination

    result = assess_rotation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("name", ("current", "target"))
def test_strategy_snapshot_reassessment(name):
    value = scenario()
    value[name].parameters["revision"] = 99

    result = assess_rotation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", (
    "topology_revision", "policy_revision",
))
@pytest.mark.parametrize("invalid", (
    0, -1, 2**63, True, None, "7",
))
def test_invalid_revision(field, invalid):
    reference = scenario()["continuity"]

    with pytest.raises(ValueError):
        replace(reference, **{field: invalid})


@pytest.mark.parametrize("invalid", (
    "", "a"*63, "A"*64, "g"*64, True, None,
))
def test_invalid_policy_digest(invalid):
    reference = scenario()["continuity"]

    with pytest.raises(ValueError):
        replace(reference, policy_sha256=invalid)


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", ("assessment", "reference"))
def test_authority_immutable(field, kind):
    value = scenario()

    item = (
        assess_rotation_continuity(**value)
        if kind == "assessment"
        else value["continuity"]
    )

    with pytest.raises((AttributeError, TypeError)):
        setattr(item, field, True)

    assert getattr(item, field) is False
