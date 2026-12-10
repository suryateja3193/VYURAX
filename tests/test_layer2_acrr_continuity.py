"""Offline Layer 2 ACRR remediation continuity regression."""

from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
    ComponentStatus,
)

from backend.app.core.layer2_aslfr_ownership import (
    OperationKind,
    OperationClaimReference,
)

from backend.app.core.layer2_aslfr_continuity import (
    ZoneContinuityReference,
    default_deny_inventory,
)

from backend.app.core.layer2_acrr_continuity import (
    RemediationContinuityState as State,
    RemediationContinuityReference,
    CONTINUITY_ASSERTIONS,
    assess_remediation_continuity,
)

from test_layer2_acrr_ownership import (
    scenario as ownership_scenario,
    denied as ownership_denied,
    NOW,
    AGE,
)

from test_layer2_cadr_continuity import (
    scenario as rotation_scenario,
)


AUTHORITY_FIELDS = (
    "operational_continuity_established",
    "operational_segmentation_verified",
    "live_topology_verified",
    "live_policy_verified",
    "live_configuration_verified",
    "routing_modification_authorized",
    "topology_mutation_authorized",
    "membership_mutation_authorized",
)


def scenario(formation=RuntimeFormation.PRIMARY, reverse=False):
    value = ownership_scenario(formation, reverse)

    template = rotation_scenario(
        formation, reverse
    )["continuity"]

    bindings = []

    for binding in template.zone_bindings:
        membership = binding.membership
        topology = binding.topology

        if membership.formation == value["reference"].active.formation:
            membership = replace(
                membership,
                component_id=value["active"].component_id,
            )

            topology = replace(
                topology,
                component_binding=value["active"].component_id,
            )

        bindings.append(
            ZoneContinuityReference(
                membership=membership,
                topology=topology,
            )
        )

    continuity = RemediationContinuityReference(
        remediation=value["reference"],
        operation_id=value["operation_id"],
        observer_id="acrr-continuity-observer",
        observed_at=NOW,
        topology_revision=template.topology_revision,
        policy_revision=template.policy_revision,
        policy_sha256=value["expected_policy_reference_sha256"],
        evidence_sha256="8"*64,
        coordination_evidence_sha256=
            value["coordination"].evidence_sha256,
        trusted_configuration_sha256=
            value["expected_configuration_sha256"],
        rollback_configuration_sha256="9"*64,
        zone_bindings=tuple(bindings),
        policy_pairs=tuple(default_deny_inventory()),
        **{name: True for name in CONTINUITY_ASSERTIONS},
    )

    value.update({
        "continuity": continuity,
        "expected_continuity": continuity,
        "expected_continuity_observer":
            "acrr-continuity-observer",
        "expected_topology_revision":
            template.topology_revision,
        "expected_policy_revision":
            template.policy_revision,
        "expected_rollback_configuration_sha256":
            "9"*64,
    })

    return value


def denied(result):
    ownership_denied(result)

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


def change(value, **updates):
    item = replace(value["continuity"], **updates)
    value["continuity"] = item
    value["expected_continuity"] = item


def change_binding(value, index, membership=None, topology=None):
    bindings = list(value["continuity"].zone_bindings)
    original = bindings[index]

    bindings[index] = ZoneContinuityReference(
        membership=membership or original.membership,
        topology=topology or original.topology,
    )

    change(value, zone_bindings=tuple(bindings))


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_continuity(formation, reverse):
    value = scenario(formation, reverse)

    assert len(value["continuity"].zone_bindings) == 12
    assert len(value["continuity"].policy_pairs) == 144

    result = assess_remediation_continuity(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.reference == value["reference"]

    denied(result)
    denied(value["continuity"])


@pytest.mark.parametrize("name", (
    "continuity", "ownership", "coordination",
    "readiness", "target_health", "active_health",
))
def test_missing_reference(name):
    value = scenario()
    value[name] = None

    result = assess_remediation_continuity(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("index", range(12))
def test_missing_zone(index):
    value = scenario()

    entries = value["continuity"].zone_bindings

    change(
        value,
        zone_bindings=entries[:index]+entries[index+1:],
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("index", range(144))
def test_missing_policy_pair(index):
    value = scenario()

    pairs = value["continuity"].policy_pairs

    change(
        value,
        policy_pairs=pairs[:index]+pairs[index+1:],
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("index", range(12))
def test_duplicate_zone(index):
    value = scenario()

    bindings = value["continuity"].zone_bindings

    change(
        value,
        zone_bindings=bindings+(bindings[index],),
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", (0, 35, 71, 72, 107, 143))
def test_duplicate_policy_pair(index):
    value = scenario()
    pairs = value["continuity"].policy_pairs

    change(value, policy_pairs=pairs+(pairs[index],))

    result = assess_remediation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", CONTINUITY_ASSERTIONS)
@pytest.mark.parametrize("assertion", (False, None))
def test_continuity_assertion(name, assertion):
    value = scenario()

    change(value, **{name: assertion})

    result = assess_remediation_continuity(**value)

    assert result.state is (
        State.REJECTED if assertion is False
        else State.INSUFFICIENT_EVIDENCE
    )

    denied(result)


@pytest.mark.parametrize("name", CONTINUITY_ASSERTIONS)
@pytest.mark.parametrize("invalid", (0, 1, "true"))
def test_invalid_assertion(name, invalid):
    with pytest.raises(TypeError):
        replace(scenario()["continuity"], **{name: invalid})


@pytest.mark.parametrize("name", (
    "topology_revision",
    "policy_revision",
))
def test_revision_mismatch(name):
    value = scenario()

    change(
        value,
        **{name: getattr(value["continuity"], name)+1},
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", (
    "policy_sha256",
    "coordination_evidence_sha256",
    "trusted_configuration_sha256",
    "rollback_configuration_sha256",
))
def test_fingerprint_mismatch(name):
    value = scenario()
    change(value, **{name: "f"*64})

    result = assess_remediation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_quarantined_target_cannot_bind_zone(formation, reverse):
    value = scenario(formation, reverse)

    index = next(
        index for index, binding in enumerate(
            value["continuity"].zone_bindings
        )
        if binding.membership.formation ==
            value["reference"].target.formation
    )

    binding = value["continuity"].zone_bindings[index]

    change_binding(
        value, index,
        membership=replace(
            binding.membership,
            component_id=value["target"].component_id,
        ),
        topology=replace(
            binding.topology,
            component_binding=value["target"].component_id,
        ),
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("index", range(12))
def test_zone_policy_revision_conflict(index):
    value = scenario()
    binding = value["continuity"].zone_bindings[index]

    change_binding(
        value, index,
        membership=replace(
            binding.membership,
            policy_revision=binding.membership.policy_revision+1,
        ),
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(12))
def test_zone_topology_revision_conflict(index):
    value = scenario()
    binding = value["continuity"].zone_bindings[index]

    change_binding(
        value, index,
        topology=replace(
            binding.topology,
            topology_revision=binding.topology.topology_revision+1,
        ),
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(12))
def test_future_zone_observation(index):
    value = scenario()
    binding = value["continuity"].zone_bindings[index]

    change_binding(
        value, index,
        topology=replace(
            binding.topology,
            observed_at=NOW+timedelta(seconds=1),
        ),
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("index", range(12))
def test_stale_zone_observation(index):
    value = scenario()
    binding = value["continuity"].zone_bindings[index]

    change_binding(
        value, index,
        topology=replace(
            binding.topology,
            observed_at=NOW-AGE,
        ),
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.STALE
    denied(result)


@pytest.mark.parametrize("observer", (
    "target-health-observer",
    "active-health-observer",
    "readiness-observer",
    "ownership-observer",
    "coordination-observer",
))
def test_observer_collision(observer):
    value = scenario()

    value["expected_continuity_observer"] = observer
    change(value, observer_id=observer)

    result = assess_remediation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_observer_mismatch():
    value = scenario()

    change(value, observer_id="unexpected-observer")

    result = assess_remediation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_future_continuity():
    value = scenario()

    change(
        value,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_continuity_predates_coordination():
    value = scenario()

    change(
        value,
        observed_at=NOW-timedelta(microseconds=1),
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_stale_chain():
    value = scenario()
    value["evaluated_at"] = NOW+AGE

    result = assess_remediation_continuity(**value)

    assert result.state is State.STALE
    denied(result)


def test_supplied_expected_mismatch():
    value = scenario()

    value["continuity"] = replace(
        value["continuity"], evidence_sha256="f"*64
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("participant", ("target", "active"))
@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_ownership_reassessment(participant, kind):
    value = scenario()

    inventory = replace(
        value["ownership"],
        claims=(
            OperationClaimReference(
                operation_id="competing-operation",
                operation_kind=kind,
                components=(
                    getattr(value["reference"], participant),
                ),
            ),
        ),
    )

    value["ownership"] = inventory
    value["expected_ownership"] = inventory

    result = assess_remediation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_target_quarantine_reassessment():
    value = scenario()

    value["target"] = replace(
        value["target"],
        status=ComponentStatus.HEALTHY,
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_active_health_reassessment():
    value = scenario()

    value["active"] = replace(
        value["active"],
        status=ComponentStatus.UNAVAILABLE,
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_coordination_reassessment():
    value = scenario()

    coordination = replace(
        value["coordination"],
        target_quarantine_retained=False,
    )

    value["coordination"] = coordination
    value["expected_coordination"] = coordination

    result = assess_remediation_continuity(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_reference_reassessment():
    value = scenario()

    value["record"] = replace(
        value["record"], reason="Modified remediation record"
    )

    result = assess_remediation_continuity(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", ("assessment", "continuity"))
def test_authority_immutable(name, kind):
    value = scenario()

    item = (
        assess_remediation_continuity(**value)
        if kind == "assessment"
        else value["continuity"]
    )

    with pytest.raises((AttributeError, TypeError)):
        setattr(item, name, True)

    assert getattr(item, name) is False
