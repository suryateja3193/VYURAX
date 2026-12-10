"""Offline CADR shared ownership and coordination regression."""

from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
    ComponentStatus,
)

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_ownership import (
    OperationKind,
    OperationClaimReference,
    OwnershipInventoryReference,
)

from backend.app.core.layer2_cadr_ownership import (
    RotationOwnershipState as State,
    RotationCoordinationReference,
    assess_rotation_ownership,
)

from test_layer2_cadr_health import (
    scenario as eligibility_scenario,
    NOW,
    AGE,
)


ASSERTIONS = (
    "preparation_consistent",
    "current_revision_preserved",
    "target_configuration_consistent",
    "rollback_reference_consistent",
    "ownership_inventory_complete",
    "competing_transition_excluded",
)

AUTHORITY_FIELDS = (
    "execution_authorized",
    "rotation_authorized",
    "automatic_rotation_authorized",
    "strategy_mutation_authorized",
    "configuration_mutation_authorized",
    "component_mutation_authorized",
    "network_mutation_authorized",
    "firewall_modification_authorized",
    "ownership_acquisition_authorized",
    "ownership_release_authorized",
    "rollback_execution_authorized",
    "durable_ownership_verified",
    "durable_revision_verified",
    "operational_coordination_established",
    "operational_evidence_authenticated",
    "operational_eligibility_established",
    "operational_rotation_completed",
    "live_configuration_verified",
    "live_segmentation_verified",
)


def scenario(
    formation=RuntimeFormation.PRIMARY,
    reverse=False,
):
    value = eligibility_scenario(formation, reverse)
    reference = value["reference"]

    ownership = OwnershipInventoryReference(
        observer_id="ownership-observer",
        observed_at=NOW-timedelta(seconds=1),
        evidence_sha256="d"*64,
        claims=(),
    )

    coordination = RotationCoordinationReference(
        rotation=reference,
        observer_id="coordination-observer",
        observed_at=NOW-timedelta(seconds=1),
        evidence_sha256="e"*64,
        expected_strategy_generation=
            reference.revision.strategy_generation,
        expected_component_generation=
            reference.component.generation,
        **{name: True for name in ASSERTIONS},
    )

    value.update({
        "ownership": ownership,
        "expected_ownership": ownership,
        "coordination": coordination,
        "expected_coordination": coordination,
        "expected_ownership_observer": "ownership-observer",
        "expected_coordination_observer":
            "coordination-observer",
    })

    return value


def change(value, name, **updates):
    item = replace(value[name], **updates)

    value[name] = item
    value["expected_"+name] = item


def claim(value, kind, operation_id="previous-operation",
          component=None):
    return OperationClaimReference(
        operation_id=operation_id,
        operation_kind=kind,
        components=(
            value["reference"].component
            if component is None else component,
        ),
    )


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_ownership_reference(formation, reverse):
    value = scenario(formation, reverse)
    result = assess_rotation_ownership(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.reference == value["reference"]

    denied(result)
    denied(value["coordination"])


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_shared_ownership_conflict(formation, kind):
    value = scenario(formation)

    change(
        value, "ownership",
        claims=(claim(value, kind),),
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.CONFLICTING
    assert any(
        "COMPONENT_OWNERSHIP_CONFLICT" in reason
        for reason in result.reason_codes
    )
    denied(result)


@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_old_generation_claim_conflicts(kind):
    value = scenario()

    component = replace(
        value["reference"].component,
        generation=value["reference"].component.generation-1,
    )

    change(
        value, "ownership",
        claims=(
            claim(value, kind, component=component),
        ),
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_independent_formation_claim(kind):
    value = scenario()

    other = scenario(
        RuntimeFormation.SECONDARY
    )["reference"].component

    change(
        value, "ownership",
        claims=(claim(value, kind, component=other),),
    )

    result = assess_rotation_ownership(**value)

    assert result.reviewable
    denied(result)


@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_cross_formation_operation_identity_reuse(kind):
    value = scenario()

    other = scenario(
        RuntimeFormation.SECONDARY
    )["reference"].component

    change(
        value, "ownership",
        claims=(
            claim(
                value,
                kind,
                operation_id=value["operation_id"],
                component=other,
            ),
        ),
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.CONFLICTING
    assert any(
        "OPERATION_ID_REUSE" in reason
        for reason in result.reason_codes
    )
    denied(result)


@pytest.mark.parametrize("field", (
    "ownership", "coordination",
))
def test_missing_reference(field):
    value = scenario()
    value[field] = None

    result = assess_rotation_ownership(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("field", (
    "ownership", "coordination",
))
def test_reference_mismatch(field):
    value = scenario()

    value[field] = replace(
        value[field],
        evidence_sha256="f"*64,
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", (
    "ownership", "coordination",
))
def test_observer_mismatch(field):
    value = scenario()

    change(
        value, field,
        observer_id="different-observer",
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", (
    "ownership", "coordination",
))
@pytest.mark.parametrize("seconds", (60, 61, 120, 300))
def test_stale_reference(field, seconds):
    value = scenario()

    change(
        value, field,
        observed_at=NOW-timedelta(seconds=seconds),
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.STALE
    denied(result)


@pytest.mark.parametrize("field", (
    "ownership", "coordination",
))
def test_future_reference(field):
    value = scenario()

    change(
        value, field,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("field", ASSERTIONS)
@pytest.mark.parametrize("assertion", (False, None))
def test_coordination_assertions(field, assertion):
    value = scenario()

    change(
        value, "coordination",
        **{field: assertion},
    )

    result = assess_rotation_ownership(**value)

    assert result.state is (
        State.REJECTED
        if assertion is False
        else State.INSUFFICIENT_EVIDENCE
    )

    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("field", (
    "expected_strategy_generation",
    "expected_component_generation",
))
@pytest.mark.parametrize("delta", (-1, 1, 100))
def test_generation_reference_conflict(field, delta):
    value = scenario()

    generation = getattr(
        value["coordination"], field
    )

    change(
        value, "coordination",
        **{field: generation+delta},
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_rotation_identity_conflict():
    value = scenario()

    rotation = replace(
        value["reference"],
        operation_id="different-rotation",
    )

    change(
        value, "coordination",
        rotation=rotation,
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_configuration_identity_conflict():
    value = scenario()

    rotation = replace(
        value["reference"],
        target_configuration_sha256="f"*64,
    )

    change(
        value, "coordination",
        rotation=rotation,
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("observer", (
    "expected_readiness_observer",
    "expected_timing_observer",
    "expected_ownership_observer",
))
def test_coordination_observer_collision(observer):
    value = scenario()

    identity = value[observer]

    value["expected_coordination_observer"] = identity

    change(
        value, "coordination",
        observer_id=identity,
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("observer", (
    "expected_readiness_observer",
    "expected_timing_observer",
))
def test_ownership_observer_collision(observer):
    value = scenario()

    identity = value[observer]

    value["expected_ownership_observer"] = identity

    change(
        value, "ownership",
        observer_id=identity,
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_health_reassessment():
    value = scenario()

    value["component"] = replace(
        value["component"],
        status=ComponentStatus.UNAVAILABLE,
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_configuration_reassessment():
    value = scenario()

    value["component"] = replace(
        value["component"],
        config_verified=False,
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_component_generation_reassessment():
    value = scenario()

    value["component"] = replace(
        value["component"],
        component_generation=
            value["component"].component_generation+1,
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", ("current", "target"))
def test_strategy_snapshot_reassessment(field):
    value = scenario()
    value[field].parameters["revision"] = 99

    result = assess_rotation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_timing_reassessment():
    value = scenario()

    change(
        value, "timing",
        last_completed_rotation_at=
            NOW-timedelta(seconds=10),
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_rollback_readiness_reassessment():
    value = scenario()

    change(
        value, "readiness",
        rollback_reference_available=False,
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_rejection_priority():
    value = scenario()

    change(
        value, "ownership",
        claims=(
            claim(value, OperationKind.ASLFR),
        ),
    )

    change(
        value, "coordination",
        preparation_consistent=False,
    )

    result = assess_rotation_ownership(**value)

    assert result.state is State.REJECTED
    assert any(
        "COMPONENT_OWNERSHIP_CONFLICT" in reason
        for reason in result.reason_codes
    )
    denied(result)


@pytest.mark.parametrize("name", ASSERTIONS)
@pytest.mark.parametrize("invalid", (0, 1, "true", "false"))
def test_invalid_coordination_assertion(name, invalid):
    value = scenario()

    with pytest.raises(TypeError):
        replace(
            value["coordination"],
            **{name: invalid},
        )


@pytest.mark.parametrize("field", (
    "expected_strategy_generation",
    "expected_component_generation",
))
@pytest.mark.parametrize("invalid", (
    -1, 2**63, True, None, "10",
))
def test_invalid_generation(field, invalid):
    value = scenario()

    with pytest.raises(ValueError):
        replace(
            value["coordination"],
            **{field: invalid},
        )


@pytest.mark.parametrize("invalid", (
    "", " ", "observer\n", "a"*257, True, None,
))
def test_invalid_observer_identity(invalid):
    value = scenario()

    with pytest.raises(ValueError):
        replace(
            value["coordination"],
            observer_id=invalid,
        )


@pytest.mark.parametrize("invalid", (
    "", "a"*63, "a"*65, "A"*64, "g"*64, True, None,
))
def test_invalid_evidence_digest(invalid):
    value = scenario()

    with pytest.raises(ValueError):
        replace(
            value["coordination"],
            evidence_sha256=invalid,
        )


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", (
    "assessment", "coordination",
))
def test_authority_immutable(field, kind):
    value = scenario()

    item = {
        "assessment": assess_rotation_ownership(**value),
        "coordination": value["coordination"],
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(item, field, True)

    assert getattr(item, field) is False
