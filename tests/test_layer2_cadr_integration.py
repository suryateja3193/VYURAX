"""Final Layer 2 CADR offline integration regression."""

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
)

from backend.app.core.layer2_cadr_integration import (
    IntegratedRotationState as State,
    IntegratedRotationAssessment,
    assess_integrated_rotation,
)

from test_layer2_cadr_reconciliation import (
    scenario,
    NOW,
    AGE,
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
    "routing_modification_authorized",
    "communication_authorized",
    "ownership_acquisition_authorized",
    "ownership_release_authorized",
    "rollback_execution_authorized",
    "durable_journal_write_authorized",
    "journal_mutation_authorized",
    "durable_ownership_verified",
    "durable_revision_verified",
    "operational_evidence_authenticated",
    "operational_eligibility_established",
    "operational_coordination_established",
    "operational_continuity_established",
    "operational_reconciliation_established",
    "operational_rate_limit_enforced",
    "operational_rotation_completed",
    "live_configuration_verified",
    "live_segmentation_verified",
    "live_topology_verified",
    "live_policy_verified",
)


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


def change(value, name, **updates):
    item = replace(value[name], **updates)
    value[name] = item
    value["expected_"+name] = item


def rejected_reference(result):
    assert not result.reviewable
    assert result.reference is None
    assert result.journal_sha256 is None
    denied(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_cadr_chain(formation, reverse):
    value = scenario(formation, reverse)

    result = assess_integrated_rotation(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.operation_id == value["operation_id"]
    assert result.reference == value["reference"]
    assert result.journal_sha256 == value["journal"].journal_sha256

    denied(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("name", (
    "reference", "component_health",
    "readiness", "timing", "ownership",
    "coordination", "continuity", "journal",
))
def test_missing_reference_is_never_reviewable(formation, name):
    value = scenario(formation)
    value[name] = None

    result = assess_integrated_rotation(**value)

    assert result.state is not State.REVIEWABLE_REFERENCE
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("name", ("current", "target"))
def test_strategy_snapshot_conflict(formation, name):
    value = scenario(formation)
    value[name].parameters["revision"] = 99

    result = assess_integrated_rotation(**value)

    assert result.state is State.CONFLICTING
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_unhealthy_component(formation, reverse):
    value = scenario(formation, reverse)

    value["component"] = replace(
        value["component"],
        status=ComponentStatus.UNAVAILABLE,
    )

    result = assess_integrated_rotation(**value)

    assert result.state is State.REJECTED
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_cross_mechanism_conflicts(formation, kind):
    value = scenario(formation)

    change(
        value,
        "ownership",
        claims=(
            OperationClaimReference(
                operation_id="competing-operation",
                operation_kind=kind,
                components=(value["reference"].component,),
            ),
        ),
    )

    result = assess_integrated_rotation(**value)

    assert result.state is State.CONFLICTING
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("seconds", (1, 30, 59))
def test_rotation_cooldown(formation, seconds):
    value = scenario(formation)

    change(
        value,
        "timing",
        last_completed_rotation_at=
            NOW-timedelta(seconds=seconds),
    )

    result = assess_integrated_rotation(**value)

    assert result.state is State.REJECTED
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("name", (
    "preparation_consistent",
    "current_revision_preserved",
    "target_configuration_consistent",
    "rollback_reference_consistent",
    "ownership_inventory_complete",
    "competing_transition_excluded",
))
def test_coordination_rejection(formation, name):
    value = scenario(formation)

    change(value, "coordination", **{name: False})

    result = assess_integrated_rotation(**value)

    assert result.state is State.REJECTED
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("name", (
    "formation_isolation_reported",
    "quarantine_isolation_reported",
    "current_configuration_preserved",
    "target_segmentation_compatible",
    "rollback_segmentation_compatible",
    "transition_default_deny_preserved",
))
def test_continuity_rejection(formation, name):
    value = scenario(formation)

    change(value, "continuity", **{name: False})

    result = assess_integrated_rotation(**value)

    assert result.state is State.REJECTED
    rejected_reference(result)


@pytest.mark.parametrize("index", (0, 35, 71, 72, 107, 143))
def test_policy_inventory_incompleteness(index):
    value = scenario()

    pairs = value["continuity"].policy_pairs

    change(
        value,
        "continuity",
        policy_pairs=pairs[:index]+pairs[index+1:],
    )

    rejected_reference(
        assess_integrated_rotation(**value)
    )


@pytest.mark.parametrize("index", range(5))
def test_evidence_chain_corruption(index):
    value = scenario()

    entries = list(value["journal"].entries)

    entries[index] = replace(
        entries[index],
        previous_entry_sha256="f"*64,
    )

    change(value, "journal", entries=tuple(entries))

    result = assess_integrated_rotation(**value)

    assert result.state is State.CONFLICTING
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("name", (
    "original_configuration_sha256",
    "proposed_configuration_sha256",
    "rollback_configuration_sha256",
))
def test_configuration_reconciliation(formation, name):
    value = scenario(formation)

    change(value, "journal", **{name: "f"*64})

    result = assess_integrated_rotation(**value)

    assert result.state is State.CONFLICTING
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_stale_chain(formation):
    value = scenario(formation)
    value["evaluated_at"] = NOW+AGE

    result = assess_integrated_rotation(**value)

    assert result.state is State.STALE
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_future_journal(formation):
    value = scenario(formation)

    change(
        value,
        "journal",
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_integrated_rotation(**value)

    assert result.state is State.REJECTED
    rejected_reference(result)


@pytest.mark.parametrize("observer", (
    "expected_readiness_observer",
    "expected_timing_observer",
    "expected_ownership_observer",
    "expected_coordination_observer",
    "expected_continuity_observer",
))
def test_observer_collision(observer):
    value = scenario()

    identity = value[observer]
    value["expected_journal_observer"] = identity

    change(value, "journal", observer_id=identity)

    result = assess_integrated_rotation(**value)

    assert result.state is State.REJECTED
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_repeatable_reference_assessment(formation):
    value = scenario(formation)

    first = assess_integrated_rotation(**value)
    second = assess_integrated_rotation(**value)

    assert first == second
    assert first.reviewable
    denied(first)


@pytest.mark.parametrize("state", (
    State.REJECTED,
    State.CONFLICTING,
    State.STALE,
    State.INSUFFICIENT_EVIDENCE,
))
def test_nonreviewable_result_cannot_carry_reference(state):
    value = scenario()

    with pytest.raises(ValueError):
        IntegratedRotationAssessment(
            state,
            ("SYNTHETIC_TEST",),
            value["operation_id"],
            value["reference"],
            value["journal"].journal_sha256,
        )


def test_reviewable_result_requires_evidence():
    value = scenario()

    with pytest.raises(ValueError):
        IntegratedRotationAssessment(
            State.REVIEWABLE_REFERENCE,
            ("SYNTHETIC_TEST",),
            value["operation_id"],
        )


@pytest.mark.parametrize("name", AUTHORITY_FIELDS)
@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_authority_immutable(name, formation):
    result = assess_integrated_rotation(
        **scenario(formation)
    )

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, name, True)

    assert getattr(result, name) is False
