"""Complete offline ACRR integration regression."""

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

from backend.app.core.layer2_acrr_integration import (
    ACRRIntegrationState as State,
    REQUIRED_REVIEW_STAGES,
    assess_acrr_integration,
)

from test_layer2_acrr_reconciliation import (
    scenario,
    denied as reconciliation_denied,
    AGE,
)


AUTHORITY_FIELDS = (
    "operational_integration_established",
    "autonomous_execution_authorized",
    "live_runtime_acceptance_verified",
    "production_readiness_established",
)


def denied(result):
    reconciliation_denied(result)

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


def rejected_reference(result):
    assert not result.reviewable
    assert result.reference is None
    assert result.journal_sha256 is None
    assert result.reviewed_stages == ()
    denied(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_acrr_chain(formation, reverse):
    value = scenario(formation, reverse)
    result = assess_acrr_integration(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.reference == value["reference"]
    assert result.journal_sha256 == value["journal"].journal_sha256
    assert result.operation_id == value["operation_id"]
    assert result.reviewed_stages == REQUIRED_REVIEW_STAGES
    denied(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("name", (
    "reference", "target_health", "active_health",
    "readiness", "ownership", "coordination",
    "continuity", "journal",
))
def test_missing_reference(formation, name):
    value = scenario(formation)
    value[name] = None

    result = assess_acrr_integration(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
@pytest.mark.parametrize("participant", ("target", "active"))
@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_competing_operation(formation, reverse, participant, kind):
    value = scenario(formation, reverse)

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

    result = assess_acrr_integration(**value)

    assert result.state is State.CONFLICTING
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_stale_chain(formation, reverse):
    value = scenario(formation, reverse)
    value["evaluated_at"] += AGE

    result = assess_acrr_integration(**value)

    assert result.state is State.STALE
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_target_trust_not_restored(formation, reverse):
    value = scenario(formation, reverse)

    value["target"] = replace(
        value["target"],
        config_verified=True,
    )

    result = assess_acrr_integration(**value)

    assert result.state is State.REJECTED
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_active_component_protected(formation, reverse):
    value = scenario(formation, reverse)

    value["active"] = replace(
        value["active"],
        status=ComponentStatus.UNAVAILABLE,
    )

    result = assess_acrr_integration(**value)

    assert result.state is State.REJECTED
    rejected_reference(result)


@pytest.mark.parametrize("name,assertion", (
    ("readiness", "quarantine_retained"),
    ("coordination", "target_quarantine_retained"),
    ("continuity", "quarantine_isolation_reported"),
    ("journal", "target_trust_invalidated"),
    ("journal", "reintegration_deferred"),
    ("journal", "quarantine_release_deferred"),
))
@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_upstream_boundary_reassessment(name, assertion, formation):
    value = scenario(formation)

    item = replace(
        value[name],
        **{assertion: False},
    )

    value[name] = item
    value["expected_"+name] = item

    result = assess_acrr_integration(**value)

    assert result.state is State.REJECTED
    rejected_reference(result)


@pytest.mark.parametrize("index", range(5))
@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_evidence_chain_integrity(index, formation):
    value = scenario(formation)
    entries = list(value["journal"].entries)

    entries[index] = replace(
        entries[index],
        previous_entry_sha256="f"*64,
    )

    journal = replace(
        value["journal"],
        entries=tuple(entries),
    )

    value["journal"] = journal
    value["expected_journal"] = journal

    result = assess_acrr_integration(**value)

    assert result.state is State.CONFLICTING
    rejected_reference(result)


@pytest.mark.parametrize("index", (0, 35, 71, 72, 107, 143))
def test_default_deny_inventory_reassessment(index):
    value = scenario()
    pairs = value["continuity"].policy_pairs

    item = replace(
        value["continuity"],
        policy_pairs=pairs[:index]+pairs[index+1:],
    )

    value["continuity"] = item
    value["expected_continuity"] = item

    rejected_reference(
        assess_acrr_integration(**value)
    )


@pytest.mark.parametrize("name", (
    "target", "active",
))
@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_generation_conflict(name, formation):
    value = scenario(formation)

    value[name] = replace(
        value[name],
        component_generation=value[name].component_generation+1,
    )

    result = assess_acrr_integration(**value)

    assert result.state is State.CONFLICTING
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_future_evidence(formation):
    value = scenario(formation)

    journal = replace(
        value["journal"],
        observed_at=value["evaluated_at"]+timedelta(seconds=1),
    )

    value["journal"] = journal
    value["expected_journal"] = journal

    result = assess_acrr_integration(**value)

    assert result.state is State.REJECTED
    rejected_reference(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_repeatable_assessment(formation):
    value = scenario(formation)

    first = assess_acrr_integration(**value)
    second = assess_acrr_integration(**value)

    assert first == second
    denied(first)
    denied(second)


@pytest.mark.parametrize("name", AUTHORITY_FIELDS)
@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_authority_immutable(name, formation):
    result = assess_acrr_integration(**scenario(formation))

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, name, True)

    assert getattr(result, name) is False
