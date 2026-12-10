"""Integrated Layer 2 ASLFR reference regression."""

from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
)

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_integration import (
    IntegrationState as State,
    assess_integrated_aslfr,
)

from backend.app.core.layer2_aslfr_reconciliation import (
    assess_recovery_reconciliation,
)

from test_layer2_aslfr_reconciliation import scenario
from test_layer2_aslfr_health import NOW, AGE


AUTHORITY_FIELDS = (
    "execution_authorized",
    "recovery_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "ownership_acquisition_authorized",
    "ownership_release_authorized",
    "durable_ownership_verified",
    "fencing_authorized",
    "operational_fencing_verified",
    "component_mutation_authorized",
    "standby_promotion_authorized",
    "network_mutation_authorized",
    "firewall_modification_authorized",
    "routing_modification_authorized",
    "communication_authorized",
    "durable_journal_write_authorized",
    "journal_mutation_authorized",
    "operational_evidence_authenticated",
    "operational_eligibility_established",
    "operational_reconciliation_established",
    "operational_continuity_established",
    "live_segmentation_verified",
    "live_topology_verified",
    "compromise_confirmed",
)


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for field in AUTHORITY_FIELDS:
        assert getattr(result, field) is False


def assert_consistent(value):
    reference = assess_recovery_reconciliation(**value)
    result = assess_integrated_aslfr(**value)

    assert result.state.value == reference.state.value
    assert result.reason_codes == reference.reason_codes
    assert result.operation_id == value["operation_id"]
    assert result.reviewable == reference.reviewable

    denied(result)

    if not result.reviewable:
        assert result.pair is None
        assert result.reconciliation_sha256 is None

    return result


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_integrated_recovery_reference(formation, reverse):
    value = scenario(formation, reverse)
    active = replace(value["active"])
    standby = replace(value["standby"])

    result = assert_consistent(value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.pair == value["pair_reference"]
    assert result.reconciliation_sha256 == (
        value["journal"].journal_sha256
    )

    assert value["active"] == active
    assert value["standby"] == standby


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("field", (
    "active_health",
    "standby_health",
    "ownership",
    "fencing",
    "continuity",
    "journal",
))
def test_missing_evidence_remains_nonoperational(formation, field):
    value = scenario(formation)
    value[field] = None

    result = assert_consistent(value)

    assert not result.reviewable
    assert result.state in (
        State.INSUFFICIENT_EVIDENCE,
        State.CONFLICTING,
        State.REJECTED,
        State.STALE,
    )


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("role", ("active", "standby"))
def test_generation_change(formation, role):
    value = scenario(formation)

    value[role] = replace(
        value[role],
        component_generation=(
            value[role].component_generation+1
        ),
    )

    result = assert_consistent(value)

    assert result.state is State.CONFLICTING


@pytest.mark.parametrize("field", (
    "active_participation_excluded",
    "generation_fence_consistent",
    "standby_assignment_consistent",
    "replacement_configuration_consistent",
))
@pytest.mark.parametrize("assertion", (False, None))
def test_fencing_failure(field, assertion):
    value = scenario()

    fencing = replace(
        value["fencing"], **{field: assertion}
    )

    value["fencing"] = fencing
    value["expected_fencing"] = fencing

    result = assert_consistent(value)

    assert not result.reviewable

    if assertion is False:
        assert result.state is State.REJECTED


@pytest.mark.parametrize("field", (
    "formation_isolation_reported",
    "quarantine_isolation_reported",
))
@pytest.mark.parametrize("assertion", (False, None))
def test_isolation_failure(field, assertion):
    value = scenario()

    continuity = replace(
        value["continuity"],
        **{field: assertion},
    )

    value["continuity"] = continuity
    value["expected_continuity"] = continuity

    result = assert_consistent(value)

    assert not result.reviewable

    if assertion is False:
        assert result.state is State.REJECTED


@pytest.mark.parametrize("index", range(12))
def test_missing_zone(index):
    value = scenario()

    current = value["continuity"]
    bindings = current.zone_bindings

    current = replace(
        current,
        zone_bindings=bindings[:index]+bindings[index+1:],
    )

    value["continuity"] = current
    value["expected_continuity"] = current

    result = assert_consistent(value)

    assert not result.reviewable


@pytest.mark.parametrize("index", range(144))
def test_missing_default_deny_reference(index):
    value = scenario()

    current = value["continuity"]
    pairs = current.policy_pairs

    current = replace(
        current,
        policy_pairs=pairs[:index]+pairs[index+1:],
    )

    value["continuity"] = current
    value["expected_continuity"] = current

    result = assert_consistent(value)

    assert not result.reviewable


@pytest.mark.parametrize("index", range(5))
def test_corrupted_journal_chain(index):
    value = scenario()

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

    result = assert_consistent(value)

    assert result.state is State.CONFLICTING


@pytest.mark.parametrize("index", range(5))
def test_future_journal_evidence(index):
    value = scenario()

    entries = list(value["journal"].entries)

    entries[index] = replace(
        entries[index],
        observed_at=NOW+timedelta(seconds=1),
    )

    journal = replace(
        value["journal"],
        entries=tuple(entries),
    )

    value["journal"] = journal
    value["expected_journal"] = journal

    result = assert_consistent(value)

    assert result.state is State.REJECTED


def test_duplicate_journal_entry():
    value = scenario()

    journal = value["journal"]

    journal = replace(
        journal,
        entries=journal.entries+(journal.entries[0],),
    )

    value["journal"] = journal
    value["expected_journal"] = journal

    assert assert_consistent(value).state is State.CONFLICTING


def test_stale_recovery_reference():
    value = scenario()
    value["evaluated_at"] = NOW+AGE

    result = assert_consistent(value)

    assert result.state is State.STALE


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
def test_authority_is_immutable(field):
    result = assess_integrated_aslfr(**scenario())

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_deterministic_integration_fingerprint():
    first = assess_integrated_aslfr(**scenario())
    second = assess_integrated_aslfr(**scenario())

    assert first == second
    assert first.reference_sha256 == second.reference_sha256
    assert len(first.reference_sha256) == 64


def test_formation_bound_fingerprint():
    primary = assess_integrated_aslfr(
        **scenario(RuntimeFormation.PRIMARY)
    )

    secondary = assess_integrated_aslfr(
        **scenario(RuntimeFormation.SECONDARY)
    )

    assert primary.reference_sha256 != secondary.reference_sha256


def test_invalid_component_input():
    value = scenario()
    value["active"] = None

    with pytest.raises(TypeError):
        assess_integrated_aslfr(**value)


def test_invalid_freshness_configuration():
    value = scenario()
    value["maximum_age"] = timedelta(0)

    with pytest.raises(ValueError):
        assess_integrated_aslfr(**value)
