"""Offline Layer 2 CADR reconciliation regression."""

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

from backend.app.core.layer2_cadr_reconciliation import (
    RotationReconciliationState as State,
    RotationEvidenceStage,
    RotationEvidenceEntry,
    RotationJournalReference,
    GENESIS_SHA256,
    STAGES,
    expected_stage_evidence,
    assess_rotation_reconciliation,
    rotation_reference_fingerprint,
)

from test_layer2_cadr_continuity import (
    scenario as continuity_scenario,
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
    "operational_reconciliation_established",
    "operational_continuity_established",
    "operational_coordination_established",
    "operational_eligibility_established",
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
    value = continuity_scenario(formation, reverse)
    rotation = value["reference"]

    evidence = expected_stage_evidence(
        reference=rotation,
        expected_component_health=
            value["expected_component_health"],
        expected_readiness=value["expected_readiness"],
        expected_timing=value["expected_timing"],
        expected_ownership=value["expected_ownership"],
        expected_coordination=value["expected_coordination"],
        expected_continuity=value["expected_continuity"],
    )

    observers = (
        value["expected_readiness_observer"],
        value["expected_timing_observer"],
        value["expected_coordination_observer"],
        value["expected_continuity_observer"],
        "journal-observer",
    )

    entries = []
    previous_hash = GENESIS_SHA256

    for index, stage in enumerate(STAGES, 1):
        entry = RotationEvidenceEntry(
            rotation=rotation,
            stage=stage,
            sequence=index,
            observer_id=observers[index-1],
            observed_at=NOW,
            evidence_sha256=evidence[stage],
            previous_entry_sha256=previous_hash,
        )

        entries.append(entry)
        previous_hash = entry.entry_sha256

    journal = RotationJournalReference(
        rotation=rotation,
        observer_id="journal-observer",
        observed_at=NOW,
        entries=tuple(entries),
        original_strategy_generation=
            rotation.revision.strategy_generation,
        proposed_strategy_generation=
            rotation.revision.strategy_generation+1,
        original_configuration_sha256=
            rotation.revision.configuration_sha256,
        proposed_configuration_sha256=
            rotation.target_configuration_sha256,
        rollback_configuration_sha256=
            rotation.revision.configuration_sha256,
        history_complete=True,
        original_revision_preserved=True,
        rollback_reference_consistent=True,
    )

    value.update({
        "journal": journal,
        "expected_journal": journal,
        "expected_journal_observer": "journal-observer",
    })

    return value


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


def change(value, **updates):
    item = replace(value["journal"], **updates)
    value["journal"] = item
    value["expected_journal"] = item


def entry_change(value, index, **updates):
    entries = list(value["journal"].entries)
    entries[index] = replace(entries[index], **updates)
    change(value, entries=tuple(entries))


def rechain(entries):
    result = []
    previous = GENESIS_SHA256

    for entry in entries:
        entry = replace(entry, previous_entry_sha256=previous)
        result.append(entry)
        previous = entry.entry_sha256

    return tuple(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_reconciliation(formation, reverse):
    value = scenario(formation, reverse)
    result = assess_rotation_reconciliation(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.reference == value["reference"]
    assert result.journal_sha256 == value["journal"].journal_sha256

    denied(result)
    denied(value["journal"])

    for entry in value["journal"].entries:
        denied(entry)


def test_missing_journal():
    value = scenario()
    value["journal"] = None

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_missing_evidence_stage(index):
    value = scenario()
    entries = value["journal"].entries

    change(
        value,
        entries=rechain(entries[:index]+entries[index+1:]),
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_duplicate_evidence_stage(index):
    value = scenario()
    entries = value["journal"].entries

    change(
        value,
        entries=entries+(entries[index],),
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_corrupted_chain(index):
    value = scenario()

    entry_change(
        value, index,
        previous_entry_sha256="f"*64,
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_evidence_digest_mismatch(index):
    value = scenario()

    entry_change(
        value, index,
        evidence_sha256="e"*64,
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_wrong_stage_observer(index):
    value = scenario()

    entry_change(
        value, index,
        observer_id="unexpected-observer",
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_future_evidence(index):
    value = scenario()

    entry_change(
        value, index,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_evidence_predates_reference(index):
    value = scenario()

    entry_change(
        value, index,
        observed_at=NOW-timedelta(seconds=10),
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_wrong_sequence(index):
    value = scenario()

    entry_change(
        value, index,
        sequence=(index+1)%5+1,
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_reordered_journal():
    value = scenario()

    change(
        value,
        entries=tuple(reversed(value["journal"].entries)),
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", (
    "original_strategy_generation",
    "proposed_strategy_generation",
))
@pytest.mark.parametrize("delta", (-1, 1, 10))
def test_generation_mismatch(name, delta):
    value = scenario()

    change(
        value,
        **{name: getattr(value["journal"], name)+delta},
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", (
    "original_configuration_sha256",
    "proposed_configuration_sha256",
    "rollback_configuration_sha256",
))
def test_configuration_mismatch(name):
    value = scenario()

    change(value, **{name: "f"*64})

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", (
    "history_complete",
    "original_revision_preserved",
    "rollback_reference_consistent",
))
@pytest.mark.parametrize("assertion", (False, None))
def test_reconciliation_assertion(name, assertion):
    value = scenario()
    change(value, **{name: assertion})

    result = assess_rotation_reconciliation(**value)

    assert result.state is (
        State.REJECTED if assertion is False
        else State.INSUFFICIENT_EVIDENCE
    )

    denied(result)


@pytest.mark.parametrize("observer", (
    "expected_readiness_observer",
    "expected_timing_observer",
    "expected_ownership_observer",
    "expected_coordination_observer",
    "expected_continuity_observer",
))
def test_journal_observer_collision(observer):
    value = scenario()

    identity = value[observer]
    value["expected_journal_observer"] = identity

    change(value, observer_id=identity)

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_future_journal():
    value = scenario()

    change(
        value,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_journal_postdates_evidence_requirement():
    value = scenario()

    change(
        value,
        observed_at=NOW-timedelta(microseconds=1),
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_stale_evidence_chain():
    value = scenario()
    value["evaluated_at"] = NOW+AGE

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.STALE
    denied(result)


def test_supplied_expected_journal_mismatch():
    value = scenario()

    value["journal"] = replace(
        value["journal"],
        proposed_configuration_sha256="f"*64,
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_health_reassessment():
    value = scenario()

    value["component"] = replace(
        value["component"],
        status=ComponentStatus.UNAVAILABLE,
    )

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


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

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_strategy_reassessment():
    value = scenario()
    value["target"].parameters["revision"] = 99

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_continuity_reassessment():
    value = scenario()

    continuity = replace(
        value["continuity"],
        formation_isolation_reported=False,
    )

    value["continuity"] = continuity
    value["expected_continuity"] = continuity

    result = assess_rotation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_missing_policy_reassessment():
    value = scenario()

    continuity = replace(
        value["continuity"],
        policy_pairs=value["continuity"].policy_pairs[:-1],
    )

    value["continuity"] = continuity
    value["expected_continuity"] = continuity

    result = assess_rotation_reconciliation(**value)

    assert not result.reviewable
    denied(result)


def test_deterministic_journal_fingerprint():
    first = scenario()["journal"]
    second = scenario()["journal"]

    assert first == second
    assert first.journal_sha256 == second.journal_sha256
    assert len(first.journal_sha256) == 64


def test_formation_bound_fingerprint():
    primary = scenario()["journal"]

    secondary = scenario(
        RuntimeFormation.SECONDARY
    )["journal"]

    assert primary.journal_sha256 != secondary.journal_sha256


def test_fingerprint_domain_separation():
    reference = scenario()["reference"]

    assert (
        rotation_reference_fingerprint("FIRST", reference)
        != rotation_reference_fingerprint("SECOND", reference)
    )


@pytest.mark.parametrize("invalid", (
    0, -1, 6, True, None, "1",
))
def test_invalid_sequence(invalid):
    entry = scenario()["journal"].entries[0]

    with pytest.raises(ValueError):
        replace(entry, sequence=invalid)


@pytest.mark.parametrize("invalid", (
    "", "a"*63, "A"*64, "g"*64, True, None,
))
def test_invalid_evidence_digest(invalid):
    entry = scenario()["journal"].entries[0]

    with pytest.raises(ValueError):
        replace(entry, evidence_sha256=invalid)


@pytest.mark.parametrize("name", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", (
    "assessment", "journal", "entry",
))
def test_authority_immutable(name, kind):
    value = scenario()

    item = {
        "assessment":
            assess_rotation_reconciliation(**value),
        "journal": value["journal"],
        "entry": value["journal"].entries[0],
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(item, name, True)

    assert getattr(item, name) is False
