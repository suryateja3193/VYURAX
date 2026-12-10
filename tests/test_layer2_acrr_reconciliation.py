"""Offline Layer 2 ACRR reconciliation regression."""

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

from backend.app.core.layer2_acrr_reconciliation import (
    RemediationReconciliationState as State,
    RemediationEvidenceStage,
    RemediationEvidenceEntry,
    RemediationJournalReference,
    RECONCILIATION_ASSERTIONS,
    GENESIS_SHA256,
    STAGES,
    expected_stage_evidence,
    remediation_reference_fingerprint,
    assess_remediation_reconciliation,
)

from test_layer2_acrr_continuity import (
    scenario as continuity_scenario,
    denied as continuity_denied,
    NOW,
    AGE,
)


AUTHORITY_FIELDS = (
    "operational_reconciliation_established",
    "durable_journal_verified",
    "journal_mutation_authorized",
    "operational_evidence_chain_verified",
    "remediation_completion_verified",
    "trust_restoration_verified",
    "quarantine_release_verified",
)


def scenario(formation=RuntimeFormation.PRIMARY, reverse=False):
    value = continuity_scenario(formation, reverse)
    reference = value["reference"]

    evidence = expected_stage_evidence(
        reference=reference,
        expected_target_health=value["expected_target_health"],
        expected_active_health=value["expected_active_health"],
        expected_readiness=value["expected_readiness"],
        expected_ownership=value["expected_ownership"],
        expected_coordination=value["expected_coordination"],
        expected_continuity=value["expected_continuity"],
    )

    observers = (
        value["expected_readiness_observer"],
        value["expected_readiness_observer"],
        value["expected_coordination_observer"],
        value["expected_continuity_observer"],
        "acrr-journal-observer",
    )

    entries = []
    previous_hash = GENESIS_SHA256

    for index, stage in enumerate(STAGES, 1):
        entry = RemediationEvidenceEntry(
            remediation=reference,
            stage=stage,
            sequence=index,
            observer_id=observers[index-1],
            observed_at=NOW,
            evidence_sha256=evidence[stage],
            previous_entry_sha256=previous_hash,
        )

        entries.append(entry)
        previous_hash = entry.entry_sha256

    journal = RemediationJournalReference(
        remediation=reference,
        operation_id=value["operation_id"],
        observer_id="acrr-journal-observer",
        observed_at=NOW,
        entries=tuple(entries),
        original_target_generation=reference.target.generation,
        proposed_target_generation=reference.target.generation+1,
        active_component_generation=reference.active.generation,
        strategy_generation=reference.strategy_generation,
        trusted_configuration_sha256=
            value["expected_configuration_sha256"],
        rollback_configuration_sha256=
            value["expected_rollback_configuration_sha256"],
        policy_reference_sha256=
            value["expected_policy_reference_sha256"],
        **{
            name: True
            for name in RECONCILIATION_ASSERTIONS
        },
    )

    value.update({
        "journal": journal,
        "expected_journal": journal,
        "expected_journal_observer": "acrr-journal-observer",
    })

    return value


def denied(result):
    continuity_denied(result)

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
    previous_hash = GENESIS_SHA256

    for entry in entries:
        entry = replace(
            entry,
            previous_entry_sha256=previous_hash,
        )

        result.append(entry)
        previous_hash = entry.entry_sha256

    return tuple(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_reconciliation(formation, reverse):
    value = scenario(formation, reverse)
    result = assess_remediation_reconciliation(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.reference == value["reference"]
    assert result.journal_sha256 == value["journal"].journal_sha256
    assert result.operation_id == value["operation_id"]

    denied(result)
    denied(value["journal"])

    for entry in value["journal"].entries:
        denied(entry)


@pytest.mark.parametrize("name", (
    "reference",
    "target_health",
    "active_health",
    "readiness",
    "ownership",
    "coordination",
    "continuity",
    "journal",
))
def test_missing_reference(name):
    value = scenario()
    value[name] = None

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reviewable
    assert result.reference is None
    assert result.journal_sha256 is None
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_missing_stage(index):
    value = scenario()
    entries = value["journal"].entries

    change(
        value,
        entries=rechain(entries[:index]+entries[index+1:]),
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_duplicate_stage(index):
    value = scenario()
    entries = value["journal"].entries

    change(
        value,
        entries=entries+(entries[index],),
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_corrupted_chain(index):
    value = scenario()

    entry_change(
        value, index,
        previous_entry_sha256="f"*64,
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_wrong_evidence_digest(index):
    value = scenario()

    entry_change(
        value, index,
        evidence_sha256="f"*64,
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_wrong_observer(index):
    value = scenario()

    entry_change(
        value, index,
        observer_id="unexpected-observer",
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_future_stage(index):
    value = scenario()

    entry_change(
        value, index,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_stage_predates_evidence(index):
    value = scenario()

    entry_change(
        value, index,
        observed_at=NOW-timedelta(seconds=30),
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_wrong_sequence(index):
    value = scenario()

    entry_change(
        value, index,
        sequence=(index+1)%5+1,
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_reordered_journal():
    value = scenario()

    change(
        value,
        entries=tuple(reversed(value["journal"].entries)),
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", (
    "original_target_generation",
    "proposed_target_generation",
    "active_component_generation",
    "strategy_generation",
))
@pytest.mark.parametrize("delta", (-1, 1, 10))
def test_generation_conflict(name, delta):
    value = scenario()

    change(
        value,
        **{name: getattr(value["journal"], name)+delta},
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", (
    "trusted_configuration_sha256",
    "rollback_configuration_sha256",
    "policy_reference_sha256",
))
def test_configuration_conflict(name):
    value = scenario()
    change(value, **{name: "f"*64})

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", RECONCILIATION_ASSERTIONS)
@pytest.mark.parametrize("assertion", (False, None))
def test_reconciliation_assertions(name, assertion):
    value = scenario()
    change(value, **{name: assertion})

    result = assess_remediation_reconciliation(**value)

    assert result.state is (
        State.REJECTED if assertion is False
        else State.INSUFFICIENT_EVIDENCE
    )

    denied(result)


@pytest.mark.parametrize("name", RECONCILIATION_ASSERTIONS)
@pytest.mark.parametrize("invalid", (0, 1, "true"))
def test_invalid_assertions(name, invalid):
    with pytest.raises(TypeError):
        replace(
            scenario()["journal"],
            **{name: invalid},
        )


@pytest.mark.parametrize("observer", (
    "target-health-observer",
    "active-health-observer",
    "readiness-observer",
    "ownership-observer",
    "coordination-observer",
    "acrr-continuity-observer",
))
def test_observer_collision(observer):
    value = scenario()

    value["expected_journal_observer"] = observer
    change(value, observer_id=observer)

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_wrong_journal_observer():
    value = scenario()
    change(value, observer_id="unexpected-observer")

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_future_journal():
    value = scenario()

    change(
        value,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_journal_predates_continuity():
    value = scenario()

    change(
        value,
        observed_at=NOW-timedelta(microseconds=1),
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_stale_complete_chain():
    value = scenario()
    value["evaluated_at"] = NOW+AGE

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.STALE
    denied(result)


def test_expected_journal_mismatch():
    value = scenario()

    value["journal"] = replace(
        value["journal"],
        trusted_configuration_sha256="f"*64,
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_operation_identity_mismatch():
    value = scenario()
    change(value, operation_id="different-operation")

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_target_quarantine_reassessment():
    value = scenario()

    value["target"] = replace(
        value["target"],
        status=ComponentStatus.HEALTHY,
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_active_health_reassessment():
    value = scenario()

    value["active"] = replace(
        value["active"],
        status=ComponentStatus.UNAVAILABLE,
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("name", ("target", "active"))
def test_component_generation_reassessment(name):
    value = scenario()

    value[name] = replace(
        value[name],
        component_generation=value[name].component_generation+1,
    )

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("participant", ("target", "active"))
@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_ownership_reassessment(participant, kind):
    value = scenario()

    item = replace(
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

    value["ownership"] = item
    value["expected_ownership"] = item

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_continuity_reassessment():
    value = scenario()

    item = replace(
        value["continuity"],
        quarantine_isolation_reported=False,
    )

    value["continuity"] = item
    value["expected_continuity"] = item

    result = assess_remediation_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("index", (0, 35, 71, 72, 107, 143))
def test_missing_policy_reassessment(index):
    value = scenario()

    pairs = value["continuity"].policy_pairs

    item = replace(
        value["continuity"],
        policy_pairs=pairs[:index]+pairs[index+1:],
    )

    value["continuity"] = item
    value["expected_continuity"] = item

    result = assess_remediation_reconciliation(**value)

    assert not result.reviewable
    denied(result)


def test_record_fingerprint_reassessment():
    value = scenario()

    value["record"] = replace(
        value["record"],
        reason="Modified remediation record",
    )

    result = assess_remediation_reconciliation(**value)

    assert not result.reviewable
    denied(result)


def test_deterministic_fingerprint():
    first = scenario()["journal"]
    second = scenario()["journal"]

    assert first == second
    assert first.journal_sha256 == second.journal_sha256
    assert len(first.journal_sha256) == 64


def test_formation_bound_fingerprint():
    first = scenario()["journal"]
    second = scenario(RuntimeFormation.SECONDARY)["journal"]

    assert first.journal_sha256 != second.journal_sha256


def test_domain_separation():
    reference = scenario()["reference"]

    assert (
        remediation_reference_fingerprint("FIRST", reference)
        != remediation_reference_fingerprint("SECOND", reference)
    )


@pytest.mark.parametrize("invalid", (
    0, -1, 6, True, None, "1",
))
def test_invalid_sequence(invalid):
    with pytest.raises(ValueError):
        replace(
            scenario()["journal"].entries[0],
            sequence=invalid,
        )


@pytest.mark.parametrize("invalid", (
    "", "a"*63, "A"*64, "g"*64, True, None,
))
def test_invalid_evidence_digest(invalid):
    with pytest.raises(ValueError):
        replace(
            scenario()["journal"].entries[0],
            evidence_sha256=invalid,
        )


@pytest.mark.parametrize("name", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", (
    "assessment", "journal", "entry",
))
def test_authority_immutable(name, kind):
    value = scenario()

    item = {
        "assessment":
            assess_remediation_reconciliation(**value),
        "journal": value["journal"],
        "entry": value["journal"].entries[0],
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(item, name, True)

    assert getattr(item, name) is False
