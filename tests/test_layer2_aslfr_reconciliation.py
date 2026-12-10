"""Offline recovery evidence reconciliation regression."""

from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
)

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_reconciliation import (
    EvidenceStage,
    REQUIRED_STAGES,
    GENESIS_DIGEST,
    ReconciliationState as State,
    RecoveryJournalEntry,
    RecoveryJournalReference,
    reference_fingerprint,
    stage_fingerprints,
    assess_recovery_reconciliation,
)

from test_layer2_aslfr_continuity import build
from test_layer2_aslfr_health import NOW, AGE


def scenario(
    formation=RuntimeFormation.PRIMARY,
    reverse=False,
):
    value = build(formation, reverse)

    fingerprints = stage_fingerprints(
        **{
            key: value[key]
            for key in (
                "operation_id",
                "pair_reference",
                "active_health",
                "standby_health",
                "ownership",
                "fencing",
                "continuity",
            )
        }
    )

    previous = GENESIS_DIGEST
    entries = []

    for index, stage in enumerate(REQUIRED_STAGES, 1):
        entry = RecoveryJournalEntry(
            record_id=f"record-{index}",
            operation_id=value["operation_id"],
            pair=value["pair_reference"],
            stage=stage,
            sequence=index,
            observed_at=NOW-timedelta(seconds=1),
            evidence_sha256=fingerprints[stage],
            previous_entry_sha256=previous,
        )

        entries.append(entry)
        previous = entry.entry_sha256

    journal = RecoveryJournalReference(
        operation_id=value["operation_id"],
        pair=value["pair_reference"],
        observer_id="journal-observer",
        observed_at=NOW-timedelta(seconds=1),
        entries=tuple(entries),
    )

    value.update({
        "journal": journal,
        "expected_journal": journal,
        "expected_journal_observer": "journal-observer",
    })

    return value


def denied(value):
    assert value.reference_decision is ReferenceDecision.DENY
    assert value.human_review_required is True

    for name in (
        "execution_authorized",
        "recovery_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "durable_journal_write_authorized",
        "journal_mutation_authorized",
        "component_mutation_authorized",
        "standby_promotion_authorized",
        "ownership_acquisition_authorized",
        "ownership_release_authorized",
        "durable_ownership_verified",
        "operational_fencing_verified",
        "operational_evidence_authenticated",
        "live_segmentation_verified",
        "operational_reconciliation_established",
    ):
        assert getattr(value, name) is False


def change(value, **changes):
    journal = replace(value["journal"], **changes)
    value["journal"] = journal
    value["expected_journal"] = journal


def alter_entry(value, index, **changes):
    entries = list(value["journal"].entries)
    entries[index] = replace(entries[index], **changes)
    change(value, entries=tuple(entries))


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_reference(formation, reverse):
    value = scenario(formation, reverse)
    result = assess_recovery_reconciliation(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.journal_sha256 == (
        value["journal"].journal_sha256
    )

    denied(result)
    denied(value["journal"])

    for entry in value["journal"].entries:
        denied(entry)


def test_empty_journal():
    value = scenario()
    change(value, entries=())

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("length", range(1, 5))
def test_incomplete_journal_suffix(length):
    value = scenario()
    change(value, entries=value["journal"].entries[:length])

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_evidence_binding_mismatch(index):
    value = scenario()

    alter_entry(
        value, index, evidence_sha256="f"*64,
    )

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING
    assert any(
        "EVIDENCE_BINDING_MISMATCH" in reason
        for reason in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_hash_chain_mismatch(index):
    value = scenario()

    alter_entry(
        value, index,
        previous_entry_sha256="f"*64,
    )

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING
    assert any(
        "HASH_CHAIN_MISMATCH" in reason
        for reason in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_invalid_sequence_order(index):
    value = scenario()
    alter_entry(value, index, sequence=99)

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_record_operation_mismatch(index):
    value = scenario()

    alter_entry(
        value, index, operation_id="different-operation",
    )

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_record_pair_mismatch(index):
    value = scenario()
    other = scenario(RuntimeFormation.SECONDARY)

    alter_entry(
        value, index, pair=other["pair_reference"],
    )

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_future_record(index):
    value = scenario()

    alter_entry(
        value, index,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("index", range(5))
def test_record_postdates_journal(index):
    value = scenario()
    alter_entry(value, index, observed_at=NOW)

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("age", (60, 61, 120, 300))
def test_stale_complete_reference(age):
    value = scenario()
    timestamp = NOW-timedelta(seconds=age)

    entries = []
    previous = GENESIS_DIGEST

    for entry in value["journal"].entries:
        entry = replace(
            entry,
            observed_at=timestamp,
            previous_entry_sha256=previous,
        )

        entries.append(entry)
        previous = entry.entry_sha256

    change(
        value,
        observed_at=timestamp,
        entries=tuple(entries),
    )

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.STALE
    denied(result)


def test_missing_supplied_journal():
    value = scenario()
    value["journal"] = None

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


def test_independent_journal_conflict():
    value = scenario()

    value["journal"] = replace(
        value["journal"],
        observer_id="different-observer",
    )

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_duplicate_record_replay():
    value = scenario()
    entries = value["journal"].entries

    change(value, entries=entries+(entries[0],))

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING

    for code in (
        "DUPLICATE_RECORD_ID",
        "REPLAYED_ENTRY",
        "REPLAYED_EVIDENCE",
        "DUPLICATE_STAGE",
    ):
        assert any(code in reason for reason in result.reason_codes)

    denied(result)


def test_reordered_journal():
    value = scenario()

    change(
        value,
        entries=tuple(reversed(value["journal"].entries)),
    )

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("observer_key", (
    "expected_ownership_observer",
    "expected_fencing_observer",
    "expected_continuity_observer",
))
def test_observer_collision(observer_key):
    value = scenario()

    observer = value[observer_key]

    value["expected_journal_observer"] = observer
    change(value, observer_id=observer)

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("role", ("active", "standby"))
def test_current_generation_reassessment(role):
    value = scenario()

    value[role] = replace(
        value[role],
        component_generation=(
            value[role].component_generation+1
        ),
    )

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", (
    "active_participation_excluded",
    "generation_fence_consistent",
    "standby_assignment_consistent",
    "replacement_configuration_consistent",
))
def test_fencing_reassessment(field):
    value = scenario()

    fencing = replace(
        value["fencing"], **{field: False}
    )

    value["fencing"] = fencing
    value["expected_fencing"] = fencing

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("field", (
    "quarantine_isolation_reported",
    "formation_isolation_reported",
))
def test_isolation_reassessment(field):
    value = scenario()

    continuity = replace(
        value["continuity"], **{field: False}
    )

    value["continuity"] = continuity
    value["expected_continuity"] = continuity

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("field", (
    "evidence_sha256",
    "previous_entry_sha256",
))
@pytest.mark.parametrize("invalid", (
    "", "a"*63, "a"*65, "A"*64, "g"*64, True, None,
))
def test_invalid_digest(field, invalid):
    entry = scenario()["journal"].entries[0]

    with pytest.raises(ValueError):
        replace(entry, **{field: invalid})


@pytest.mark.parametrize("invalid", (
    0, -1, 129, True, None, "1",
))
def test_invalid_sequence(invalid):
    entry = scenario()["journal"].entries[0]

    with pytest.raises(ValueError):
        replace(entry, sequence=invalid)


@pytest.mark.parametrize("field", (
    "record_id", "operation_id",
))
@pytest.mark.parametrize("invalid", (
    "", " ", "a"*257, "record\n", True, None,
))
def test_invalid_identity(field, invalid):
    entry = scenario()["journal"].entries[0]

    with pytest.raises(ValueError):
        replace(entry, **{field: invalid})


def test_naive_timestamp():
    entry = scenario()["journal"].entries[0]

    with pytest.raises(ValueError):
        replace(
            entry,
            observed_at=NOW.replace(tzinfo=None),
        )


def test_future_journal():
    value = scenario()

    change(
        value,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_journal_operation_mismatch():
    value = scenario()
    change(value, operation_id="different-operation")

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_journal_pair_mismatch():
    value = scenario()
    other = scenario(RuntimeFormation.SECONDARY)

    change(value, pair=other["pair_reference"])

    result = assess_recovery_reconciliation(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_deterministic_fingerprint():
    first = scenario()["journal"]
    second = scenario()["journal"]

    assert first.journal_sha256 == second.journal_sha256
    assert len(first.journal_sha256) == 64


def test_fingerprint_domain_separation():
    value = scenario()["journal"]

    assert (
        reference_fingerprint("ONE", value)
        != reference_fingerprint("TWO", value)
    )


def test_fingerprint_preserves_tuple_order():
    journal = scenario()["journal"]

    assert journal.journal_sha256 != replace(
        journal,
        entries=tuple(reversed(journal.entries)),
    ).journal_sha256


@pytest.mark.parametrize("age", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(seconds=301),
    True, None, 60,
))
def test_invalid_maximum_age(age):
    value = scenario()
    value["maximum_age"] = age

    with pytest.raises(ValueError):
        assess_recovery_reconciliation(**value)


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "recovery_authorized",
    "automatic_failover_authorized",
    "durable_journal_write_authorized",
    "journal_mutation_authorized",
    "durable_ownership_verified",
    "operational_fencing_verified",
    "operational_reconciliation_established",
))
@pytest.mark.parametrize("kind", (
    "assessment", "journal", "entry",
))
def test_authority_immutable(field, kind):
    value = scenario()

    result = {
        "assessment": assess_recovery_reconciliation(**value),
        "journal": value["journal"],
        "entry": value["journal"].entries[0],
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False
