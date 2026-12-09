"""Permanent non-executing enforcement planning regression."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import product, permutations

import pytest

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_access_policy import AccessAction

from backend.app.core.layer2_access_enforcement import (
    ENFORCEMENT_PLAN_SCHEMA_VERSION,
    MAX_PLAN_REVISION,
    MAX_PLAN_VALIDITY,
    EnforcementPlanningState as State,
    PlannedDenyKind,
    EnforcementPlanReference,
    build_enforcement_plan,
    revalidate_enforcement_plan,
)

from test_layer2_access_policy import (
    NOW, AGE, endpoint,
)

from test_layer2_access_inventory import (
    pair, inventory,
)


def setup(pairs=None):
    snapshot, reference = inventory(pairs)

    return snapshot, EnforcementPlanReference(
        plan_id="plan-one",
        plan_revision=2,
        inventory_reference=reference,
    )


def build(value=None, **changes):
    snapshot, reference = value or setup()

    arguments = {
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
        "requested_validity": timedelta(seconds=30),
    }

    arguments.update(changes)

    return build_enforcement_plan(snapshot, **arguments)


def revalidate(plan, value=None, **changes):
    snapshot, reference = value or setup()

    arguments = {
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    arguments.update(changes)

    return revalidate_enforcement_plan(
        plan,
        snapshot,
        **arguments,
    )


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY

    for field in (
        "execution_authorized",
        "communication_authorized",
        "access_authorized",
        "principal_authenticated",
        "policy_authenticated",
        "live_policy_verified",
        "live_topology_verified",
        "live_inventory_verified",
        "live_resource_ownership_verified",
        "firewall_modification_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "enforcement_performed",
        "operationally_executable",
    ):
        assert getattr(result, field) is False

    if result.plan is not None:
        assert result.plan.reference_decision is ReferenceDecision.DENY

        for field in (
            "execution_authorized",
            "communication_authorized",
            "access_authorized",
            "firewall_modification_authorized",
            "operationally_executable",
        ):
            assert getattr(result.plan, field) is False

        for item in result.plan.entries:
            assert item.reference_decision is ReferenceDecision.DENY
            assert item.execution_authorized is False
            assert item.communication_authorized is False
            assert item.access_authorized is False
            assert item.firewall_modification_authorized is False


ZONE_BINDINGS = tuple(product(Formation, range(1, 7)))


@pytest.mark.parametrize("source", ZONE_BINDINGS)
@pytest.mark.parametrize("destination", ZONE_BINDINGS)
@pytest.mark.parametrize("action", tuple(AccessAction))
def test_all_zone_pairs_through_enforcement_planning(
    source, destination, action,
):
    item = pair(
        source=endpoint(source[0], "ACTIVE", source[1]),
        destination=endpoint(
            destination[0], "STANDBY", destination[1],
        ),
        action=action,
    )

    value = setup((item,))
    result = build(value)

    assert result.state is State.CURRENT_REFERENCE
    assert result.reference_consistent is True
    assert len(result.plan.entries) == 1

    entry = result.plan.entries[0]

    assert entry.source == item[0].request.source
    assert entry.destination == item[0].request.destination
    assert entry.principal_id == item[0].request.principal_id
    assert entry.action is action
    assert entry.kind is PlannedDenyKind.EXPLICIT_DENY
    assert entry.selected_rule_id == "rule-1"
    assert entry.policy_revision == 2
    assert len(entry.evidence_fingerprint) == 64

    denied(result)

    verified = revalidate(result.plan, value)

    assert verified.state is State.CURRENT_REFERENCE
    assert verified.plan == result.plan

    denied(verified)


@pytest.mark.parametrize("source", ZONE_BINDINGS)
@pytest.mark.parametrize("destination", ZONE_BINDINGS)
def test_default_deny_planning(source, destination):
    item, reference = pair(
        source=endpoint(source[0], "ACTIVE", source[1]),
        destination=endpoint(
            destination[0], "STANDBY", destination[1],
        ),
    )

    value = setup(((
        replace(item, rules=()),
        replace(reference, rule_references=()),
    ),))

    result = build(value)

    assert result.state is State.CURRENT_REFERENCE

    entry = result.plan.entries[0]

    assert entry.kind is PlannedDenyKind.DEFAULT_DENY
    assert entry.selected_rule_id is None

    denied(result)


@pytest.mark.parametrize("count", (1, 2, 8, 24, 128))
def test_complete_inventory_plan(count):
    value = setup(tuple(
        pair(index)
        for index in range(1, count+1)
    ))

    result = build(value)

    assert result.state is State.CURRENT_REFERENCE
    assert len(result.plan.entries) == count

    denied(result)


@pytest.mark.parametrize("channel", (
    "policy", "rule", "source_membership",
    "source_topology", "destination_membership",
    "destination_topology",
))
@pytest.mark.parametrize("verification", tuple(Verification))
def test_noncurrent_inventory_cannot_create_plan(
    channel, verification,
):
    item, reference = pair()

    if channel == "policy":
        item = replace(
            item,
            observation=replace(
                item.observation,
                verification_state=verification,
            ),
        )

    elif channel == "rule":
        item = replace(
            item,
            rules=(
                replace(
                    item.rules[0],
                    verification_state=verification,
                ),
            ),
        )

    else:
        side, kind = channel.split("_")
        field = f"{side}_evidence"
        evidence = getattr(item, field)

        item = replace(
            item,
            **{
                field: replace(
                    evidence,
                    **{
                        kind: replace(
                            getattr(evidence, kind),
                            verification_state=verification,
                        ),
                    },
                ),
            },
        )

    result = build(setup(((item, reference),)))

    expected = {
        "VERIFIED": State.CURRENT_REFERENCE,
        "REJECTED": State.REJECTED,
        "CONFLICTING": State.CONFLICTING,
        "STALE": State.STALE,
    }.get(
        verification.value,
        State.INSUFFICIENT_EVIDENCE,
    )

    assert result.state is expected

    assert (result.plan is not None) == (
        verification is Verification.VERIFIED
    )

    denied(result)


@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
    (MAX_PLAN_REVISION, State.CONFLICTING),
))
def test_inventory_revision_blocks_plan(revision, expected):
    snapshot, reference = setup()

    result = build((
        replace(snapshot, inventory_revision=revision),
        reference,
    ))

    assert result.state is expected

    if expected is not State.CURRENT_REFERENCE:
        assert result.plan is None

    denied(result)


def test_empty_inventory_cannot_create_plan():
    result = build(setup(()))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.plan is None

    denied(result)


@pytest.mark.parametrize("case", (
    "missing", "unexpected", "duplicate",
))
def test_incomplete_inventory_cannot_create_plan(case):
    snapshot, reference = setup((pair(1), pair(2)))

    if case == "missing":
        snapshot = replace(
            snapshot,
            observations=snapshot.observations[:1],
        )
        expected = State.INSUFFICIENT_EVIDENCE

    elif case == "unexpected":
        reference = replace(
            reference,
            inventory_reference=replace(
                reference.inventory_reference,
                entries=reference.inventory_reference.entries[:1],
            ),
        )
        expected = State.CONFLICTING

    else:
        snapshot = replace(
            snapshot,
            observations=snapshot.observations*2,
        )
        expected = State.CONFLICTING

    result = build((snapshot, reference))

    assert result.state is expected
    assert result.plan is None

    denied(result)


@pytest.mark.parametrize("seconds", (1, 5, 15, 30, 60, 300))
def test_plan_validity_is_bounded_by_evidence(seconds):
    result = build(
        requested_validity=timedelta(seconds=seconds),
    )

    assert result.state is State.CURRENT_REFERENCE

    # Fixtures contain resource and rule evidence one
    # second older than the evaluation timestamp.
    assert result.plan.valid_until == (
        NOW+timedelta(seconds=min(seconds, 59))
    )

    denied(result)


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(minutes=5, microseconds=1),
    None, 60, "60",
))
def test_invalid_requested_validity(value):
    with pytest.raises(ValueError):
        build(requested_validity=value)


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=1, microseconds=1),
    None, 60, "60",
))
def test_invalid_evidence_age(value):
    with pytest.raises(ValueError):
        build(maximum_age=value)


@pytest.mark.parametrize("seconds,expected", (
    (0, State.CURRENT_REFERENCE),
    (1, State.CURRENT_REFERENCE),
    (29, State.CURRENT_REFERENCE),
    (30, State.STALE),
    (31, State.STALE),
))
def test_plan_expiry_is_exclusive(seconds, expected):
    plan = build().plan

    result = revalidate(
        plan,
        evaluated_at=NOW+timedelta(seconds=seconds),
    )

    assert result.state is expected

    if expected is State.STALE:
        assert "PLAN_EXPIRED" in result.reason_codes
        assert result.plan is None

    denied(result)


def test_future_plan_rejected():
    plan = build().plan

    plan = replace(
        plan,
        created_at=NOW+timedelta(seconds=1),
    )

    result = revalidate(plan)

    assert result.state is State.REJECTED
    assert "PLAN_FROM_FUTURE" in result.reason_codes

    denied(result)


def test_plan_cannot_predate_inventory():
    plan = build().plan

    plan = replace(
        plan,
        created_at=NOW-timedelta(seconds=1),
    )

    result = revalidate(plan)

    assert result.state is State.CONFLICTING
    assert "PLAN_PREDATES_INVENTORY" in result.reason_codes

    denied(result)


def test_plan_id_mismatch():
    plan = replace(
        build().plan,
        plan_id="different-plan",
    )

    result = revalidate(plan)

    assert result.state is State.CONFLICTING
    assert "PLAN_ID_MISMATCH" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
))
def test_plan_revision_validation(revision, expected):
    plan = replace(
        build().plan,
        plan_revision=revision,
    )

    result = revalidate(plan)

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
))
def test_plan_inventory_revision_validation(revision, expected):
    plan = replace(
        build().plan,
        inventory_revision=revision,
    )

    result = revalidate(plan)

    assert result.state is expected

    denied(result)


def test_plan_inventory_identity_mismatch():
    plan = replace(
        build().plan,
        inventory_id="different-inventory",
    )

    result = revalidate(plan)

    assert result.state is State.CONFLICTING
    assert "PLAN_INVENTORY_ID_MISMATCH" in result.reason_codes

    denied(result)


def test_altered_evidence_fingerprint_rejected():
    plan = replace(
        build().plan,
        evidence_fingerprint="0"*64,
    )

    result = revalidate(plan)

    assert result.state is State.CONFLICTING
    assert (
        "PLAN_EVIDENCE_FINGERPRINT_MISMATCH"
        in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("field,value", (
    ("binding_id", "other-binding"),
    ("request_id", "other-request"),
    ("principal_id", "other-principal"),
    ("source", endpoint(zone=3)),
    ("destination", endpoint(zone=4)),
    ("action", AccessAction.WRITE),
    ("policy_id", "different-policy"),
    ("policy_revision", 3),
    ("selected_rule_id", "other-rule"),
    ("evidence_fingerprint", "0"*64),
))
def test_altered_plan_entry_detected(field, value):
    plan = build().plan

    changed = replace(
        plan.entries[0],
        **{field: value},
    )

    result = revalidate(
        replace(plan, entries=(changed,)),
    )

    assert result.state is State.CONFLICTING
    assert "PLAN_ENTRY_CONTENT_MISMATCH" in result.reason_codes

    denied(result)


def test_plan_validity_cannot_exceed_evidence():
    plan = build().plan

    plan = replace(
        plan,
        valid_until=NOW+timedelta(seconds=120),
    )

    result = revalidate(plan)

    assert result.state is State.CONFLICTING
    assert "PLAN_VALIDITY_EXCEEDS_EVIDENCE" in result.reason_codes

    denied(result)


def test_current_inventory_changes_invalidate_existing_plan():
    value = setup()
    plan = build(value).plan

    snapshot, reference = value
    item = snapshot.observations[0]

    rule = replace(
        item.rules[0],
        priority=99,
    )

    entry = reference.inventory_reference.entries[0]

    changed_reference = replace(
        entry,
        rule_references=(
            replace(
                entry.rule_references[0],
                expected_priority=99,
            ),
        ),
    )

    changed_value = (
        replace(
            snapshot,
            observations=(
                replace(item, rules=(rule,)),
            ),
        ),
        replace(
            reference,
            inventory_reference=replace(
                reference.inventory_reference,
                entries=(changed_reference,),
            ),
        ),
    )

    result = revalidate(plan, changed_value)

    assert result.state is State.CONFLICTING
    assert (
        "PLAN_EVIDENCE_FINGERPRINT_MISMATCH"
        in result.reason_codes
    )

    denied(result)


def test_revalidation_requires_current_inventory():
    value = setup()
    plan = build(value).plan

    snapshot, reference = value

    result = revalidate(
        plan,
        (
            replace(snapshot, observations=()),
            reference,
        ),
    )

    assert result.state in {
        State.INSUFFICIENT_EVIDENCE,
        State.CONFLICTING,
    }

    assert result.plan is None

    denied(result)


@pytest.mark.parametrize("order", tuple(permutations(range(3))))
@pytest.mark.parametrize(
    "reference_order",
    tuple(permutations(range(3))),
)
def test_plan_deterministic_ordering(order, reference_order):
    pairs = tuple(pair(index) for index in (1, 2, 3))

    snapshot, reference = setup(pairs)

    original = build((snapshot, reference)).plan

    changed = (
        replace(
            snapshot,
            observations=tuple(
                pairs[index][0] for index in order
            ),
        ),
        replace(
            reference,
            inventory_reference=replace(
                reference.inventory_reference,
                entries=tuple(
                    pairs[index][1]
                    for index in reference_order
                ),
            ),
        ),
    )

    result = build(changed)

    assert result.plan == original

    verified = revalidate(original, changed)

    assert verified.state is State.CURRENT_REFERENCE

    denied(result)
    denied(verified)


@pytest.mark.parametrize("value", (
    "", " ", "bad identity", "x"*257,
    "\x00", None, True, 1,
))
def test_invalid_plan_identity(value):
    _, reference = setup()

    with pytest.raises(ValueError):
        replace(reference, plan_id=value)

    with pytest.raises(ValueError):
        replace(build().plan, plan_id=value)


@pytest.mark.parametrize("value", (
    0, -1, True, False,
    None, "2", 2.0, MAX_PLAN_REVISION+1,
))
def test_invalid_plan_revision(value):
    _, reference = setup()

    with pytest.raises(ValueError):
        replace(reference, plan_revision=value)

    with pytest.raises(ValueError):
        replace(build().plan, plan_revision=value)


@pytest.mark.parametrize("value", (
    0, 2, True, False, None, "1",
))
def test_invalid_plan_schema(value):
    with pytest.raises(ValueError):
        replace(build().plan, schema_version=value)


@pytest.mark.parametrize("value", (
    "", "a"*63, "a"*65, "G"*64, "A"*64,
    None, 1,
))
def test_invalid_fingerprints(value):
    plan = build().plan

    with pytest.raises(ValueError):
        replace(plan, evidence_fingerprint=value)

    with pytest.raises(ValueError):
        replace(
            plan.entries[0],
            evidence_fingerprint=value,
        )


@pytest.mark.parametrize("value", (
    datetime(2026, 1, 1, 12),
    None, "2026-01-01T12:00:00Z",
))
def test_invalid_planning_timestamps(value):
    plan = build().plan

    with pytest.raises(ValueError):
        build(evaluated_at=value)

    with pytest.raises(ValueError):
        revalidate(plan, evaluated_at=value)

    for field in ("created_at", "valid_until"):
        with pytest.raises(ValueError):
            replace(plan, **{field: value})


@pytest.mark.parametrize("value", (
    True, 1, 0, None, "False",
))
def test_authority_injection_rejected(value):
    _, reference = setup()
    plan = build().plan

    for record in (
        reference,
        plan,
        plan.entries[0],
    ):
        with pytest.raises(ValueError):
            replace(
                record,
                execution_authorized=value,
            )


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "communication_authorized",
    "access_authorized",
    "principal_authenticated",
    "policy_authenticated",
    "live_policy_verified",
    "live_topology_verified",
    "live_inventory_verified",
    "live_resource_ownership_verified",
    "firewall_modification_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "enforcement_performed",
    "operationally_executable",
))
def test_result_authority_immutability(field):
    result = build()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


@pytest.mark.parametrize("value", (
    "ALLOW", "DENY", True, None,
))
def test_noncanonical_decisions_rejected(value):
    with pytest.raises(ValueError):
        replace(
            build().plan.entries[0],
            reference_decision=value,
        )


def test_explicit_deny_requires_rule_identity():
    entry = build().plan.entries[0]

    with pytest.raises(ValueError):
        replace(entry, selected_rule_id=None)


def test_default_deny_cannot_select_rule():
    entry = build().plan.entries[0]

    with pytest.raises(ValueError):
        replace(entry, kind=PlannedDenyKind.DEFAULT_DENY)


def test_duplicate_plan_entries_rejected():
    plan = build().plan

    with pytest.raises(ValueError):
        replace(plan, entries=plan.entries*2)


def test_empty_plan_rejected():
    plan = build().plan

    with pytest.raises(ValueError):
        replace(plan, entries=())


def test_unordered_plan_entries_rejected():
    plan = build(setup((pair(1), pair(2)))).plan

    with pytest.raises(ValueError):
        replace(
            plan,
            entries=tuple(reversed(plan.entries)),
        )


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_plan_timezone_normalization(offset):
    original = build().plan

    alternate = timezone(timedelta(hours=offset))

    result = build(
        evaluated_at=NOW.astimezone(alternate),
    )

    assert result.plan == original

    denied(result)


def test_plan_has_no_execution_authority():
    result = build()

    assert ENFORCEMENT_PLAN_SCHEMA_VERSION == 1
    assert MAX_PLAN_VALIDITY == timedelta(minutes=5)
    assert result.reference_consistent

    denied(result)

    verified = revalidate(result.plan)

    assert verified.reference_consistent

    denied(verified)
