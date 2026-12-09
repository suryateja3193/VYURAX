"""Permanent offline access-policy inventory regression."""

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

from backend.app.core.layer2_access_inventory import (
    MAX_ACCESS_INVENTORY_RECORDS,
    MAX_ACCESS_INVENTORY_RULES,
    MAX_INVENTORY_REVISION,
    AccessInventoryState as State,
    AccessInventoryObservation,
    AccessInventoryEntryReference,
    AccessInventorySnapshot,
    AccessInventoryReference,
    assess_access_inventory,
)

from test_layer2_access_policy import (
    NOW, AGE, EARLIER, endpoint,
)

from test_layer2_access_binding import bundle

from test_layer2_access_rules import rule_reference


def pair(index=1, source=None, destination=None,
         action=AccessAction.CONNECT):
    request, arguments = bundle(
        source=source,
        destination=destination,
        action=action,
    )

    request = replace(
        request,
        request_id=f"request-{index}",
        evidence_reference=f"request-evidence-{index}",
    )

    binding = arguments["reference"]

    binding = replace(
        binding,
        binding_id=f"binding-{index}",
        policy_reference=replace(
            binding.policy_reference,
            expected_request_id=request.request_id,
            expected_request_evidence_reference=
                request.evidence_reference,
        ),
    )

    rule = replace(
        arguments["rules"][0],
        rule_id=f"rule-{index}",
        evidence_reference=f"rule-evidence-{index}",
    )

    observation = AccessInventoryObservation(
        binding_id=binding.binding_id,
        request=request,
        observation=arguments["observation"],
        rules=(rule,),
        source_evidence=arguments["source_evidence"],
        destination_evidence=arguments["destination_evidence"],
    )

    reference = AccessInventoryEntryReference(
        binding=binding,
        rule_references=(rule_reference(rule),),
    )

    return observation, reference


def inventory(pairs=None):
    if pairs is None:
        pairs = (pair(),)

    snapshot = AccessInventorySnapshot(
        inventory_id="inventory-one",
        inventory_revision=2,
        collected_at=NOW,
        observations=tuple(item[0] for item in pairs),
    )

    reference = AccessInventoryReference(
        inventory_id="inventory-one",
        inventory_revision=2,
        entries=tuple(item[1] for item in pairs),
    )

    return snapshot, reference


def assess(value=None, **changes):
    snapshot, reference = value or inventory()

    arguments = {
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    arguments.update(changes)

    return assess_access_inventory(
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
    ):
        assert getattr(result, field) is False

    for item in result.item_assessments:
        assert item.execution_authorized is False
        assert item.result.access_authorized is False
        assert item.result.communication_authorized is False


ZONE_BINDINGS = tuple(product(Formation, range(1, 7)))


@pytest.mark.parametrize("source", ZONE_BINDINGS)
@pytest.mark.parametrize("destination", ZONE_BINDINGS)
@pytest.mark.parametrize("action", tuple(AccessAction))
def test_all_zone_pairs_through_inventory(
    source, destination, action,
):
    item = pair(
        source=endpoint(source[0], "ACTIVE", source[1]),
        destination=endpoint(
            destination[0], "STANDBY", destination[1],
        ),
        action=action,
    )

    result = assess(inventory((item,)))

    assert result.state is State.CURRENT_REFERENCE
    assert result.inventory_consistent
    assert result.consistent_records == 1
    assert result.expected_records == 1
    assert result.observed_records == 1

    denied(result)


@pytest.mark.parametrize("count", (1, 2, 8, 24))
def test_valid_multi_record_inventory(count):
    result = assess(inventory(tuple(
        pair(index)
        for index in range(1, count+1)
    )))

    assert result.state is State.CURRENT_REFERENCE
    assert result.consistent_records == count

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", range(1, 7))
def test_mixed_endpoint_inventory(formation, role, zone):
    pairs = (
        pair(1),
        pair(
            2,
            source=endpoint(formation, role, zone),
        ),
    )

    result = assess(inventory(pairs))

    assert result.state is State.CURRENT_REFERENCE
    assert result.consistent_records == 2

    denied(result)


@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
    (MAX_INVENTORY_REVISION, State.CONFLICTING),
))
def test_inventory_revision(revision, expected):
    snapshot, reference = inventory()

    result = assess((
        replace(snapshot, inventory_revision=revision),
        reference,
    ))

    assert result.state is expected

    denied(result)


def test_inventory_id_mismatch():
    snapshot, reference = inventory()

    result = assess((
        replace(snapshot, inventory_id="other-inventory"),
        reference,
    ))

    assert result.state is State.CONFLICTING
    assert "INVENTORY_ID_MISMATCH" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("value", (
    "", " ", "invalid identity", "x"*257,
    "\x00", None, True, 1,
))
def test_invalid_inventory_id(value):
    snapshot, reference = inventory()

    for record in (snapshot, reference):
        with pytest.raises(ValueError):
            replace(record, inventory_id=value)


@pytest.mark.parametrize("value", (
    0, -1, True, False, None,
    "2", 2.0, MAX_INVENTORY_REVISION+1,
))
def test_invalid_inventory_revision(value):
    snapshot, reference = inventory()

    for record in (snapshot, reference):
        with pytest.raises(ValueError):
            replace(record, inventory_revision=value)


@pytest.mark.parametrize("value", (
    datetime(2026, 1, 1, 12),
    None, "2026-01-01T12:00:00Z",
))
def test_invalid_collection_time(value):
    snapshot, _ = inventory()

    with pytest.raises(ValueError):
        replace(snapshot, collected_at=value)

    with pytest.raises(ValueError):
        assess(evaluated_at=value)


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=1, microseconds=1),
    None, 60, "60",
))
def test_invalid_maximum_age(value):
    with pytest.raises(ValueError):
        assess(maximum_age=value)


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_collection_timezone_normalization(offset):
    snapshot, reference = inventory()

    alternate = timezone(timedelta(hours=offset))

    result = assess((
        replace(
            snapshot,
            collected_at=NOW.astimezone(alternate),
        ),
        reference,
    ))

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


def test_empty_inventory():
    result = assess(inventory(()))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.consistent_records == 0

    denied(result)


@pytest.mark.parametrize("count", (1, 2, 4))
def test_missing_inventory_bindings(count):
    snapshot, reference = inventory(tuple(
        pair(index)
        for index in range(1, count+2)
    ))

    result = assess((
        replace(
            snapshot,
            observations=snapshot.observations[:1],
        ),
        reference,
    ))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert len(result.missing_bindings) == count
    assert result.consistent_records == 1

    denied(result)


@pytest.mark.parametrize("count", (1, 2, 4))
def test_unexpected_inventory_bindings(count):
    snapshot, reference = inventory(tuple(
        pair(index)
        for index in range(1, count+2)
    ))

    result = assess((
        snapshot,
        replace(
            reference,
            entries=reference.entries[:1],
        ),
    ))

    assert result.state is State.CONFLICTING
    assert len(result.unexpected_bindings) == count

    denied(result)


@pytest.mark.parametrize("side", (
    "observation", "reference", "both",
))
def test_duplicate_binding_ids(side):
    snapshot, reference = inventory()

    if side in {"observation", "both"}:
        snapshot = replace(
            snapshot,
            observations=snapshot.observations*2,
        )

    if side in {"reference", "both"}:
        reference = replace(
            reference,
            entries=reference.entries*2,
        )

    result = assess((snapshot, reference))

    assert result.state is State.CONFLICTING
    assert result.duplicate_bindings == ("binding-1",)
    assert result.item_assessments == ()

    denied(result)


@pytest.mark.parametrize("verification", tuple(Verification))
@pytest.mark.parametrize("channel", (
    "policy",
    "rule",
    "source_membership",
    "source_topology",
    "destination_membership",
    "destination_topology",
))
def test_cross_module_evidence_states(verification, channel):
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

    result = assess(inventory(((item, reference),)))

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

    denied(result)


@pytest.mark.parametrize("first", tuple(Verification))
@pytest.mark.parametrize("second", tuple(Verification))
def test_inventory_state_precedence(first, second):
    pairs = []

    for index, declared in ((1, first), (2, second)):
        item, reference = pair(index)

        item = replace(
            item,
            observation=replace(
                item.observation,
                verification_state=declared,
            ),
        )

        pairs.append((item, reference))

    result = assess(inventory(tuple(pairs)))

    states = (first, second)

    if Verification.REJECTED in states:
        expected = State.REJECTED
    elif Verification.CONFLICTING in states:
        expected = State.CONFLICTING
    elif Verification.STALE in states:
        expected = State.STALE
    elif any(item is not Verification.VERIFIED for item in states):
        expected = State.INSUFFICIENT_EVIDENCE
    else:
        expected = State.CURRENT_REFERENCE

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("channel", (
    "request", "policy", "rule",
    "source_membership", "source_topology",
    "destination_membership", "destination_topology",
))
def test_evidence_postdates_inventory(channel):
    item, reference = pair()

    future = NOW+timedelta(seconds=1)

    if channel == "request":
        item = replace(
            item,
            request=replace(
                item.request,
                requested_at=future,
            ),
        )

    elif channel == "policy":
        item = replace(
            item,
            observation=replace(
                item.observation,
                observed_at=future,
            ),
        )

    elif channel == "rule":
        item = replace(
            item,
            rules=(
                replace(
                    item.rules[0],
                    observed_at=future,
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
                            observed_at=future,
                        ),
                    },
                ),
            },
        )

    result = assess(inventory(((item, reference),)))

    assert result.state is State.REJECTED
    assert (
        "EVIDENCE_POSTDATES_INVENTORY:binding-1"
        in result.reason_codes
    )
    assert result.consistent_records == 0

    denied(result)


def test_future_inventory_rejected():
    snapshot, reference = inventory()

    result = assess((
        replace(
            snapshot,
            collected_at=NOW+timedelta(seconds=1),
        ),
        reference,
    ))

    assert result.state is State.REJECTED
    assert "INVENTORY_FROM_FUTURE" in result.reason_codes

    denied(result)


def test_expired_inventory():
    snapshot, reference = inventory()

    result = assess(
        (snapshot, reference),
        evaluated_at=NOW+timedelta(seconds=61),
    )

    assert result.state is State.STALE
    assert "INVENTORY_EXPIRED" in result.reason_codes

    denied(result)


def test_inventory_age_boundary():
    snapshot, reference = inventory()

    result = assess(
        (snapshot, reference),
        evaluated_at=NOW+AGE,
    )

    assert "INVENTORY_EXPIRED" not in result.reason_codes

    denied(result)


def test_missing_policy_evidence():
    item, reference = pair()

    result = assess(inventory(((
        replace(item, observation=None),
        reference,
    ),)))

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("channel", (
    "membership", "topology",
))
def test_missing_resource_evidence(side, channel):
    item, reference = pair()
    evidence = getattr(item, side)

    item = replace(
        item,
        **{
            side: replace(
                evidence,
                **{channel: None},
            ),
        },
    )

    result = assess(inventory(((item, reference),)))

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


def test_conflicting_resource_binding_across_inventory():
    first = pair(1)
    source = first[0].request.source

    other = replace(
        endpoint(Formation.SECONDARY, "ACTIVE", 3),
        resource_id=source.resource_id,
    )

    second = pair(2, source=other)

    result = assess(inventory((first, second)))

    assert result.state is State.CONFLICTING

    assert any(
        reason.startswith(
            "EXPECTED_RESOURCE_BINDING_CONFLICT:"
        )
        for reason in result.reason_codes
    )

    assert any(
        reason.startswith(
            "OBSERVED_RESOURCE_BINDING_CONFLICT:"
        )
        for reason in result.reason_codes
    )

    denied(result)


def test_duplicate_request_identity():
    first = pair(1)
    second, reference = pair(2)

    second = replace(
        second,
        request=replace(
            second.request,
            request_id=first[0].request.request_id,
        ),
    )

    result = assess(inventory((
        first,
        (second, reference),
    )))

    assert result.state is State.CONFLICTING

    assert (
        "DUPLICATE_OBSERVED_REQUEST:request-1"
        in result.reason_codes
    )

    denied(result)


def test_duplicate_expected_request_identity():
    first = pair(1)
    second, reference = pair(2)

    binding = reference.binding

    reference = replace(
        reference,
        binding=replace(
            binding,
            policy_reference=replace(
                binding.policy_reference,
                expected_request_id=
                    first[0].request.request_id,
            ),
        ),
    )

    result = assess(inventory((
        first,
        (second, reference),
    )))

    assert result.state is State.CONFLICTING

    assert (
        "DUPLICATE_EXPECTED_REQUEST:request-1"
        in result.reason_codes
    )

    denied(result)


def test_policy_revision_conflict_across_inventory():
    first = pair(1)
    second, reference = pair(2)

    second = replace(
        second,
        observation=replace(
            second.observation,
            policy_revision=3,
        ),
    )

    result = assess(inventory((
        first,
        (second, reference),
    )))

    assert result.state is State.CONFLICTING

    assert any(
        reason.startswith(
            "OBSERVED_POLICY_REVISION_CONFLICT:"
        )
        for reason in result.reason_codes
    )

    denied(result)


def test_identical_shared_rule_is_permitted():
    first, first_reference = pair(1)
    second, second_reference = pair(2)

    second = replace(
        second,
        rules=first.rules,
    )

    second_reference = replace(
        second_reference,
        rule_references=first_reference.rule_references,
    )

    result = assess(inventory((
        (first, first_reference),
        (second, second_reference),
    )))

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("field,value", (
    ("priority", 99),
    ("principal_id", "other-principal"),
    ("action", AccessAction.WRITE),
    ("evidence_reference", "other-rule-evidence"),
    (
        "valid_until",
        NOW+timedelta(seconds=120),
    ),
))
def test_conflicting_shared_rule_identity(field, value):
    first, first_reference = pair(1)
    second, second_reference = pair(2)

    rule = replace(
        first.rules[0],
        **{field: value},
    )

    second = replace(second, rules=(rule,))

    second_reference = replace(
        second_reference,
        rule_references=(rule_reference(rule),),
    )

    result = assess(inventory((
        (first, first_reference),
        (second, second_reference),
    )))

    assert result.state is State.CONFLICTING

    assert any(
        reason.startswith(
            "OBSERVED_RULE_IDENTITY_CONFLICT:"
        )
        for reason in result.reason_codes
    )

    assert any(
        reason.startswith(
            "EXPECTED_RULE_IDENTITY_CONFLICT:"
        )
        for reason in result.reason_codes
    )

    denied(result)


def test_rejection_precedes_missing_binding():
    first = pair(1)
    second, second_reference = pair(2)

    second = replace(
        second,
        observation=replace(
            second.observation,
            verification_state=Verification.REJECTED,
        ),
    )

    snapshot, reference = inventory((
        first,
        (second, second_reference),
    ))

    snapshot = replace(
        snapshot,
        observations=(second,),
    )

    result = assess((snapshot, reference))

    assert result.state is State.REJECTED
    assert result.missing_bindings == ("binding-1",)

    denied(result)


def test_rejection_precedes_duplicate_inventory():
    first = pair(1)
    second, second_reference = pair(2)

    second = replace(
        second,
        observation=replace(
            second.observation,
            verification_state=Verification.REJECTED,
        ),
    )

    snapshot, reference = inventory((
        first,
        (second, second_reference),
    ))

    snapshot = replace(
        snapshot,
        observations=(
            first[0],
            first[0],
            second,
        ),
    )

    result = assess((snapshot, reference))

    assert result.state is State.REJECTED
    assert result.duplicate_bindings == ("binding-1",)

    denied(result)


@pytest.mark.parametrize("order", tuple(permutations(range(3))))
@pytest.mark.parametrize(
    "reference_order", tuple(permutations(range(3))),
)
def test_order_independent_inventory_assessment(
    order, reference_order,
):
    pairs = tuple(
        pair(index)
        for index in (1, 2, 3)
    )

    snapshot, reference = inventory(pairs)

    result = assess((
        replace(
            snapshot,
            observations=tuple(
                pairs[index][0] for index in order
            ),
        ),
        replace(
            reference,
            entries=tuple(
                pairs[index][1] for index in reference_order
            ),
        ),
    ))

    assert result.state is State.CURRENT_REFERENCE

    assert tuple(
        item.binding_id for item in result.item_assessments
    ) == (
        "binding-1",
        "binding-2",
        "binding-3",
    )

    denied(result)


@pytest.mark.parametrize("value", (
    None, [], {}, "invalid", (None,),
))
def test_invalid_inventory_collections(value):
    snapshot, reference = inventory()

    with pytest.raises(ValueError):
        replace(snapshot, observations=value)

    with pytest.raises(ValueError):
        replace(reference, entries=value)


def test_maximum_inventory_size_exceeded():
    snapshot, reference = inventory()

    with pytest.raises(ValueError):
        replace(
            snapshot,
            observations=(
                snapshot.observations*
                (MAX_ACCESS_INVENTORY_RECORDS+1)
            ),
        )

    with pytest.raises(ValueError):
        replace(
            reference,
            entries=(
                reference.entries*
                (MAX_ACCESS_INVENTORY_RECORDS+1)
            ),
        )


def test_aggregate_rule_limit():
    item, reference = pair()

    count = MAX_ACCESS_INVENTORY_RULES//1024+1

    item = replace(item, rules=item.rules*1024)

    reference = replace(
        reference,
        rule_references=reference.rule_references*1024,
    )

    with pytest.raises(ValueError):
        inventory(((item, reference),)*count)


def test_independent_reference_aggregate_limit():
    _, reference = pair()

    reference = replace(
        reference,
        rule_references=reference.rule_references*1024,
    )

    with pytest.raises(ValueError):
        AccessInventoryReference(
            inventory_id="inventory-one",
            inventory_revision=2,
            entries=(
                reference,
            )*(MAX_ACCESS_INVENTORY_RULES//1024+1),
        )


def test_maximum_valid_inventory():
    pairs = tuple(
        pair(index)
        for index in range(
            1, MAX_ACCESS_INVENTORY_RECORDS+1,
        )
    )

    result = assess(inventory(pairs))

    assert result.state is State.CURRENT_REFERENCE

    assert (
        result.consistent_records ==
        MAX_ACCESS_INVENTORY_RECORDS
    )

    denied(result)


@pytest.mark.parametrize("value", (
    True, 1, 0, None, "False",
))
def test_authority_injection_rejected(value):
    snapshot, reference = inventory()

    for record in (
        snapshot,
        reference,
        snapshot.observations[0],
        reference.entries[0],
    ):
        with pytest.raises(ValueError):
            replace(record, execution_authorized=value)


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
))
def test_result_authority_immutability(field):
    result = assess()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_inventory_consistency_is_not_enforcement():
    result = assess()

    assert result.inventory_consistent
    assert result.reason_codes == (
        "CURRENT_DENY_INVENTORY_REFERENCE",
    )

    denied(result)
