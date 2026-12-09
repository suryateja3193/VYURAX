"""Permanent deny-rule validation and evaluation regression."""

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

from backend.app.core.layer2_access_policy import (
    AccessAction,
)

from backend.app.core.layer2_access_rules import (
    MAX_POLICY_RULES,
    MAX_RULE_PRIORITY,
    MAX_RULE_REVISION,
    AccessRule,
    AccessRuleReference,
    RuleEvaluationState as State,
    evaluate_access_rules,
)

from test_layer2_access_policy import (
    NOW, AGE, EARLIER,
    endpoint, fixture,
)


def make_rule(bundle=None, rule_id="rule-one", priority=10):
    request, observation, reference = bundle or fixture()

    rule = AccessRule(
        rule_id=rule_id,
        policy_id=observation.policy_id,
        policy_revision=observation.policy_revision,
        priority=priority,
        principal_id=request.principal_id,
        source=request.source,
        destination=request.destination,
        action=request.action,
        evidence_reference=f"evidence-{rule_id}",
        observed_at=EARLIER,
        valid_until=NOW+AGE,
        verification_state=Verification.VERIFIED,
    )

    return rule, rule_reference(rule)


def rule_reference(rule):
    return AccessRuleReference(
        rule_id=rule.rule_id,
        expected_policy_id=rule.policy_id,
        expected_policy_revision=rule.policy_revision,
        expected_priority=rule.priority,
        expected_principal_id=rule.principal_id,
        expected_source=rule.source,
        expected_destination=rule.destination,
        expected_action=rule.action,
        expected_evidence_reference=rule.evidence_reference,
        expected_observed_at=rule.observed_at,
        expected_valid_until=rule.valid_until,
    )


def evaluate(bundle=None, pairs=None, **changes):
    bundle = bundle or fixture()

    if pairs is None:
        pairs = (make_rule(bundle),)

    request, observation, reference = bundle

    arguments = {
        "observation": observation,
        "policy_reference": reference,
        "rules": tuple(item[0] for item in pairs),
        "references": tuple(item[1] for item in pairs),
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    arguments.update(changes)

    return evaluate_access_rules(request, **arguments)


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY

    for field in (
        "execution_authorized",
        "communication_authorized",
        "access_authorized",
        "principal_authenticated",
        "policy_authenticated",
        "live_policy_verified",
        "live_resource_ownership_verified",
        "firewall_modification_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
    ):
        assert getattr(result, field) is False


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", range(1, 7))
@pytest.mark.parametrize("action", tuple(AccessAction))
def test_formation_zone_action_integration(
    formation, role, zone, action,
):
    bundle = fixture(
        source=endpoint(formation, role, zone),
        action=action,
    )

    result = evaluate(bundle)

    assert result.state is State.EXPLICIT_DENY
    assert result.selected_rule_id == "rule-one"
    assert result.matched_rule_ids == ("rule-one",)
    assert result.reference_consistent

    denied(result)


@pytest.mark.parametrize("source", tuple(product(Formation, range(1, 7))))
@pytest.mark.parametrize("destination", tuple(product(Formation, range(1, 7))))
def test_empty_rule_set_retains_default_deny(source, destination):
    bundle = fixture(
        source=endpoint(source[0], "ACTIVE", source[1]),
        destination=endpoint(
            destination[0], "STANDBY", destination[1],
        ),
    )

    result = evaluate(bundle, pairs=())

    assert result.state is State.DEFAULT_DENY
    assert result.selected_rule_id is None
    assert result.matched_rule_ids == ()

    denied(result)


@pytest.mark.parametrize("field,value", (
    ("principal_id", "another-principal"),
    ("source", endpoint(zone=3)),
    ("destination", endpoint(zone=4)),
    ("action", AccessAction.WRITE),
))
def test_valid_nonmatching_rules(field, value):
    rule, _ = make_rule()

    rule = replace(rule, **{field: value})

    result = evaluate(
        pairs=((rule, rule_reference(rule)),),
    )

    assert result.state is State.DEFAULT_DENY
    assert result.selected_rule_id is None

    denied(result)


@pytest.mark.parametrize("priority", (0, 1, 10, MAX_RULE_PRIORITY))
def test_valid_priority_boundaries(priority):
    result = evaluate(
        pairs=(make_rule(priority=priority),),
    )

    assert result.state is State.EXPLICIT_DENY

    denied(result)


@pytest.mark.parametrize("priority", (
    -1, MAX_RULE_PRIORITY+1,
    True, False, None, "10", 1.0,
))
def test_invalid_priorities(priority):
    rule, reference = make_rule()

    with pytest.raises(ValueError):
        replace(rule, priority=priority)

    with pytest.raises(ValueError):
        replace(reference, expected_priority=priority)


@pytest.mark.parametrize("revision", (
    0, -1, MAX_RULE_REVISION+1,
    True, False, None, "2", 2.0,
))
def test_invalid_revisions(revision):
    rule, reference = make_rule()

    with pytest.raises(ValueError):
        replace(rule, policy_revision=revision)

    with pytest.raises(ValueError):
        replace(reference, expected_policy_revision=revision)


@pytest.mark.parametrize("value", (
    "", " ", "bad value", "\x00", "\n",
    "x"*257, "nonascii-\u00e9", None, True, 1,
))
@pytest.mark.parametrize("field", (
    "rule_id", "policy_id",
    "principal_id", "evidence_reference",
))
def test_invalid_rule_identity_fields(field, value):
    rule, _ = make_rule()

    with pytest.raises(ValueError):
        replace(rule, **{field: value})


@pytest.mark.parametrize("value", (
    "", " ", "x"*257, None, True, 1,
))
@pytest.mark.parametrize("field", (
    "rule_id",
    "expected_policy_id",
    "expected_principal_id",
    "expected_evidence_reference",
))
def test_invalid_reference_identity_fields(field, value):
    _, reference = make_rule()

    with pytest.raises(ValueError):
        replace(reference, **{field: value})


@pytest.mark.parametrize("value", (
    True, 1, 0, None, "False",
))
def test_authority_injection_rejected(value):
    rule, reference = make_rule()

    with pytest.raises(ValueError):
        replace(rule, execution_authorized=value)

    with pytest.raises(ValueError):
        replace(reference, execution_authorized=value)


@pytest.mark.parametrize("value", (
    "ALLOW", "DENY", True, None,
))
def test_noncanonical_rule_decisions_rejected(value):
    rule, _ = make_rule()

    with pytest.raises(ValueError):
        replace(rule, reference_decision=value)


@pytest.mark.parametrize("value", (
    datetime(2026, 1, 1, 12),
    None,
    "2026-01-01T12:00:00Z",
))
def test_invalid_timestamps(value):
    rule, reference = make_rule()

    for field in ("observed_at", "valid_until"):
        with pytest.raises(ValueError):
            replace(rule, **{field: value})

    for field in (
        "expected_observed_at",
        "expected_valid_until",
    ):
        with pytest.raises(ValueError):
            replace(reference, **{field: value})


@pytest.mark.parametrize("duration", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=1, microseconds=1),
))
def test_invalid_validity_windows(duration):
    rule, reference = make_rule()

    with pytest.raises(ValueError):
        replace(
            rule,
            valid_until=rule.observed_at+duration,
        )

    with pytest.raises(ValueError):
        replace(
            reference,
            expected_valid_until=
                reference.expected_observed_at+duration,
        )


@pytest.mark.parametrize("verification", tuple(Verification))
def test_declared_rule_evidence_states(verification):
    rule, reference = make_rule()

    result = evaluate(
        pairs=((
            replace(rule, verification_state=verification),
            reference,
        ),),
    )

    required = {
        "VERIFIED": State.EXPLICIT_DENY,
        "REJECTED": State.REJECTED,
        "CONFLICTING": State.CONFLICTING,
        "STALE": State.STALE,
    }.get(
        verification.value,
        State.INSUFFICIENT_EVIDENCE,
    )

    assert result.state is required

    denied(result)


@pytest.mark.parametrize("policy_state", tuple(Verification))
@pytest.mark.parametrize("rule_state", tuple(Verification))
def test_cross_module_evidence_precedence(
    policy_state, rule_state,
):
    request, observation, reference = fixture()

    bundle = (
        request,
        replace(observation, verification_state=policy_state),
        reference,
    )

    rule, expected = make_rule(bundle)

    result = evaluate(
        bundle,
        pairs=((
            replace(rule, verification_state=rule_state),
            expected,
        ),),
    )

    states = (policy_state, rule_state)

    if Verification.REJECTED in states:
        required = State.REJECTED
    elif Verification.CONFLICTING in states:
        required = State.CONFLICTING
    elif Verification.STALE in states:
        required = State.STALE
    elif any(item is not Verification.VERIFIED for item in states):
        required = State.INSUFFICIENT_EVIDENCE
    else:
        required = State.EXPLICIT_DENY

    assert result.state is required

    denied(result)


@pytest.mark.parametrize("field,value,reason", (
    ("priority", 99, "RULE_PRIORITY_MISMATCH"),
    ("principal_id", "another-principal", "RULE_PRINCIPAL_MISMATCH"),
    ("source", endpoint(zone=3), "RULE_SOURCE_MISMATCH"),
    ("destination", endpoint(zone=4), "RULE_DESTINATION_MISMATCH"),
    ("action", AccessAction.WRITE, "RULE_ACTION_MISMATCH"),
    ("evidence_reference", "other-evidence", "RULE_EVIDENCE_MISMATCH"),
    ("policy_id", "other-policy", "RULE_POLICY_REFERENCE_MISMATCH"),
    (
        "observed_at",
        EARLIER-timedelta(seconds=1),
        "RULE_OBSERVATION_TIME_MISMATCH",
    ),
    (
        "valid_until",
        NOW+timedelta(seconds=120),
        "RULE_VALIDITY_MISMATCH",
    ),
))
def test_independent_rule_reference_conflicts(field, value, reason):
    rule, reference = make_rule()

    result = evaluate(
        pairs=((
            replace(rule, **{field: value}),
            reference,
        ),),
    )

    assert result.state is State.CONFLICTING
    assert f"{reason}:rule-one" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("revision,required", (
    (1, State.STALE),
    (2, State.EXPLICIT_DENY),
    (3, State.CONFLICTING),
    (MAX_RULE_REVISION, State.CONFLICTING),
))
def test_policy_revision_precedence(revision, required):
    rule, reference = make_rule()

    result = evaluate(
        pairs=((
            replace(rule, policy_revision=revision),
            reference,
        ),),
    )

    assert result.state is required

    denied(result)


@pytest.mark.parametrize("seconds,required", (
    (-61, State.STALE),
    (-60, State.EXPLICIT_DENY),
    (-1, State.EXPLICIT_DENY),
    (0, State.EXPLICIT_DENY),
    (1, State.REJECTED),
))
def test_rule_observation_chronology(seconds, required):
    rule, _ = make_rule()

    rule = replace(
        rule,
        observed_at=NOW+timedelta(seconds=seconds),
    )

    result = evaluate(
        pairs=((rule, rule_reference(rule)),),
    )

    assert result.state is required

    denied(result)


def test_rule_expiry_boundary():
    rule, _ = make_rule()

    rule = replace(rule, valid_until=NOW)

    result = evaluate(
        pairs=((rule, rule_reference(rule)),),
    )

    assert result.state is State.STALE
    assert "RULE_VALIDITY_EXPIRED:rule-one" in result.reason_codes

    denied(result)


def test_rule_postdates_request():
    request, observation, reference = fixture()

    bundle = (
        replace(request, requested_at=EARLIER),
        observation,
        reference,
    )

    rule, _ = make_rule(bundle)

    rule = replace(rule, observed_at=NOW)

    result = evaluate(
        bundle,
        pairs=((rule, rule_reference(rule)),),
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert "RULE_POSTDATES_REQUEST:rule-one" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("duplicate", (
    "rule", "reference", "both",
))
def test_duplicate_rule_identities(duplicate):
    rule, reference = make_rule()

    rules = (rule,)*(
        2 if duplicate in {"rule", "both"} else 1
    )

    references = (reference,)*(
        2 if duplicate in {"reference", "both"} else 1
    )

    result = evaluate(
        rules=rules,
        references=references,
    )

    assert result.state is State.CONFLICTING
    assert result.selected_rule_id is None

    denied(result)


def test_missing_expected_rule():
    _, reference = make_rule()

    result = evaluate(
        rules=(),
        references=(reference,),
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert "MISSING_RULE:rule-one" in result.reason_codes

    denied(result)


def test_unexpected_rule():
    rule, _ = make_rule()

    result = evaluate(
        rules=(rule,),
        references=(),
    )

    assert result.state is State.CONFLICTING
    assert "UNEXPECTED_RULE:rule-one" in result.reason_codes

    denied(result)


def test_rejected_rule_overrides_duplicate_conflict():
    rule, reference = make_rule()

    result = evaluate(
        rules=(
            rule,
            replace(
                rule,
                verification_state=Verification.REJECTED,
            ),
        ),
        references=(reference,),
    )

    assert result.state is State.REJECTED
    assert "DUPLICATE_RULE:rule-one" in result.reason_codes
    assert "RULE_REJECTED:rule-one" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("order", tuple(permutations(range(3))))
@pytest.mark.parametrize("reference_order", tuple(permutations(range(3))))
def test_deterministic_priority_order(order, reference_order):
    pairs = (
        make_rule(rule_id="rule-z", priority=1),
        make_rule(rule_id="rule-a", priority=1),
        make_rule(rule_id="rule-b", priority=10),
    )

    result = evaluate(
        rules=tuple(pairs[index][0] for index in order),
        references=tuple(
            pairs[index][1] for index in reference_order
        ),
    )

    assert result.state is State.EXPLICIT_DENY

    assert result.matched_rule_ids == (
        "rule-a", "rule-z", "rule-b",
    )

    assert result.selected_rule_id == "rule-a"

    denied(result)


@pytest.mark.parametrize("field", ("rules", "references"))
@pytest.mark.parametrize("value", (
    None, [], {}, "invalid", (None,),
))
def test_invalid_collections(field, value):
    with pytest.raises(ValueError):
        evaluate(**{field: value})


@pytest.mark.parametrize("field", ("rules", "references"))
def test_maximum_collection_limit(field):
    rule, reference = make_rule()

    value = rule if field == "rules" else reference

    with pytest.raises(ValueError):
        evaluate(**{
            field: (value,)*(MAX_POLICY_RULES+1),
        })


def test_maximum_valid_rule_set():
    pairs = tuple(
        make_rule(rule_id=f"rule-{index:04d}", priority=index)
        for index in range(MAX_POLICY_RULES)
    )

    result = evaluate(pairs=pairs)

    assert result.state is State.EXPLICIT_DENY
    assert len(result.matched_rule_ids) == MAX_POLICY_RULES
    assert result.selected_rule_id == "rule-0000"

    denied(result)


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "communication_authorized",
    "access_authorized",
    "principal_authenticated",
    "policy_authenticated",
    "live_policy_verified",
    "live_resource_ownership_verified",
    "firewall_modification_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
))
def test_result_authority_is_immutable(field):
    result = evaluate()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_contract_immutability():
    rule, reference = make_rule()

    for record in (rule, reference):
        with pytest.raises((AttributeError, TypeError)):
            record.execution_authorized = True

        assert record.execution_authorized is False


def test_missing_policy_prevents_rule_selection():
    result = evaluate(observation=None)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.selected_rule_id is None
    assert result.matched_rule_ids == ()

    denied(result)


def test_independent_policy_identity_is_preserved():
    request, observation, reference = fixture()

    rule, expected = make_rule()

    expected = replace(
        expected,
        expected_policy_id="another-policy",
    )

    result = evaluate(
        pairs=((rule, expected),),
    )

    assert result.state is State.CONFLICTING
    assert "REFERENCE_POLICY_MISMATCH:rule-one" in result.reason_codes

    denied(result)


def test_policy_reference_revision_mismatch():
    rule, reference = make_rule()

    result = evaluate(
        pairs=((
            rule,
            replace(
                reference,
                expected_policy_revision=3,
            ),
        ),),
    )

    assert result.state is State.CONFLICTING

    denied(result)


def test_unmatched_rejected_rule_still_blocks_selection():
    valid = make_rule()

    rule, _ = make_rule(rule_id="other-rule")

    rule = replace(
        rule,
        principal_id="other-principal",
        verification_state=Verification.REJECTED,
    )

    result = evaluate(
        pairs=(
            valid,
            (rule, rule_reference(rule)),
        ),
    )

    assert result.state is State.REJECTED
    assert result.matched_rule_ids == ()

    denied(result)


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_timezone_normalization(offset):
    rule, reference = make_rule()

    alternate = timezone(timedelta(hours=offset))

    rule = replace(
        rule,
        observed_at=rule.observed_at.astimezone(alternate),
        valid_until=rule.valid_until.astimezone(alternate),
    )

    result = evaluate(pairs=((rule, reference),))

    assert result.state is State.EXPLICIT_DENY

    denied(result)
