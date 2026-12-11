"""Permanent Layer 3 authorization reference regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.models.layer3_identity_models import (
    AuthenticationEvidence,
    EvidenceFreshness,
    EvidenceState,
    IdentityCategory,
    IdentityLifecycle as L,
    IdentityReference,
)

from backend.app.core.layer3_identity_inventory import (
    IdentityInventory,
    IdentityKey,
)

from backend.app.core.layer3_authentication import (
    AuthenticationEvaluation,
    AuthenticationFactor,
    AuthenticationOutcome,
    AuthenticationPolicy,
    AuthenticationReason,
    AuthenticationRequest,
    FactorObservation,
    evaluate_authentication,
)

from backend.app.core.layer3_authorization import (
    AccessRule,
    AuthorizationEvaluation,
    AuthorizationOutcome as O,
    AuthorizationPolicy,
    AuthorizationReason as R,
    AuthorizationRequest,
    RuleEffect as E,
    MAX_RULES,
    MAX_REVISION,
    evaluate_authorization,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
KEY = IdentityKey("issuer-1", "identity-1")
OTHER = IdentityKey("issuer-2", "identity-1")
DEFAULT = object()


def inventory_at(state=L.ACTIVE):
    inventory = IdentityInventory()

    def arguments():
        return {
            "expected_revision": inventory.revision,
            "occurred_at": NOW,
            "actor_reference": "actor-1",
            "reason_reference": "reason-1",
        }

    identity = IdentityReference(
        KEY.identity_id,
        IdentityCategory.HUMAN,
        L.ENROLLED,
        KEY.issuer_reference,
    )

    inventory = inventory.register(
        identity, **arguments()
    ).inventory

    paths = {
        L.ENROLLED: [],
        L.VERIFIED: [L.VERIFIED],
        L.ACTIVE: [L.VERIFIED, L.ACTIVE],
        L.SUSPENDED: [L.VERIFIED, L.ACTIVE, L.SUSPENDED],
        L.REVOKED: [L.REVOKED],
        L.EXPIRED: [L.VERIFIED, L.EXPIRED],
        L.RETIRED: [L.RETIRED],
    }

    for target in paths[state]:
        inventory = inventory.transition(
            KEY, target, **arguments()
        ).inventory

    return inventory


def authentication(inventory):
    return AuthenticationEvaluation(
        "auth-request-1",
        KEY,
        "auth-policy-1",
        inventory.revision,
        NOW,
        AuthenticationOutcome.REFERENCE_CONSISTENT,
        AuthenticationReason.REFERENCE_ONLY,
        2,
    )


def rule(
    identifier="rule-1",
    effect=E.PERMIT,
    subject=KEY,
    resource="resource-1",
    action="read",
):
    return AccessRule(
        identifier, subject, resource, action, effect
    )


def policy(rules=DEFAULT, age=60):
    if rules is DEFAULT:
        rules = (rule(),)

    return AuthorizationPolicy(
        "access-policy-1",
        1,
        "auth-policy-1",
        rules,
        age,
    )


def request(inventory, auth=DEFAULT, seconds=1):
    if auth is DEFAULT:
        auth = authentication(inventory)

    return AuthorizationRequest(
        "access-request-1",
        KEY,
        "resource-1",
        "read",
        "access-policy-1",
        1,
        inventory.revision,
        NOW+timedelta(seconds=seconds),
        auth,
    )


def assert_no_authority(result):
    assert result.access_granted is False
    assert result.operationally_authorized is False
    assert result.operational_execution_authorized is False
    assert result.authentication_provenance_verified is False
    assert result.policy_provenance_verified is False
    assert result.human_review_required is True


def assert_denied(result, reason):
    assert result.outcome is O.DENIED
    assert result.reason is reason
    assert_no_authority(result)


@pytest.mark.parametrize("state", list(L))
def test_identity_lifecycle_gate(state):
    inventory = inventory_at(state)

    result = evaluate_authorization(
        request(inventory), inventory, policy()
    )

    if state is L.ACTIVE:
        assert result.outcome is O.REFERENCE_PERMIT
        assert result.reason is R.REFERENCE_PERMIT_ONLY
    else:
        assert_denied(result, R.IDENTITY_INACTIVE)

    assert_no_authority(result)


@pytest.mark.parametrize(
    "effects",
    [
        effects
        for count in range(4)
        for effects in product(list(E), repeat=count)
    ],
)
def test_complete_deny_override_matrix(effects):
    inventory = inventory_at()

    rules = tuple(
        rule(f"rule-{index}", effect)
        for index, effect in enumerate(effects)
    )

    result = evaluate_authorization(
        request(inventory), inventory, policy(rules)
    )

    if E.DENY in effects:
        assert_denied(result, R.EXPLICIT_DENY)

        assert result.matched_rule_ids == tuple(
            item.rule_id for item in rules
            if item.effect is E.DENY
        )

    elif E.PERMIT in effects:
        assert result.outcome is O.REFERENCE_PERMIT
        assert result.reason is R.REFERENCE_PERMIT_ONLY

        assert result.matched_rule_ids == tuple(
            item.rule_id for item in rules
        )

    else:
        assert_denied(result, R.DEFAULT_DENY)

    assert_no_authority(result)


@pytest.mark.parametrize("subject_matches", [False, True])
@pytest.mark.parametrize("resource_matches", [False, True])
@pytest.mark.parametrize("action_matches", [False, True])
@pytest.mark.parametrize("effect", list(E))
def test_exact_rule_binding(
    subject_matches, resource_matches, action_matches, effect
):
    inventory = inventory_at()

    selected = rule(
        effect=effect,
        subject=KEY if subject_matches else OTHER,
        resource="resource-1" if resource_matches else "resource-2",
        action="read" if action_matches else "write",
    )

    result = evaluate_authorization(
        request(inventory),
        inventory,
        policy((selected,)),
    )

    if not all((
        subject_matches, resource_matches, action_matches
    )):
        assert_denied(result, R.DEFAULT_DENY)

    elif effect is E.DENY:
        assert_denied(result, R.EXPLICIT_DENY)

    else:
        assert result.outcome is O.REFERENCE_PERMIT

    assert_no_authority(result)


@pytest.mark.parametrize(
    "nonmatching",
    [
        rule("deny-1", E.DENY, subject=OTHER),
        rule("deny-2", E.DENY, resource="resource-2"),
        rule("deny-3", E.DENY, action="write"),
    ],
)
def test_unrelated_deny_does_not_override(nonmatching):
    inventory = inventory_at()

    result = evaluate_authorization(
        request(inventory),
        inventory,
        policy((rule(), nonmatching)),
    )

    assert result.outcome is O.REFERENCE_PERMIT
    assert result.matched_rule_ids == ("rule-1",)
    assert_no_authority(result)


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("policy_id", "other-policy", R.POLICY_MISMATCH),
        ("expected_policy_revision", 2, R.POLICY_REVISION_MISMATCH),
        (
            "expected_inventory_revision",
            0,
            R.INVENTORY_REVISION_MISMATCH,
        ),
        ("subject", OTHER, R.IDENTITY_UNKNOWN),
        ("authentication", None, R.AUTHENTICATION_MISSING),
        (
            "evaluated_at",
            NOW-timedelta(seconds=1),
            R.INVENTORY_TIME_INVALID,
        ),
    ],
)
def test_request_prerequisite_denials(field, value, reason):
    inventory = inventory_at()

    result = evaluate_authorization(
        replace(request(inventory), **{field: value}),
        inventory,
        policy(),
    )

    assert_denied(result, reason)


@pytest.mark.parametrize(
    "field,value,reason",
    [
        (
            "subject",
            OTHER,
            R.AUTHENTICATION_SUBJECT_MISMATCH,
        ),
        (
            "policy_id",
            "other-auth-policy",
            R.AUTHENTICATION_POLICY_MISMATCH,
        ),
        (
            "inventory_revision",
            0,
            R.AUTHENTICATION_REVISION_MISMATCH,
        ),
        (
            "evaluated_at",
            NOW+timedelta(seconds=2),
            R.AUTHENTICATION_FUTURE,
        ),
        (
            "evaluated_at",
            NOW-timedelta(seconds=1),
            R.AUTHENTICATION_PRECEDES_IDENTITY_UPDATE,
        ),
    ],
)
def test_authentication_binding(field, value, reason):
    inventory = inventory_at()

    modified = replace(
        authentication(inventory),
        **{field: value},
    )

    result = evaluate_authorization(
        request(inventory, modified),
        inventory,
        policy(),
    )

    assert_denied(result, reason)


@pytest.mark.parametrize(
    "seconds,age,permitted",
    [
        (0, 1, True),
        (1, 1, False),
        (59, 60, True),
        (60, 60, False),
        (61, 60, False),
        (299, 300, True),
        (300, 300, False),
    ],
)
def test_authentication_age_boundary(seconds, age, permitted):
    inventory = inventory_at()

    result = evaluate_authorization(
        request(inventory, seconds=seconds),
        inventory,
        policy(age=age),
    )

    if permitted:
        assert result.outcome is O.REFERENCE_PERMIT
        assert_no_authority(result)
    else:
        assert_denied(result, R.AUTHENTICATION_STALE)


@pytest.mark.parametrize(
    "reason",
    [
        reason
        for reason in AuthenticationReason
        if reason is not AuthenticationReason.REFERENCE_ONLY
    ],
)
def test_denied_authentication_cannot_permit(reason):
    inventory = inventory_at()

    denied = replace(
        authentication(inventory),
        outcome=AuthenticationOutcome.DENIED,
        reason=reason,
        distinct_reported_factors=0,
    )

    result = evaluate_authorization(
        request(inventory, denied),
        inventory,
        policy(),
    )

    assert_denied(result, R.AUTHENTICATION_DENIED)


def test_actual_authentication_engine_integration():
    inventory = inventory_at()
    identity = inventory.get(KEY).identity

    observations = tuple(
        FactorObservation(
            factor,
            AuthenticationEvidence(
                f"evidence-{index}",
                identity,
                "source-1",
                EvidenceFreshness(
                    NOW,
                    NOW+timedelta(seconds=60),
                ),
                EvidenceState.VERIFIED,
            ),
        )
        for index, factor in enumerate((
            AuthenticationFactor.KNOWLEDGE,
            AuthenticationFactor.POSSESSION,
        ))
    )

    auth_policy = AuthenticationPolicy(
        "auth-policy-1",
        frozenset({"source-1"}),
        2,
        60,
    )

    auth_request = AuthenticationRequest(
        "auth-request-1",
        KEY,
        auth_policy.policy_id,
        inventory.revision,
        NOW,
        observations,
    )

    auth_result = evaluate_authentication(
        auth_request,
        inventory,
        auth_policy,
    )

    assert (
        auth_result.outcome
        is AuthenticationOutcome.REFERENCE_CONSISTENT
    )

    result = evaluate_authorization(
        request(inventory, auth_result),
        inventory,
        policy(),
    )

    assert result.outcome is O.REFERENCE_PERMIT
    assert auth_result.operationally_authenticated is False
    assert_no_authority(result)


def test_old_authentication_rejected_after_identity_update():
    inventory = inventory_at()
    old_auth = authentication(inventory)

    for target, seconds in (
        (L.SUSPENDED, 10),
        (L.ACTIVE, 20),
    ):
        inventory = inventory.transition(
            KEY,
            target,
            expected_revision=inventory.revision,
            occurred_at=NOW+timedelta(seconds=seconds),
            actor_reference="actor-1",
            reason_reference="reason-1",
        ).inventory

    result = evaluate_authorization(
        request(inventory, old_auth, seconds=21),
        inventory,
        policy(),
    )

    assert_denied(
        result,
        R.AUTHENTICATION_REVISION_MISMATCH,
    )


@pytest.mark.parametrize(
    "field",
    ["rule_id", "resource_reference", "action_reference"],
)
@pytest.mark.parametrize(
    "value",
    [None, True, "", " ", "a/b", "a\nb", "a"*129],
)
def test_invalid_rule_identifiers(field, value):
    with pytest.raises(ValueError):
        replace(rule(), **{field: value})


@pytest.mark.parametrize(
    "bad", [None, True, 1, "PERMIT", "DENY", {}]
)
def test_invalid_effect_type(bad):
    with pytest.raises(ValueError):
        rule(effect=bad)


@pytest.mark.parametrize(
    "bad", [None, True, 1, "identity-1", ("issuer-1", "identity-1")]
)
def test_invalid_rule_subject(bad):
    with pytest.raises(ValueError):
        rule(subject=bad)


@pytest.mark.parametrize(
    "bad", [None, True, [], {}, (None,), (True,), "rules"]
)
def test_invalid_rule_inventory(bad):
    with pytest.raises(ValueError):
        policy(bad)


@pytest.mark.parametrize("effect", list(E))
def test_duplicate_rule_ids_rejected(effect):
    with pytest.raises(ValueError):
        policy((rule(), rule(effect=effect)))


def test_rule_capacity_boundary():
    rules = tuple(
        rule(f"rule-{index}")
        for index in range(MAX_RULES)
    )

    assert len(policy(rules).rules) == MAX_RULES

    with pytest.raises(ValueError):
        policy((*rules, rule("additional-rule")))


@pytest.mark.parametrize(
    "bad", [0, -1, True, False, None, "1", 1.0, MAX_REVISION+1]
)
def test_invalid_policy_revision(bad):
    with pytest.raises(ValueError):
        replace(policy(), revision=bad)


@pytest.mark.parametrize(
    "bad", [0, -1, True, False, None, "60", 60.0, 301]
)
def test_invalid_authentication_age(bad):
    with pytest.raises(ValueError):
        policy(age=bad)


@pytest.mark.parametrize(
    "field",
    [
        "request_id",
        "resource_reference",
        "action_reference",
        "policy_id",
    ],
)
@pytest.mark.parametrize(
    "bad", [None, True, "", " ", "a/b", "a\nb"]
)
def test_invalid_request_identifiers(field, bad):
    with pytest.raises(ValueError):
        replace(
            request(inventory_at()),
            **{field: bad},
        )


@pytest.mark.parametrize(
    "field",
    [
        "expected_policy_revision",
        "expected_inventory_revision",
    ],
)
@pytest.mark.parametrize(
    "bad", [-1, True, None, "1", 1.0, MAX_REVISION+1]
)
def test_invalid_request_revision(field, bad):
    with pytest.raises(ValueError):
        replace(
            request(inventory_at()),
            **{field: bad},
        )


@pytest.mark.parametrize(
    "bad", [True, 1, {}, "authenticated", ()]
)
def test_invalid_authentication_reference(bad):
    with pytest.raises(ValueError):
        request(inventory_at(), auth=bad)


@pytest.mark.parametrize(
    "bad",
    [
        None,
        "2026-01-01",
        datetime(2026, 1, 1),
        datetime(
            2026, 1, 1,
            tzinfo=timezone(timedelta(hours=5)),
        ),
    ],
)
def test_invalid_request_time(bad):
    with pytest.raises(ValueError):
        replace(
            request(inventory_at()),
            evaluated_at=bad,
        )


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("bad", [None, True, {}, "invalid"])
def test_invalid_evaluator_arguments(position, bad):
    inventory = inventory_at()
    arguments = [request(inventory), inventory, policy()]
    arguments[position] = bad

    with pytest.raises(ValueError):
        evaluate_authorization(*arguments)


@pytest.mark.parametrize("effect", list(E))
def test_policy_order_determinism(effect):
    inventory = inventory_at()

    rules = (
        rule("z-rule", effect),
        rule("a-rule", effect),
        rule("m-rule", effect),
    )

    first = evaluate_authorization(
        request(inventory),
        inventory,
        policy(rules),
    )

    second = evaluate_authorization(
        request(inventory),
        inventory,
        policy(tuple(reversed(rules))),
    )

    assert first == second

    assert first.matched_rule_ids == (
        "a-rule", "m-rule", "z-rule"
    )


@pytest.mark.parametrize(
    "bad_matches",
    [
        [],
        (),
        ("rule-1", "rule-1"),
        ("z-rule", "a-rule"),
        ("",),
        (None,),
    ],
)
def test_invalid_result_rule_references(bad_matches):
    inventory = inventory_at()

    result = evaluate_authorization(
        request(inventory), inventory, policy()
    )

    with pytest.raises(ValueError):
        replace(result, matched_rule_ids=bad_matches)


@pytest.mark.parametrize(
    "field,value",
    [
        ("outcome", O.DENIED),
        ("outcome", "REFERENCE_PERMIT"),
        ("outcome", "GRANTED"),
        ("reason", R.DEFAULT_DENY),
        ("reason", "REFERENCE_PERMIT_ONLY"),
        ("subject", None),
        ("policy_revision", 0),
        ("inventory_revision", -1),
    ],
)
def test_invalid_evaluation_construction(field, value):
    inventory = inventory_at()

    result = evaluate_authorization(
        request(inventory), inventory, policy()
    )

    with pytest.raises(ValueError):
        replace(result, **{field: value})


def test_default_deny_cannot_claim_matching_rules():
    inventory = inventory_at()

    result = evaluate_authorization(
        request(inventory), inventory, policy(())
    )

    with pytest.raises(ValueError):
        replace(result, matched_rule_ids=("rule-1",))


@pytest.mark.parametrize(
    "name,field,value",
    [
        ("rule", "effect", E.DENY),
        ("policy", "revision", 2),
        ("request", "action_reference", "write"),
        ("result", "outcome", O.DENIED),
    ],
)
def test_immutable_policy_contracts(name, field, value):
    inventory = inventory_at()

    original = request(inventory)

    objects = {
        "rule": rule(),
        "policy": policy(),
        "request": original,
        "result": evaluate_authorization(
            original, inventory, policy()
        ),
    }

    with pytest.raises(FrozenInstanceError):
        setattr(objects[name], field, value)


def test_caller_constructed_reference_never_grants_access():
    inventory = inventory_at()

    result = evaluate_authorization(
        request(inventory, authentication(inventory)),
        inventory,
        policy(),
    )

    assert result.outcome is O.REFERENCE_PERMIT
    assert_no_authority(result)


def test_no_operational_grant_outcome():
    assert set(O) == {O.DENIED, O.REFERENCE_PERMIT}


def test_repeat_evaluation_is_immutable():
    inventory = inventory_at()
    original = request(inventory)
    selected = policy()

    first = evaluate_authorization(
        original, inventory, selected
    )

    second = evaluate_authorization(
        original, inventory, selected
    )

    assert first == second
    assert inventory.revision == original.expected_inventory_revision
    assert selected.rules == (rule(),)
    assert_no_authority(first)
