"""Permanent Layer 3 combined RBAC and ABAC regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.models.layer3_identity_models import (
    IdentityCategory,
    IdentityLifecycle,
    IdentityReference,
)

from backend.app.core.layer3_identity_inventory import (
    IdentityInventory,
    IdentityKey,
)

from backend.app.core.layer3_authentication import (
    AuthenticationEvaluation,
    AuthenticationOutcome,
    AuthenticationReason,
)

from backend.app.core.layer3_authorization import (
    AccessRule,
    AuthorizationPolicy,
    AuthorizationRequest,
    RuleEffect as E,
)

from backend.app.core.layer3_rbac_abac import (
    AttributeCondition,
    AttributeContext,
    AttributeDomain as D,
    AttributeOperator as OP,
    AttributeRule,
    AttributeValue,
    CombinedEvaluation,
    CombinedOutcome as O,
    CombinedPolicy,
    CombinedReason as R,
    CombinedRequest,
    MAX_ASSIGNMENTS,
    MAX_ATTRIBUTES,
    MAX_ATTRIBUTE_RULES,
    MAX_CONDITIONS,
    MAX_ROLES,
    MAX_ROLE_PERMISSIONS,
    RoleAssignment,
    RoleDefinition,
    RolePermission,
    evaluate_combined,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
KEY = IdentityKey("issuer-1", "identity-1")
OTHER = IdentityKey("issuer-2", "identity-1")
DEFAULT = object()


def inventory_at(state=IdentityLifecycle.ACTIVE):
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
        IdentityLifecycle.ENROLLED,
        KEY.issuer_reference,
    )

    inventory = inventory.register(
        identity, **arguments()
    ).inventory

    L = IdentityLifecycle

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


def base_policy(effect=E.PERMIT):
    return AuthorizationPolicy(
        "base-policy",
        1,
        "authentication-policy",
        (
            AccessRule(
                "base-rule",
                KEY,
                "resource-1",
                "read",
                effect,
            ),
        ),
        300,
    )


def access_request(inventory, seconds=1):
    authentication = AuthenticationEvaluation(
        "authentication-request",
        KEY,
        "authentication-policy",
        inventory.revision,
        NOW,
        AuthenticationOutcome.REFERENCE_CONSISTENT,
        AuthenticationReason.REFERENCE_ONLY,
        2,
    )

    return AuthorizationRequest(
        "access-request",
        KEY,
        "resource-1",
        "read",
        "base-policy",
        1,
        inventory.revision,
        NOW+timedelta(seconds=seconds),
        authentication,
    )


def permission(identifier="permission-1", effect=E.PERMIT):
    return RolePermission(
        identifier,
        "analyst",
        "resource-1",
        "read",
        effect,
    )


def condition():
    return AttributeCondition(
        D.SUBJECT,
        "department",
        OP.EQUALS,
        "security",
    )


def attribute_rule(identifier="attribute-rule-1", effect=E.PERMIT):
    return AttributeRule(
        identifier,
        "resource-1",
        "read",
        effect,
        (condition(),),
    )


def policy():
    return CombinedPolicy(
        "combined-policy",
        1,
        "base-policy",
        1,
        (RoleDefinition("analyst"),),
        (RoleAssignment(KEY, "analyst"),),
        (permission(),),
        (attribute_rule(),),
        60,
    )


def context(inventory):
    return AttributeContext(
        KEY,
        "resource-1",
        inventory.revision,
        NOW,
        NOW+timedelta(seconds=300),
        (
            AttributeValue(D.SUBJECT, "department", "security"),
            AttributeValue(D.RESOURCE, "classification", 2),
            AttributeValue(D.ENVIRONMENT, "managed", True),
        ),
    )


def request(inventory, attributes=DEFAULT, seconds=1):
    if attributes is DEFAULT:
        attributes = context(inventory)

    return CombinedRequest(
        access_request(inventory, seconds),
        "combined-policy",
        1,
        attributes,
    )


def evaluate(inventory=None, selected=None, access=DEFAULT, base=None):
    if inventory is None:
        inventory = inventory_at()

    if selected is None:
        selected = policy()

    if access is DEFAULT:
        access = request(inventory)

    if base is None:
        base = base_policy()

    return evaluate_combined(
        access,
        inventory,
        selected,
        base,
    )


def assert_no_authority(result):
    assert result.access_granted is False
    assert result.operationally_authorized is False
    assert result.operational_execution_authorized is False
    assert result.role_provenance_authenticated is False
    assert result.attribute_provenance_authenticated is False
    assert result.human_review_required is True


def assert_denied(result, reason):
    assert result.outcome is O.DENIED
    assert result.reason is reason
    assert_no_authority(result)


def test_complete_reference_approval():
    result = evaluate()

    assert result.outcome is O.REFERENCE_PERMIT
    assert result.reason is R.REFERENCE_PERMIT_ONLY
    assert result.matched_permissions == ("permission-1",)
    assert result.matched_attribute_rules == ("attribute-rule-1",)
    assert_no_authority(result)


@pytest.mark.parametrize(
    "base_allowed,role_allowed,attribute_allowed",
    list(product([False, True], repeat=3)),
)
def test_all_three_policy_gates(
    base_allowed, role_allowed, attribute_allowed
):
    inventory = inventory_at()

    selected = replace(
        policy(),
        permissions=(permission(),) if role_allowed else (),
        attribute_rules=(attribute_rule(),) if attribute_allowed else (),
    )

    result = evaluate(
        inventory,
        selected,
        base=base_policy(
            E.PERMIT if base_allowed else E.DENY
        ),
    )

    if not base_allowed:
        assert_denied(result, R.BASE_AUTHORIZATION_DENIED)
    elif not role_allowed:
        assert_denied(result, R.RBAC_DEFAULT_DENY)
    elif not attribute_allowed:
        assert_denied(result, R.ABAC_DEFAULT_DENY)
    else:
        assert result.outcome is O.REFERENCE_PERMIT
        assert_no_authority(result)


@pytest.mark.parametrize("state", list(IdentityLifecycle))
def test_identity_lifecycle_prerequisite(state):
    result = evaluate(inventory_at(state))

    if state is IdentityLifecycle.ACTIVE:
        assert result.outcome is O.REFERENCE_PERMIT
        assert_no_authority(result)
    else:
        assert_denied(result, R.BASE_AUTHORIZATION_DENIED)


EFFECT_COMBINATIONS = [
    effects
    for count in range(4)
    for effects in product(list(E), repeat=count)
]


@pytest.mark.parametrize("effects", EFFECT_COMBINATIONS)
def test_rbac_deny_override_matrix(effects):
    permissions = tuple(
        permission(f"permission-{index}", effect)
        for index, effect in enumerate(effects)
    )

    result = evaluate(
        selected=replace(policy(), permissions=permissions)
    )

    if E.DENY in effects:
        assert_denied(result, R.RBAC_EXPLICIT_DENY)
    elif E.PERMIT in effects:
        assert result.outcome is O.REFERENCE_PERMIT
        assert_no_authority(result)
    else:
        assert_denied(result, R.RBAC_DEFAULT_DENY)


@pytest.mark.parametrize("effects", EFFECT_COMBINATIONS)
def test_abac_deny_override_matrix(effects):
    rules = tuple(
        attribute_rule(f"rule-{index}", effect)
        for index, effect in enumerate(effects)
    )

    result = evaluate(
        selected=replace(policy(), attribute_rules=rules)
    )

    if E.DENY in effects:
        assert_denied(result, R.ABAC_EXPLICIT_DENY)
    elif E.PERMIT in effects:
        assert result.outcome is O.REFERENCE_PERMIT
        assert_no_authority(result)
    else:
        assert_denied(result, R.ABAC_DEFAULT_DENY)


def test_issuer_scoped_role_assignment():
    selected = replace(
        policy(),
        assignments=(RoleAssignment(OTHER, "analyst"),),
    )

    assert_denied(
        evaluate(selected=selected),
        R.RBAC_DEFAULT_DENY,
    )


def test_deny_in_second_role_overrides_first_role():
    selected = replace(
        policy(),
        roles=(
            RoleDefinition("analyst"),
            RoleDefinition("restricted"),
        ),
        assignments=(
            RoleAssignment(KEY, "analyst"),
            RoleAssignment(KEY, "restricted"),
        ),
        permissions=(
            permission(),
            replace(
                permission("permission-deny", E.DENY),
                role_id="restricted",
            ),
        ),
    )

    result = evaluate(selected=selected)

    assert_denied(result, R.RBAC_EXPLICIT_DENY)
    assert result.matched_permissions == ("permission-deny",)


@pytest.mark.parametrize(
    "field,value",
    [
        ("resource_reference", "other-resource"),
        ("action_reference", "write"),
        ("action_reference", "READ"),
    ],
)
def test_exact_permission_binding(field, value):
    selected = replace(
        policy(),
        permissions=(replace(permission(), **{field: value}),),
    )

    assert_denied(
        evaluate(selected=selected),
        R.RBAC_DEFAULT_DENY,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("resource_reference", "other-resource"),
        ("action_reference", "write"),
        ("action_reference", "READ"),
    ],
)
def test_exact_attribute_rule_binding(field, value):
    selected = replace(
        policy(),
        attribute_rules=(
            replace(attribute_rule(), **{field: value}),
        ),
    )

    assert_denied(
        evaluate(selected=selected),
        R.ABAC_DEFAULT_DENY,
    )


@pytest.mark.parametrize(
    "operator,expected,actual,matches",
    [
        (OP.EQUALS, "security", "security", True),
        (OP.EQUALS, "security", "sales", False),
        (OP.NOT_EQUALS, "security", "sales", True),
        (OP.NOT_EQUALS, "security", "security", False),
        (OP.EQUALS, True, True, True),
        (OP.EQUALS, True, False, False),
        (OP.NOT_EQUALS, False, True, True),
        (OP.NOT_EQUALS, False, False, False),
        (OP.EQUALS, 2, 2, True),
        (OP.EQUALS, 2, 3, False),
        (OP.AT_LEAST, 2, 1, False),
        (OP.AT_LEAST, 2, 2, True),
        (OP.AT_LEAST, 2, 3, True),
        (OP.AT_MOST, 2, 1, True),
        (OP.AT_MOST, 2, 2, True),
        (OP.AT_MOST, 2, 3, False),
    ],
)
@pytest.mark.parametrize("domain", list(D))
def test_typed_comparison_matrix(
    operator, expected, actual, matches, domain
):
    item = AttributeCondition(
        domain,
        "attribute-1",
        operator,
        expected,
    )

    assert item.matches(actual) is matches


@pytest.mark.parametrize(
    "expected,actual",
    [
        (True, 1),
        (False, 0),
        (1, True),
        (0, False),
        ("1", 1),
        (1, "1"),
        ("True", True),
        (True, "True"),
    ],
)
def test_strict_type_comparison(expected, actual):
    item = AttributeCondition(
        D.SUBJECT,
        "attribute-1",
        OP.EQUALS,
        expected,
    )

    with pytest.raises(ValueError):
        item.matches(actual)


@pytest.mark.parametrize("domain", list(D))
def test_attribute_domains_are_independent(domain):
    inventory = inventory_at()

    selected = replace(
        policy(),
        attribute_rules=(
            replace(
                attribute_rule(),
                conditions=(
                    AttributeCondition(
                        domain,
                        "department",
                        OP.EQUALS,
                        "security",
                    ),
                ),
            ),
        ),
    )

    result = evaluate(inventory, selected)

    if domain is D.SUBJECT:
        assert result.outcome is O.REFERENCE_PERMIT
        assert_no_authority(result)
    else:
        assert_denied(result, R.ATTRIBUTE_MISSING)


@pytest.mark.parametrize(
    "managed,classification",
    list(product([True, False], [1, 2, 3])),
)
def test_combined_subject_resource_environment(
    managed, classification
):
    inventory = inventory_at()

    selected = replace(
        policy(),
        attribute_rules=(
            replace(
                attribute_rule(),
                conditions=(
                    condition(),
                    AttributeCondition(
                        D.RESOURCE,
                        "classification",
                        OP.AT_MOST,
                        2,
                    ),
                    AttributeCondition(
                        D.ENVIRONMENT,
                        "managed",
                        OP.EQUALS,
                        True,
                    ),
                ),
            ),
        ),
    )

    attributes = replace(
        context(inventory),
        attributes=(
            AttributeValue(D.SUBJECT, "department", "security"),
            AttributeValue(D.RESOURCE, "classification", classification),
            AttributeValue(D.ENVIRONMENT, "managed", managed),
        ),
    )

    result = evaluate(
        inventory,
        selected,
        request(inventory, attributes),
    )

    if managed and classification <= 2:
        assert result.outcome is O.REFERENCE_PERMIT
        assert_no_authority(result)
    else:
        assert_denied(result, R.ABAC_DEFAULT_DENY)


@pytest.mark.parametrize("effect", list(E))
def test_missing_applicable_attribute_fails_closed(effect):
    selected = replace(
        policy(),
        attribute_rules=(
            attribute_rule(),
            replace(
                attribute_rule("uncertain-rule", effect),
                conditions=(
                    AttributeCondition(
                        D.SUBJECT,
                        "missing",
                        OP.NOT_EQUALS,
                        "blocked",
                    ),
                ),
            ),
        ),
    )

    assert_denied(
        evaluate(selected=selected),
        R.ATTRIBUTE_MISSING,
    )


@pytest.mark.parametrize("effect", list(E))
def test_incompatible_attribute_type_fails_closed(effect):
    selected = replace(
        policy(),
        attribute_rules=(
            attribute_rule(),
            replace(
                attribute_rule("uncertain-rule", effect),
                conditions=(
                    AttributeCondition(
                        D.ENVIRONMENT,
                        "managed",
                        OP.EQUALS,
                        1,
                    ),
                ),
            ),
        ),
    )

    assert_denied(
        evaluate(selected=selected),
        R.ATTRIBUTE_TYPE_MISMATCH,
    )


def test_unrelated_rule_does_not_require_attributes():
    unrelated = replace(
        attribute_rule("unrelated", E.DENY),
        resource_reference="other-resource",
        conditions=(
            AttributeCondition(
                D.SUBJECT,
                "missing",
                OP.EQUALS,
                True,
            ),
        ),
    )

    selected = replace(
        policy(),
        attribute_rules=(attribute_rule(), unrelated),
    )

    result = evaluate(selected=selected)

    assert result.outcome is O.REFERENCE_PERMIT
    assert_no_authority(result)


def test_missing_attribute_context():
    inventory = inventory_at()

    assert_denied(
        evaluate(
            inventory,
            access=request(inventory, None),
        ),
        R.ATTRIBUTE_CONTEXT_MISSING,
    )


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("subject", OTHER, R.ATTRIBUTE_SUBJECT_MISMATCH),
        (
            "resource_reference",
            "other-resource",
            R.ATTRIBUTE_RESOURCE_MISMATCH,
        ),
        (
            "inventory_revision",
            0,
            R.ATTRIBUTE_REVISION_MISMATCH,
        ),
    ],
)
def test_context_binding(field, value, reason):
    inventory = inventory_at()

    attributes = replace(
        context(inventory),
        **{field: value},
    )

    assert_denied(
        evaluate(
            inventory,
            access=request(inventory, attributes),
        ),
        reason,
    )


@pytest.mark.parametrize(
    "seconds,age,reason",
    [
        (0, 1, R.REFERENCE_PERMIT_ONLY),
        (1, 1, R.ATTRIBUTE_TOO_OLD),
        (59, 60, R.REFERENCE_PERMIT_ONLY),
        (60, 60, R.ATTRIBUTE_TOO_OLD),
        (299, 300, R.REFERENCE_PERMIT_ONLY),
    ],
)
def test_attribute_age_boundaries(seconds, age, reason):
    inventory = inventory_at()

    result = evaluate(
        inventory,
        replace(
            policy(),
            maximum_attribute_age_seconds=age,
        ),
        request(inventory, seconds=seconds),
    )

    assert result.reason is reason
    assert_no_authority(result)


def test_future_attribute_context():
    inventory = inventory_at()

    attributes = replace(
        context(inventory),
        observed_at=NOW+timedelta(seconds=2),
    )

    assert_denied(
        evaluate(
            inventory,
            access=request(inventory, attributes),
        ),
        R.ATTRIBUTE_FUTURE,
    )


def test_expired_attribute_context():
    inventory = inventory_at()

    attributes = replace(
        context(inventory),
        expires_at=NOW+timedelta(seconds=1),
    )

    assert_denied(
        evaluate(
            inventory,
            access=request(inventory, attributes),
        ),
        R.ATTRIBUTE_EXPIRED,
    )


def test_attribute_precedes_identity_update():
    inventory = inventory_at()

    attributes = replace(
        context(inventory),
        observed_at=NOW-timedelta(seconds=1),
        expires_at=NOW+timedelta(seconds=59),
    )

    assert_denied(
        evaluate(
            inventory,
            access=request(inventory, attributes),
        ),
        R.ATTRIBUTE_PRECEDES_IDENTITY_UPDATE,
    )


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("policy_id", "other-policy", R.POLICY_MISMATCH),
        (
            "expected_policy_revision",
            2,
            R.POLICY_REVISION_MISMATCH,
        ),
    ],
)
def test_combined_policy_binding(field, value, reason):
    inventory = inventory_at()

    original = replace(
        request(inventory),
        **{field: value},
    )

    assert_denied(
        evaluate(inventory, access=original),
        reason,
    )


def test_base_policy_identifier_binding():
    selected = replace(policy(), base_policy_id="other")

    assert_denied(
        evaluate(selected=selected),
        R.POLICY_MISMATCH,
    )


def test_base_policy_revision_binding():
    selected = replace(policy(), base_policy_revision=2)

    assert_denied(
        evaluate(selected=selected),
        R.POLICY_REVISION_MISMATCH,
    )


@pytest.mark.parametrize(
    "bad",
    [None, [], {}, 1.0, "", " ", "a/b", "a"*129, 2**63],
)
def test_invalid_attribute_values(bad):
    with pytest.raises(ValueError):
        AttributeValue(D.SUBJECT, "attribute-1", bad)


@pytest.mark.parametrize(
    "bad",
    [None, [], {}, 1.0, "", " ", "a/b", "a"*129, 2**63],
)
def test_invalid_condition_values(bad):
    with pytest.raises(ValueError):
        AttributeCondition(
            D.SUBJECT,
            "attribute-1",
            OP.EQUALS,
            bad,
        )


@pytest.mark.parametrize(
    "operator", [OP.AT_LEAST, OP.AT_MOST]
)
@pytest.mark.parametrize(
    "bad", [True, False, "2", "security"]
)
def test_ordered_comparisons_require_integers(operator, bad):
    with pytest.raises(ValueError):
        AttributeCondition(
            D.SUBJECT,
            "attribute-1",
            operator,
            bad,
        )


@pytest.mark.parametrize(
    "bad", [None, True, 1, "SUBJECT", "RESOURCE"]
)
def test_invalid_attribute_domain(bad):
    with pytest.raises(ValueError):
        AttributeValue(bad, "attribute-1", True)


@pytest.mark.parametrize(
    "bad", [None, True, 1, "EQUALS", "NOT_EQUALS"]
)
def test_invalid_attribute_operator(bad):
    with pytest.raises(ValueError):
        replace(condition(), operator=bad)


@pytest.mark.parametrize(
    "bad", [None, True, 1, "", " ", "a/b", "a"*129]
)
def test_invalid_role_identifier(bad):
    with pytest.raises(ValueError):
        RoleDefinition(bad)


@pytest.mark.parametrize(
    "bad", [None, True, "identity-1", 1, {}]
)
def test_invalid_assignment_subject(bad):
    with pytest.raises(ValueError):
        RoleAssignment(bad, "analyst")


@pytest.mark.parametrize(
    "bad", [None, True, "PERMIT", "DENY", 1]
)
def test_invalid_permission_effect(bad):
    with pytest.raises(ValueError):
        replace(permission(), effect=bad)


@pytest.mark.parametrize(
    "bad", [None, True, "PERMIT", "DENY", 1]
)
def test_invalid_attribute_rule_effect(bad):
    with pytest.raises(ValueError):
        replace(attribute_rule(), effect=bad)


@pytest.mark.parametrize(
    "field",
    [
        "roles",
        "assignments",
        "permissions",
        "attribute_rules",
    ],
)
@pytest.mark.parametrize(
    "bad", [None, True, [], {}, "invalid", (None,)]
)
def test_invalid_policy_containers(field, bad):
    with pytest.raises(ValueError):
        replace(policy(), **{field: bad})


@pytest.mark.parametrize(
    "field",
    ["roles", "assignments", "permissions", "attribute_rules"],
)
def test_duplicate_policy_references(field):
    selected = policy()
    original = getattr(selected, field)

    with pytest.raises(ValueError):
        replace(
            selected,
            **{field: (*original, original[0])},
        )


def test_unknown_assignment_role():
    with pytest.raises(ValueError):
        replace(
            policy(),
            assignments=(RoleAssignment(KEY, "unknown"),),
        )


def test_unknown_permission_role():
    with pytest.raises(ValueError):
        replace(
            policy(),
            permissions=(
                replace(permission(), role_id="unknown"),
            ),
        )


def test_duplicate_attribute_key():
    inventory = inventory_at()
    original = context(inventory)

    with pytest.raises(ValueError):
        replace(
            original,
            attributes=(
                *original.attributes,
                replace(original.attributes[0], value="other"),
            ),
        )


@pytest.mark.parametrize(
    "bad", [None, True, [], {}, (), (None,)]
)
def test_invalid_conditions(bad):
    with pytest.raises(ValueError):
        replace(attribute_rule(), conditions=bad)


def test_duplicate_conditions():
    with pytest.raises(ValueError):
        replace(
            attribute_rule(),
            conditions=(condition(), condition()),
        )


@pytest.mark.parametrize(
    "bad", [None, True, [], {}, (None,)]
)
def test_invalid_attribute_inventory(bad):
    with pytest.raises(ValueError):
        replace(context(inventory_at()), attributes=bad)


@pytest.mark.parametrize(
    "lifetime", [-1, 0, 301, 600]
)
def test_invalid_attribute_context_lifetime(lifetime):
    with pytest.raises(ValueError):
        replace(
            context(inventory_at()),
            expires_at=NOW+timedelta(seconds=lifetime),
        )


@pytest.mark.parametrize(
    "field",
    ["revision", "base_policy_revision", "maximum_attribute_age_seconds"],
)
@pytest.mark.parametrize(
    "bad", [0, -1, True, False, None, "1", 1.0, 2**63]
)
def test_invalid_policy_integer_fields(field, bad):
    with pytest.raises(ValueError):
        replace(policy(), **{field: bad})


@pytest.mark.parametrize(
    "bad", [True, 1, {}, "attributes"]
)
def test_invalid_context_type(bad):
    with pytest.raises(ValueError):
        request(inventory_at(), bad)


@pytest.mark.parametrize(
    "field", ["observed_at", "expires_at"]
)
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
def test_invalid_context_timestamp(field, bad):
    with pytest.raises(ValueError):
        replace(
            context(inventory_at()),
            **{field: bad},
        )


def test_role_capacity_boundary():
    roles = tuple(
        RoleDefinition(f"role-{index}")
        for index in range(MAX_ROLES)
    )

    selected = CombinedPolicy(
        "combined-policy", 1, "base-policy", 1,
        roles=roles,
    )

    assert len(selected.roles) == MAX_ROLES

    with pytest.raises(ValueError):
        replace(
            selected,
            roles=(*roles, RoleDefinition("additional-role")),
        )


def test_assignment_capacity_boundary():
    assignments = tuple(
        RoleAssignment(
            IdentityKey("issuer-1", f"identity-{index}"),
            "analyst",
        )
        for index in range(MAX_ASSIGNMENTS)
    )

    selected = replace(policy(), assignments=assignments)

    assert len(selected.assignments) == MAX_ASSIGNMENTS

    with pytest.raises(ValueError):
        replace(
            selected,
            assignments=(
                *assignments,
                RoleAssignment(KEY, "analyst"),
            ),
        )


def test_permission_capacity_boundary():
    permissions = tuple(
        permission(f"permission-{index}")
        for index in range(MAX_ROLE_PERMISSIONS)
    )

    selected = replace(policy(), permissions=permissions)

    assert len(selected.permissions) == MAX_ROLE_PERMISSIONS

    with pytest.raises(ValueError):
        replace(
            selected,
            permissions=(
                *permissions,
                permission("additional-permission"),
            ),
        )


def test_attribute_rule_capacity_boundary():
    rules = tuple(
        attribute_rule(f"rule-{index}")
        for index in range(MAX_ATTRIBUTE_RULES)
    )

    selected = replace(policy(), attribute_rules=rules)

    assert len(selected.attribute_rules) == MAX_ATTRIBUTE_RULES

    with pytest.raises(ValueError):
        replace(
            selected,
            attribute_rules=(
                *rules,
                attribute_rule("additional-rule"),
            ),
        )


def test_attribute_capacity_boundary():
    attributes = tuple(
        AttributeValue(D.SUBJECT, f"attribute-{index}", index)
        for index in range(MAX_ATTRIBUTES)
    )

    selected = replace(
        context(inventory_at()),
        attributes=attributes,
    )

    assert len(selected.attributes) == MAX_ATTRIBUTES

    with pytest.raises(ValueError):
        replace(
            selected,
            attributes=(
                *attributes,
                AttributeValue(D.SUBJECT, "additional", True),
            ),
        )


def test_condition_capacity_boundary():
    conditions = tuple(
        AttributeCondition(
            D.SUBJECT,
            f"attribute-{index}",
            OP.EQUALS,
            index,
        )
        for index in range(MAX_CONDITIONS)
    )

    selected = replace(
        attribute_rule(),
        conditions=conditions,
    )

    assert len(selected.conditions) == MAX_CONDITIONS

    with pytest.raises(ValueError):
        replace(
            selected,
            conditions=(*conditions, condition()),
        )


@pytest.mark.parametrize("position", range(4))
@pytest.mark.parametrize("bad", [None, True, {}, "invalid"])
def test_invalid_evaluator_arguments(position, bad):
    inventory = inventory_at()

    arguments = [
        request(inventory),
        inventory,
        policy(),
        base_policy(),
    ]

    arguments[position] = bad

    with pytest.raises(ValueError):
        evaluate_combined(*arguments)


def test_deterministic_policy_order():
    permissions = (
        permission("z-permission"),
        permission("a-permission"),
    )

    rules = (
        attribute_rule("z-rule"),
        attribute_rule("a-rule"),
    )

    first = replace(
        policy(),
        permissions=permissions,
        attribute_rules=rules,
    )

    second = replace(
        first,
        permissions=tuple(reversed(permissions)),
        attribute_rules=tuple(reversed(rules)),
    )

    assert evaluate(selected=first) == evaluate(selected=second)


def test_context_order_independence():
    inventory = inventory_at()
    original = context(inventory)

    first = evaluate(
        inventory,
        access=request(inventory, original),
    )

    second = evaluate(
        inventory,
        access=request(
            inventory,
            replace(
                original,
                attributes=tuple(reversed(original.attributes)),
            ),
        ),
    )

    assert first == second


@pytest.mark.parametrize(
    "field,value",
    [
        ("outcome", "GRANTED"),
        ("outcome", O.DENIED),
        ("reason", R.ABAC_DEFAULT_DENY),
        ("matched_permissions", ()),
        ("matched_attribute_rules", ()),
        ("matched_permissions", ["permission-1"]),
        ("matched_permissions", ("same", "same")),
        ("subject", OTHER),
        ("resource_reference", "other-resource"),
        ("inventory_revision", 0),
    ],
)
def test_invalid_result_construction(field, value):
    with pytest.raises(ValueError):
        replace(evaluate(), **{field: value})


@pytest.mark.parametrize(
    "name,field,value",
    [
        ("role", "role_id", "changed"),
        ("assignment", "role_id", "changed"),
        ("permission", "effect", E.DENY),
        ("condition", "expected", "changed"),
        ("context", "resource_reference", "changed"),
        ("policy", "revision", 2),
        ("request", "policy_id", "changed"),
        ("result", "outcome", O.DENIED),
    ],
)
def test_immutable_contracts(name, field, value):
    inventory = inventory_at()

    objects = {
        "role": RoleDefinition("analyst"),
        "assignment": RoleAssignment(KEY, "analyst"),
        "permission": permission(),
        "condition": condition(),
        "context": context(inventory),
        "policy": policy(),
        "request": request(inventory),
        "result": evaluate(inventory),
    }

    with pytest.raises(FrozenInstanceError):
        setattr(objects[name], field, value)


def test_denied_base_authentication_remains_denied():
    inventory = inventory_at()
    original = request(inventory)

    access = replace(
        original.authorization,
        authentication=None,
    )

    assert_denied(
        evaluate(
            inventory,
            access=replace(original, authorization=access),
        ),
        R.BASE_AUTHORIZATION_DENIED,
    )


def test_reported_policy_provenance_is_not_authenticated():
    inventory = inventory_at()

    assert policy().provenance_authenticated is False
    assert context(inventory).provenance_authenticated is False

    assert_no_authority(evaluate(inventory))


def test_no_operational_grant_outcome():
    assert set(O) == {O.DENIED, O.REFERENCE_PERMIT}


def test_repeated_evaluation_is_immutable():
    inventory = inventory_at()
    selected = policy()
    original = request(inventory)

    first = evaluate(inventory, selected, original)
    second = evaluate(inventory, selected, original)

    assert first == second
    assert selected.permissions == (permission(),)
    assert inventory.revision == (
        original.authorization.expected_inventory_revision
    )
    assert_no_authority(first)



def test_missing_context_request_contract_is_fail_closed():
    from backend.app.core.layer3_rbac_abac import CombinedReason

    inventory = inventory_at()

    explicit_missing = request(inventory, None)

    omitted_context = CombinedRequest(
        access_request(inventory),
        "combined-policy",
        1,
    )

    for combined_request in (explicit_missing, omitted_context):
        assert combined_request.attribute_context is None

        result = evaluate(
            inventory=inventory,
            access=combined_request,
        )

        assert_denied(
            result,
            CombinedReason.ATTRIBUTE_CONTEXT_MISSING,
        )

        assert_no_authority(result)
