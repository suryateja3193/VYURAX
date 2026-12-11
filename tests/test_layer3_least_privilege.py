from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from pathlib import Path
import runpy

import pytest

from backend.app.core.layer3_least_privilege import (
    DutyConflict,
    LeastPrivilegeOutcome as O,
    LeastPrivilegePolicy,
    LeastPrivilegeReason as R,
    LeastPrivilegeRequest,
    PrivilegeApproval,
    PrivilegeMode as M,
    PrivilegeScope,
    evaluate_least_privilege,
)

from backend.app.core.layer3_rbac_abac import (
    CombinedPolicy,
    RoleAssignment,
    RoleDefinition,
    RolePermission,
)


helpers = runpy.run_path(
    str(Path(__file__).with_name("test_layer3_rbac_abac.py"))
)

NOW = helpers["NOW"]
KEY = helpers["KEY"]
E = helpers["E"]

inventory_at = helpers["inventory_at"]
combined_request = helpers["request"]
combined_policy = helpers["policy"]
base_policy = helpers["base_policy"]


def scope(default_mode=M.STANDARD, **changes):
    return replace(
        PrivilegeScope("analyst", "resource-1", "read", default_mode),
        **changes,
    )


def policy(mode=M.STANDARD, **changes):
    return replace(
        LeastPrivilegePolicy(
            "least-policy",
            1,
            "combined-policy",
            1,
            (scope(mode),),
        ),
        **changes,
    )


def request(inventory, default_mode=M.STANDARD, **changes):
    return replace(
        LeastPrivilegeRequest(
            combined_request(inventory),
            "least-policy",
            1,
            "analyst",
            default_mode,
        ),
        **changes,
    )


def run(inventory=None, access=None, selected=None, upstream=None, base=None):
    inventory = inventory if inventory is not None else inventory_at()

    return evaluate_least_privilege(
        access if access is not None else request(inventory),
        inventory,
        selected if selected is not None else policy(),
        upstream if upstream is not None else combined_policy(),
        base if base is not None else base_policy(),
    )


def assert_restricted(result):
    assert result.access_granted is False
    assert result.operationally_authorized is False
    assert result.operational_execution_authorized is False
    assert result.approval_provenance_authenticated is False
    assert result.role_provenance_authenticated is False
    assert result.attribute_provenance_authenticated is False
    assert result.human_review_required is True


def assert_denied(result, reason):
    assert result.outcome is O.DENIED
    assert result.reason is reason
    assert result.audit_reference is None
    assert_restricted(result)


def reviewer_inventory(suspended=False):
    inventory = inventory_at()

    reviewer = replace(
        KEY, identity_id="reviewer-1"
    )

    reference = helpers["IdentityReference"](
        reviewer.identity_id,
        helpers["IdentityCategory"].HUMAN,
        helpers["IdentityLifecycle"].ENROLLED,
        reviewer.issuer_reference,
    )

    def arguments():
        return {
            "expected_revision": inventory.revision,
            "occurred_at": NOW,
            "actor_reference": "actor-1",
            "reason_reference": "reason-1",
        }

    inventory = inventory.register(
        reference, **arguments()
    ).inventory

    L = helpers["IdentityLifecycle"]

    for target in (L.VERIFIED, L.ACTIVE):
        inventory = inventory.transition(
            reviewer, target, **arguments()
        ).inventory

    if suspended:
        inventory = inventory.transition(
            reviewer, L.SUSPENDED, **arguments()
        ).inventory

    return inventory, reviewer


def approval(inventory, reviewer, mode, **changes):
    access = combined_request(inventory).authorization

    return replace(
        PrivilegeApproval(
            "audit-reference-1",
            access.request_id,
            KEY,
            reviewer,
            "least-policy",
            1,
            inventory.revision,
            scope(mode),
            NOW,
            NOW + timedelta(seconds=30),
        ),
        **changes,
    )


def multiple_roles(second_permission=False):
    roles = (
        RoleDefinition("analyst"),
        RoleDefinition("auditor"),
    )

    assignments = (
        RoleAssignment(KEY, "analyst"),
        RoleAssignment(KEY, "auditor"),
    )

    permissions = (
        helpers["permission"](),
    )

    if second_permission:
        permissions += (
            RolePermission(
                "permission-2",
                "auditor",
                "resource-1",
                "read",
                E.PERMIT,
            ),
        )

    return CombinedPolicy(
        "combined-policy",
        1,
        "base-policy",
        1,
        roles,
        assignments,
        permissions,
        (helpers["attribute_rule"](),),
        60,
    )


def test_standard_reference_permit():
    result = run()

    assert result.outcome is O.REFERENCE_PERMIT
    assert result.reason is R.REFERENCE_ONLY
    assert result.audit_reference is None
    assert_restricted(result)


def test_result_is_immutable():
    result = run()

    with pytest.raises(FrozenInstanceError):
        result.access_granted = True


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("policy_id", "other-policy", R.POLICY_MISMATCH),
        ("expected_policy_revision", 2, R.POLICY_REVISION_MISMATCH),
    ],
)
def test_request_policy_binding(field, value, reason):
    inventory = inventory_at()

    assert_denied(
        run(
            inventory,
            request(inventory, **{field: value}),
        ),
        reason,
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"combined_policy_id": "different-policy"},
        {"combined_policy_revision": 2},
    ],
)
def test_combined_policy_binding(changes):
    assert_denied(
        run(selected=policy(**changes)),
        R.COMBINED_POLICY_MISMATCH,
    )


def test_upstream_missing_context():
    inventory = inventory_at()

    access = request(
        inventory,
        combined=combined_request(inventory, None),
    )

    assert_denied(run(inventory, access), R.UPSTREAM_DENIED)


def test_upstream_base_denial():
    assert_denied(
        run(base=base_policy(E.DENY)),
        R.UPSTREAM_DENIED,
    )


@pytest.mark.parametrize(
    "state",
    [
        helpers["IdentityLifecycle"].ENROLLED,
        helpers["IdentityLifecycle"].VERIFIED,
        helpers["IdentityLifecycle"].SUSPENDED,
        helpers["IdentityLifecycle"].REVOKED,
        helpers["IdentityLifecycle"].EXPIRED,
        helpers["IdentityLifecycle"].RETIRED,
    ],
)
def test_inactive_subject_is_denied(state):
    inventory = inventory_at(state)

    assert_denied(
        run(inventory=inventory),
        R.UPSTREAM_DENIED,
    )


@pytest.mark.parametrize(
    "scopes",
    [
        (),
        (scope(resource="other-resource"),),
        (scope(action="write"),),
        (scope(role="auditor"),),
    ],
)
def test_exact_privilege_scope(scopes):
    assert_denied(
        run(selected=policy(scopes=scopes)),
        R.PRIVILEGE_SCOPE_MISSING,
    )


def test_unassigned_role():
    inventory = inventory_at()

    assert_denied(
        run(
            inventory,
            request(inventory, role="auditor"),
            policy(scopes=(scope(role="auditor"),)),
        ),
        R.ROLE_NOT_ASSIGNED,
    )


def test_other_role_cannot_supply_requested_permission():
    inventory = inventory_at()

    assert_denied(
        run(
            inventory,
            request(inventory, role="auditor"),
            policy(scopes=(scope(role="auditor"),)),
            multiple_roles(),
        ),
        R.ROLE_PERMISSION_MISSING,
    )


def test_conflicting_assigned_roles_denied():
    assert_denied(
        run(
            selected=policy(
                conflicts=(DutyConflict("analyst", "auditor"),),
            ),
            upstream=multiple_roles(True),
        ),
        R.CONFLICTING_DUTIES,
    )


def test_unassigned_conflicting_role_does_not_deny():
    result = run(
        selected=policy(
            conflicts=(DutyConflict("analyst", "auditor"),),
        ),
    )

    assert result.outcome is O.REFERENCE_PERMIT
    assert_restricted(result)


def test_multiple_roles_without_conflict():
    result = run(upstream=multiple_roles(True))

    assert result.outcome is O.REFERENCE_PERMIT
    assert_restricted(result)


@pytest.mark.parametrize("mode", [M.PRIVILEGED, M.EMERGENCY])
def test_mode_cannot_bypass_standard_scope(mode):
    inventory = inventory_at()

    assert_denied(
        run(inventory, request(inventory, mode)),
        R.PRIVILEGE_MODE_MISMATCH,
    )


@pytest.mark.parametrize("mode", [M.PRIVILEGED, M.EMERGENCY])
def test_standard_mode_cannot_bypass_approval(mode):
    assert_denied(
        run(selected=policy(mode)),
        R.PRIVILEGE_MODE_MISMATCH,
    )


@pytest.mark.parametrize("mode", [M.PRIVILEGED, M.EMERGENCY])
def test_approval_required(mode):
    inventory = inventory_at()

    assert_denied(
        run(
            inventory,
            request(inventory, mode),
            policy(mode),
        ),
        R.APPROVAL_REQUIRED,
    )


@pytest.mark.parametrize("mode", [M.PRIVILEGED, M.EMERGENCY])
def test_bounded_reference_approval(mode):
    inventory, reviewer = reviewer_inventory()

    result = run(
        inventory,
        request(
            inventory,
            mode,
            approval=approval(inventory, reviewer, mode),
        ),
        policy(mode),
    )

    assert result.outcome is O.REFERENCE_PERMIT
    assert result.audit_reference == "audit-reference-1"
    assert_restricted(result)


def test_standard_mode_rejects_unexpected_approval():
    inventory, reviewer = reviewer_inventory()

    assert_denied(
        run(
            inventory,
            request(
                inventory,
                approval=approval(
                    inventory, reviewer, M.STANDARD
                ),
            ),
        ),
        R.APPROVAL_UNEXPECTED,
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"request_id": "different-request"},
        {"policy_id": "different-policy"},
        {"policy_revision": 2},
        {"inventory_revision": 1},
        {"scope": scope(M.EMERGENCY, resource="other-resource")},
        {"scope": scope(M.EMERGENCY, action="write")},
        {"scope": scope(M.EMERGENCY, role="auditor")},
        {"scope": scope(M.PRIVILEGED)},
        {"subject": replace(KEY, identity_id="different-subject")},
    ],
)
def test_approval_exact_binding(changes):
    inventory, reviewer = reviewer_inventory()

    evidence = approval(
        inventory,
        reviewer,
        M.EMERGENCY,
        **changes,
    )

    assert_denied(
        run(
            inventory,
            request(inventory, M.EMERGENCY, approval=evidence),
            policy(M.EMERGENCY),
        ),
        R.APPROVAL_BINDING_MISMATCH,
    )


@pytest.mark.parametrize(
    "issued,expires",
    [
        (2, 30),
        (-30, 0),
        (-30, 1),
    ],
)
def test_approval_freshness(issued, expires):
    inventory, reviewer = reviewer_inventory()

    evidence = approval(
        inventory,
        reviewer,
        M.EMERGENCY,
        issued_at=NOW + timedelta(seconds=issued),
        expires_at=NOW + timedelta(seconds=expires),
    )

    assert_denied(
        run(
            inventory,
            request(inventory, M.EMERGENCY, approval=evidence),
            policy(M.EMERGENCY),
        ),
        R.APPROVAL_NOT_CURRENT,
    )


def test_self_approval_denied():
    inventory = inventory_at()

    evidence = approval(
        inventory, KEY, M.PRIVILEGED
    )

    assert_denied(
        run(
            inventory,
            request(inventory, M.PRIVILEGED, approval=evidence),
            policy(M.PRIVILEGED),
        ),
        R.REVIEWER_NOT_INDEPENDENT,
    )


def test_unknown_reviewer_denied():
    inventory = inventory_at()
    reviewer = replace(KEY, identity_id="unknown-reviewer")

    evidence = approval(
        inventory, reviewer, M.PRIVILEGED
    )

    assert_denied(
        run(
            inventory,
            request(inventory, M.PRIVILEGED, approval=evidence),
            policy(M.PRIVILEGED),
        ),
        R.REVIEWER_UNAVAILABLE,
    )


def test_suspended_reviewer_denied():
    inventory, reviewer = reviewer_inventory(suspended=True)

    assert_denied(
        run(
            inventory,
            request(
                inventory,
                M.EMERGENCY,
                approval=approval(
                    inventory, reviewer, M.EMERGENCY
                ),
            ),
            policy(M.EMERGENCY),
        ),
        R.REVIEWER_UNAVAILABLE,
    )


@pytest.mark.parametrize(
    "value",
    [None, True, 1, "", "*", "read*", "a b", "x" * 129],
)
def test_invalid_scope_reference(value):
    with pytest.raises(ValueError):
        scope(action=value)


@pytest.mark.parametrize("value", [None, True, 0, -1, 2**63, "1"])
def test_invalid_policy_revision(value):
    with pytest.raises(ValueError):
        policy(revision=value)


@pytest.mark.parametrize("value", [None, [], {}, True, "scope"])
def test_invalid_scope_collection(value):
    with pytest.raises(ValueError):
        policy(scopes=value)


@pytest.mark.parametrize("value", [None, True, "STANDARD", 1])
def test_invalid_mode(value):
    with pytest.raises(ValueError):
        scope(mode=value)


def test_duplicate_privilege_scope_denied():
    with pytest.raises(ValueError):
        policy(scopes=(scope(), scope()))


def test_conflicting_modes_for_same_scope_denied():
    with pytest.raises(ValueError):
        policy(scopes=(scope(), scope(M.PRIVILEGED)))


def test_self_conflicting_role_denied():
    with pytest.raises(ValueError):
        DutyConflict("analyst", "analyst")


def test_duplicate_reverse_conflict_denied():
    with pytest.raises(ValueError):
        policy(
            conflicts=(
                DutyConflict("analyst", "auditor"),
                DutyConflict("auditor", "analyst"),
            ),
        )


@pytest.mark.parametrize("seconds", [0, -1, 301, 3600])
def test_approval_lifetime_bound(seconds):
    inventory, reviewer = reviewer_inventory()

    with pytest.raises(ValueError):
        approval(
            inventory,
            reviewer,
            M.EMERGENCY,
            expires_at=NOW + timedelta(seconds=seconds),
        )


def test_naive_approval_timestamp_denied():
    inventory, reviewer = reviewer_inventory()

    with pytest.raises(ValueError):
        approval(
            inventory,
            reviewer,
            M.EMERGENCY,
            issued_at=NOW.replace(tzinfo=None),
        )


@pytest.mark.parametrize("value", [True, 1, {}, "approval"])
def test_invalid_approval_reference(value):
    inventory = inventory_at()

    with pytest.raises(ValueError):
        request(inventory, approval=value)


@pytest.mark.parametrize("value", [None, True, {}, "request"])
def test_invalid_evaluation_request(value):
    with pytest.raises(ValueError):
        evaluate_least_privilege(
            value,
            inventory_at(),
            policy(),
            combined_policy(),
            base_policy(),
        )


def test_upstream_role_denial_preserved():
    denied_policy = CombinedPolicy(
        "combined-policy",
        1,
        "base-policy",
        1,
        (RoleDefinition("analyst"),),
        (RoleAssignment(KEY, "analyst"),),
        (helpers["permission"](effect=E.DENY),),
        (helpers["attribute_rule"](),),
        60,
    )

    assert_denied(
        run(upstream=denied_policy),
        R.UPSTREAM_DENIED,
    )


def test_upstream_attribute_denial_preserved():
    denied_policy = CombinedPolicy(
        "combined-policy",
        1,
        "base-policy",
        1,
        (RoleDefinition("analyst"),),
        (RoleAssignment(KEY, "analyst"),),
        (helpers["permission"](),),
        (helpers["attribute_rule"](effect=E.DENY),),
        60,
    )

    assert_denied(
        run(upstream=denied_policy),
        R.UPSTREAM_DENIED,
    )
