"""Layer 3 restrictive least-privilege reference evaluation.

This module does not enforce external access control, authenticate
privilege provenance, modify accounts, or execute privileged actions.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
import re

from backend.app.core.layer3_rbac_abac import (
    CombinedPolicy,
    CombinedRequest,
    RoleAssignment,
    IdentityKey as IdentityKey,
    CombinedOutcome as CombinedOutcome,
    evaluate_combined,
)


MAX_RULES = 256
MAX_REVISION = 2**63 - 1
MAX_APPROVAL_SECONDS = 300


class PrivilegeMode(str, Enum):
    STANDARD = "STANDARD"
    PRIVILEGED = "PRIVILEGED"
    EMERGENCY = "EMERGENCY"


class LeastPrivilegeOutcome(str, Enum):
    DENIED = "DENIED"
    REFERENCE_PERMIT = "REFERENCE_PERMIT"


class LeastPrivilegeReason(str, Enum):
    POLICY_MISMATCH = "POLICY_MISMATCH"
    POLICY_REVISION_MISMATCH = "POLICY_REVISION_MISMATCH"
    COMBINED_POLICY_MISMATCH = "COMBINED_POLICY_MISMATCH"
    UPSTREAM_DENIED = "UPSTREAM_DENIED"
    UPSTREAM_RESTRICTION_MISMATCH = "UPSTREAM_RESTRICTION_MISMATCH"
    ROLE_NOT_ASSIGNED = "ROLE_NOT_ASSIGNED"
    ROLE_PERMISSION_MISSING = "ROLE_PERMISSION_MISSING"
    CONFLICTING_DUTIES = "CONFLICTING_DUTIES"
    PRIVILEGE_SCOPE_MISSING = "PRIVILEGE_SCOPE_MISSING"
    PRIVILEGE_MODE_MISMATCH = "PRIVILEGE_MODE_MISMATCH"
    IDENTITY_CATEGORY_RESTRICTED = "IDENTITY_CATEGORY_RESTRICTED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    APPROVAL_UNEXPECTED = "APPROVAL_UNEXPECTED"
    APPROVAL_BINDING_MISMATCH = "APPROVAL_BINDING_MISMATCH"
    APPROVAL_NOT_CURRENT = "APPROVAL_NOT_CURRENT"
    REVIEWER_NOT_INDEPENDENT = "REVIEWER_NOT_INDEPENDENT"
    REVIEWER_UNAVAILABLE = "REVIEWER_UNAVAILABLE"
    REFERENCE_ONLY = "REFERENCE_ONLY"


def _reference(value):
    if (
        type(value) is not str
        or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}",
            value,
        ) is None
    ):
        raise ValueError("Invalid bounded reference")


def _revision(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_REVISION
    ):
        raise ValueError("Invalid revision")


def _time(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware datetime required")


def _tuple(value, item_type):
    if (
        type(value) is not tuple
        or len(value) > MAX_RULES
        or any(type(item) is not item_type for item in value)
    ):
        raise ValueError("Invalid bounded policy collection")


@dataclass(frozen=True, slots=True)
class PrivilegeScope:
    role: str
    resource: str
    action: str
    mode: PrivilegeMode = PrivilegeMode.STANDARD

    def __post_init__(self):
        for value in (self.role, self.resource, self.action):
            _reference(value)

        if type(self.mode) is not PrivilegeMode:
            raise ValueError("Invalid privilege mode")


@dataclass(frozen=True, slots=True)
class DutyConflict:
    first_role: str
    second_role: str

    def __post_init__(self):
        _reference(self.first_role)
        _reference(self.second_role)

        if self.first_role == self.second_role:
            raise ValueError("A role cannot conflict with itself")


@dataclass(frozen=True, slots=True)
class LeastPrivilegePolicy:
    policy_id: str
    revision: int
    combined_policy_id: str
    combined_policy_revision: int
    scopes: tuple[PrivilegeScope, ...]
    conflicts: tuple[DutyConflict, ...] = ()

    def __post_init__(self):
        _reference(self.policy_id)
        _reference(self.combined_policy_id)
        _revision(self.revision)
        _revision(self.combined_policy_revision)

        _tuple(self.scopes, PrivilegeScope)
        _tuple(self.conflicts, DutyConflict)

        keys = [
            (item.role, item.resource, item.action)
            for item in self.scopes
        ]

        if len(keys) != len(set(keys)):
            raise ValueError("Duplicate privilege scope")

        pairs = [
            frozenset((item.first_role, item.second_role))
            for item in self.conflicts
        ]

        if len(pairs) != len(set(pairs)):
            raise ValueError("Duplicate duty conflict")


@dataclass(frozen=True, slots=True)
class PrivilegeApproval:
    audit_reference: str
    request_id: str
    subject: IdentityKey
    reviewer: IdentityKey
    policy_id: str
    policy_revision: int
    inventory_revision: int
    scope: PrivilegeScope
    issued_at: datetime
    expires_at: datetime

    def __post_init__(self):
        for value in (
            self.audit_reference,
            self.request_id,
            self.policy_id,
        ):
            _reference(value)

        if (
            type(self.subject) is not IdentityKey
            or type(self.reviewer) is not IdentityKey
        ):
            raise ValueError("Invalid identity reference")

        _revision(self.policy_revision)
        _revision(self.inventory_revision)

        if type(self.scope) is not PrivilegeScope:
            raise ValueError("Invalid approval scope")

        _time(self.issued_at)
        _time(self.expires_at)

        lifetime = self.expires_at - self.issued_at

        if not (
            timedelta(0) < lifetime
            <= timedelta(seconds=MAX_APPROVAL_SECONDS)
        ):
            raise ValueError("Invalid approval lifetime")


@dataclass(frozen=True, slots=True)
class LeastPrivilegeRequest:
    combined: CombinedRequest
    policy_id: str
    expected_policy_revision: int
    role: str
    mode: PrivilegeMode = PrivilegeMode.STANDARD
    approval: PrivilegeApproval | None = None

    def __post_init__(self):
        if type(self.combined) is not CombinedRequest:
            raise ValueError("Invalid combined request")

        _reference(self.policy_id)
        _reference(self.role)
        _revision(self.expected_policy_revision)

        if type(self.mode) is not PrivilegeMode:
            raise ValueError("Invalid privilege mode")

        if (
            self.approval is not None
            and type(self.approval) is not PrivilegeApproval
        ):
            raise ValueError("Invalid approval reference")


@dataclass(frozen=True, slots=True)
class LeastPrivilegeEvaluation:
    request_id: str
    policy_id: str
    policy_revision: int
    role: str
    mode: PrivilegeMode
    outcome: LeastPrivilegeOutcome
    reason: LeastPrivilegeReason
    audit_reference: str | None = None

    access_granted: bool = field(default=False, init=False)
    operationally_authorized: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    approval_provenance_authenticated: bool = field(default=False, init=False)
    role_provenance_authenticated: bool = field(default=False, init=False)
    attribute_provenance_authenticated: bool = field(default=False, init=False)
    human_review_required: bool = field(default=True, init=False)


def _lookup(inventory, key):
    try:
        return inventory.get(key)
    except (KeyError, ValueError):
        return None


def _category(identity):
    if identity is None:
        return None

    return identity.identity.category.name


def _lifecycle(identity):
    if identity is None:
        return None

    return identity.identity.lifecycle.name


def _category_permits_mode(identity, mode):
    category = _category(identity)

    ordinary = {
        "HUMAN",
        "SERVICE",
        "WORKLOAD",
        "MACHINE",
        "DEVICE",
        "MACHINE_DEVICE",
        "MACHINE_OR_DEVICE",
    }

    privileged = {
        "PRIVILEGED",
        "PRIVILEGED_IDENTITY",
    }

    emergency = {
        "EMERGENCY",
        "EMERGENCY_ACCESS",
        "EMERGENCY_IDENTITY",
    }

    if category in ordinary:
        return True

    if category in privileged:
        return mode in (
            PrivilegeMode.PRIVILEGED,
            PrivilegeMode.EMERGENCY,
        )

    if category in emergency:
        return mode is PrivilegeMode.EMERGENCY

    return False


def evaluate_least_privilege(
    request,
    inventory,
    policy,
    combined_policy,
    base_policy,
):
    """Evaluate restrictive reference policy; never grant live access."""

    if type(request) is not LeastPrivilegeRequest:
        raise ValueError("Invalid least-privilege request")

    if type(policy) is not LeastPrivilegePolicy:
        raise ValueError("Invalid least-privilege policy")

    if type(combined_policy) is not CombinedPolicy:
        raise ValueError("Invalid combined policy")

    access = request.combined.authorization
    R = LeastPrivilegeReason

    def denied(reason):
        return LeastPrivilegeEvaluation(
            access.request_id,
            policy.policy_id,
            policy.revision,
            request.role,
            request.mode,
            LeastPrivilegeOutcome.DENIED,
            reason,
        )

    if request.policy_id != policy.policy_id:
        return denied(R.POLICY_MISMATCH)

    if request.expected_policy_revision != policy.revision:
        return denied(R.POLICY_REVISION_MISMATCH)

    if (
        request.combined.policy_id != policy.combined_policy_id
        or request.combined.expected_policy_revision
        != policy.combined_policy_revision
    ):
        return denied(R.COMBINED_POLICY_MISMATCH)

    upstream = evaluate_combined(
        request.combined,
        inventory,
        combined_policy,
        base_policy,
    )

    if upstream.outcome is not CombinedOutcome.REFERENCE_PERMIT:
        return denied(R.UPSTREAM_DENIED)

    if (
        upstream.access_granted is not False
        or upstream.operationally_authorized is not False
        or upstream.operational_execution_authorized is not False
        or upstream.role_provenance_authenticated is not False
        or upstream.attribute_provenance_authenticated is not False
        or upstream.human_review_required is not True
    ):
        return denied(R.UPSTREAM_RESTRICTION_MISMATCH)

    assignments = combined_policy.assignments
    permissions = combined_policy.permissions

    def assigned(role):
        return RoleAssignment(access.subject, role) in assignments

    if not assigned(request.role):
        return denied(R.ROLE_NOT_ASSIGNED)

    for conflict in policy.conflicts:
        if (
            assigned(conflict.first_role)
            and assigned(conflict.second_role)
        ):
            return denied(R.CONFLICTING_DUTIES)

    # A permit obtained through another assigned role is insufficient.
    role_permission = any(
        permission.role_id == request.role
        and permission.resource_reference
        == access.resource_reference
        and permission.action_reference == access.action_reference
        and permission.effect.name == "PERMIT"
        for permission in permissions
    )

    if not role_permission:
        return denied(R.ROLE_PERMISSION_MISSING)

    selected = next(
        (
            scope for scope in policy.scopes
            if scope.role == request.role
            and scope.resource == access.resource_reference
            and scope.action == access.action_reference
        ),
        None,
    )

    if selected is None:
        return denied(R.PRIVILEGE_SCOPE_MISSING)

    if selected.mode is not request.mode:
        return denied(R.PRIVILEGE_MODE_MISMATCH)

    identity = _lookup(inventory, access.subject)

    if not _category_permits_mode(identity, request.mode):
        return denied(R.IDENTITY_CATEGORY_RESTRICTED)

    approval = request.approval

    if request.mode is PrivilegeMode.STANDARD:
        if approval is not None:
            return denied(R.APPROVAL_UNEXPECTED)

    else:
        if approval is None:
            return denied(R.APPROVAL_REQUIRED)

        if (
            approval.request_id != access.request_id
            or approval.subject != access.subject
            or approval.policy_id != policy.policy_id
            or approval.policy_revision != policy.revision
            or approval.inventory_revision != inventory.revision
            or approval.scope != selected
        ):
            return denied(R.APPROVAL_BINDING_MISMATCH)

        if not (
            approval.issued_at
            <= access.evaluated_at
            < approval.expires_at
        ):
            return denied(R.APPROVAL_NOT_CURRENT)

        if approval.reviewer == access.subject:
            return denied(R.REVIEWER_NOT_INDEPENDENT)

        reviewer = _lookup(inventory, approval.reviewer)

        if (
            _lifecycle(reviewer) != "ACTIVE"
            or _category(reviewer) != "HUMAN"
        ):
            return denied(R.REVIEWER_UNAVAILABLE)

    return LeastPrivilegeEvaluation(
        access.request_id,
        policy.policy_id,
        policy.revision,
        request.role,
        request.mode,
        LeastPrivilegeOutcome.REFERENCE_PERMIT,
        R.REFERENCE_ONLY,
        approval.audit_reference if approval else None,
    )
