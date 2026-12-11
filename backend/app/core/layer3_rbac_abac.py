"""Offline Layer 3 RBAC and ABAC reference evaluation.

The combined evaluator requires reference approval from the
existing authorization engine, RBAC and ABAC.

Reported roles and attributes are not authenticated assertions.
No evaluation grants operational access.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from backend.app.models.layer3_identity_models import (
    _identifier,
    _integer,
    _utc,
)

from backend.app.core.layer3_identity_inventory import (
    IdentityInventory,
    IdentityKey,
)

from backend.app.core.layer3_authorization import (
    AuthorizationEvaluation,
    AuthorizationOutcome,
    AuthorizationPolicy,
    AuthorizationRequest,
    RuleEffect,
    evaluate_authorization,
)


MAX_ROLES = 256
MAX_ASSIGNMENTS = 4096
MAX_ROLE_PERMISSIONS = 2048
MAX_ATTRIBUTE_RULES = 1024
MAX_ATTRIBUTES = 128
MAX_CONDITIONS = 16
MAX_ATTRIBUTE_AGE_SECONDS = 300
MAX_REVISION = 2**63-1


class AttributeDomain(StrEnum):
    SUBJECT = "SUBJECT"
    RESOURCE = "RESOURCE"
    ENVIRONMENT = "ENVIRONMENT"


class AttributeOperator(StrEnum):
    EQUALS = "EQUALS"
    NOT_EQUALS = "NOT_EQUALS"
    AT_LEAST = "AT_LEAST"
    AT_MOST = "AT_MOST"


class CombinedOutcome(StrEnum):
    DENIED = "DENIED"
    REFERENCE_PERMIT = "REFERENCE_PERMIT"


class CombinedReason(StrEnum):
    POLICY_MISMATCH = "POLICY_MISMATCH"
    POLICY_REVISION_MISMATCH = "POLICY_REVISION_MISMATCH"
    BASE_AUTHORIZATION_DENIED = "BASE_AUTHORIZATION_DENIED"
    RBAC_EXPLICIT_DENY = "RBAC_EXPLICIT_DENY"
    RBAC_DEFAULT_DENY = "RBAC_DEFAULT_DENY"
    ATTRIBUTE_CONTEXT_MISSING = "ATTRIBUTE_CONTEXT_MISSING"
    ATTRIBUTE_SUBJECT_MISMATCH = "ATTRIBUTE_SUBJECT_MISMATCH"
    ATTRIBUTE_RESOURCE_MISMATCH = "ATTRIBUTE_RESOURCE_MISMATCH"
    ATTRIBUTE_REVISION_MISMATCH = "ATTRIBUTE_REVISION_MISMATCH"
    ATTRIBUTE_FUTURE = "ATTRIBUTE_FUTURE"
    ATTRIBUTE_EXPIRED = "ATTRIBUTE_EXPIRED"
    ATTRIBUTE_TOO_OLD = "ATTRIBUTE_TOO_OLD"
    ATTRIBUTE_PRECEDES_IDENTITY_UPDATE = (
        "ATTRIBUTE_PRECEDES_IDENTITY_UPDATE"
    )
    ATTRIBUTE_MISSING = "ATTRIBUTE_MISSING"
    ATTRIBUTE_TYPE_MISMATCH = "ATTRIBUTE_TYPE_MISMATCH"
    ABAC_EXPLICIT_DENY = "ABAC_EXPLICIT_DENY"
    ABAC_DEFAULT_DENY = "ABAC_DEFAULT_DENY"
    REFERENCE_PERMIT_ONLY = "REFERENCE_PERMIT_ONLY"


def validate_scalar(value):
    if type(value) is bool:
        return

    if type(value) is int:
        _integer(
            value,
            -(2**63),
            MAX_REVISION,
            "attribute_value",
        )
        return

    if type(value) is str:
        _identifier(value, "attribute_value")
        return

    raise ValueError("Unsupported attribute value type")


def validate_tuple(value, expected_type, maximum, name):
    if (
        type(value) is not tuple
        or len(value) > maximum
        or any(type(item) is not expected_type for item in value)
    ):
        raise ValueError(f"Invalid {name}")


def unique(values, name):
    if len(values) != len(set(values)):
        raise ValueError(f"Duplicate {name}")


@dataclass(frozen=True, slots=True)
class RoleDefinition:
    role_id: str

    def __post_init__(self):
        _identifier(self.role_id, "role_id")


@dataclass(frozen=True, slots=True)
class RoleAssignment:
    subject: IdentityKey
    role_id: str

    def __post_init__(self):
        if type(self.subject) is not IdentityKey:
            raise ValueError("Invalid role subject")

        _identifier(self.role_id, "role_id")


@dataclass(frozen=True, slots=True)
class RolePermission:
    permission_id: str
    role_id: str
    resource_reference: str
    action_reference: str
    effect: RuleEffect

    def __post_init__(self):
        for name in (
            "permission_id",
            "role_id",
            "resource_reference",
            "action_reference",
        ):
            _identifier(getattr(self, name), name)

        if type(self.effect) is not RuleEffect:
            raise ValueError("Invalid permission effect")


@dataclass(frozen=True, slots=True)
class AttributeValue:
    domain: AttributeDomain
    name: str
    value: str | int | bool

    def __post_init__(self):
        if type(self.domain) is not AttributeDomain:
            raise ValueError("Invalid attribute domain")

        _identifier(self.name, "attribute_name")
        validate_scalar(self.value)

    @property
    def key(self):
        return self.domain, self.name


@dataclass(frozen=True, slots=True)
class AttributeCondition:
    domain: AttributeDomain
    name: str
    operator: AttributeOperator
    expected: str | int | bool

    def __post_init__(self):
        if type(self.domain) is not AttributeDomain:
            raise ValueError("Invalid condition domain")

        if type(self.operator) is not AttributeOperator:
            raise ValueError("Invalid attribute operator")

        _identifier(self.name, "attribute_name")
        validate_scalar(self.expected)

        if (
            self.operator in {
                AttributeOperator.AT_LEAST,
                AttributeOperator.AT_MOST,
            }
            and type(self.expected) is not int
        ):
            raise ValueError("Ordered comparison requires an integer")

    @property
    def key(self):
        return self.domain, self.name

    def matches(self, actual):
        validate_scalar(actual)

        if type(actual) is not type(self.expected):
            raise ValueError("Attribute type mismatch")

        if self.operator is AttributeOperator.EQUALS:
            return actual == self.expected

        if self.operator is AttributeOperator.NOT_EQUALS:
            return actual != self.expected

        if self.operator is AttributeOperator.AT_LEAST:
            return actual >= self.expected

        if self.operator is AttributeOperator.AT_MOST:
            return actual <= self.expected

        raise ValueError("Unsupported comparison")


@dataclass(frozen=True, slots=True)
class AttributeRule:
    rule_id: str
    resource_reference: str
    action_reference: str
    effect: RuleEffect
    conditions: tuple[AttributeCondition, ...]

    def __post_init__(self):
        for name in (
            "rule_id",
            "resource_reference",
            "action_reference",
        ):
            _identifier(getattr(self, name), name)

        if type(self.effect) is not RuleEffect:
            raise ValueError("Invalid attribute rule effect")

        validate_tuple(
            self.conditions,
            AttributeCondition,
            MAX_CONDITIONS,
            "attribute conditions",
        )

        if not self.conditions:
            raise ValueError("Unconditional attribute rule prohibited")

        unique(
            tuple(
                (item.key, item.operator)
                for item in self.conditions
            ),
            "attribute condition",
        )


@dataclass(frozen=True, slots=True)
class AttributeContext:
    subject: IdentityKey
    resource_reference: str
    inventory_revision: int
    observed_at: datetime
    expires_at: datetime
    attributes: tuple[AttributeValue, ...]

    def __post_init__(self):
        if type(self.subject) is not IdentityKey:
            raise ValueError("Invalid attribute subject")

        _identifier(self.resource_reference, "resource_reference")

        _integer(
            self.inventory_revision,
            0, MAX_REVISION,
            "inventory_revision",
        )

        _utc(self.observed_at, "observed_at")
        _utc(self.expires_at, "expires_at")

        lifetime = self.expires_at-self.observed_at

        if (
            lifetime <= timedelta(0)
            or lifetime > timedelta(
                seconds=MAX_ATTRIBUTE_AGE_SECONDS
            )
        ):
            raise ValueError("Invalid attribute context lifetime")

        validate_tuple(
            self.attributes,
            AttributeValue,
            MAX_ATTRIBUTES,
            "attribute inventory",
        )

        unique(
            tuple(item.key for item in self.attributes),
            "attribute key",
        )

    @property
    def provenance_authenticated(self):
        return False


@dataclass(frozen=True, slots=True)
class CombinedPolicy:
    policy_id: str
    revision: int
    base_policy_id: str
    base_policy_revision: int
    roles: tuple[RoleDefinition, ...] = ()
    assignments: tuple[RoleAssignment, ...] = ()
    permissions: tuple[RolePermission, ...] = ()
    attribute_rules: tuple[AttributeRule, ...] = ()
    maximum_attribute_age_seconds: int = 60

    def __post_init__(self):
        _identifier(self.policy_id, "policy_id")
        _identifier(self.base_policy_id, "base_policy_id")

        _integer(self.revision, 1, MAX_REVISION, "revision")

        _integer(
            self.base_policy_revision,
            1, MAX_REVISION,
            "base_policy_revision",
        )

        _integer(
            self.maximum_attribute_age_seconds,
            1, MAX_ATTRIBUTE_AGE_SECONDS,
            "maximum_attribute_age_seconds",
        )

        for items, expected_type, maximum, name in (
            (self.roles, RoleDefinition, MAX_ROLES, "roles"),
            (
                self.assignments, RoleAssignment,
                MAX_ASSIGNMENTS, "assignments",
            ),
            (
                self.permissions, RolePermission,
                MAX_ROLE_PERMISSIONS, "permissions",
            ),
            (
                self.attribute_rules, AttributeRule,
                MAX_ATTRIBUTE_RULES, "attribute rules",
            ),
        ):
            validate_tuple(items, expected_type, maximum, name)

        role_ids = tuple(role.role_id for role in self.roles)
        unique(role_ids, "role identifier")

        unique(
            tuple(
                (item.subject, item.role_id)
                for item in self.assignments
            ),
            "role assignment",
        )

        unique(
            tuple(
                item.permission_id
                for item in self.permissions
            ),
            "permission identifier",
        )

        unique(
            tuple(
                item.rule_id for item in self.attribute_rules
            ),
            "attribute rule identifier",
        )

        known_roles = frozenset(role_ids)

        if any(
            item.role_id not in known_roles
            for item in (*self.assignments, *self.permissions)
        ):
            raise ValueError("Unknown role reference")

    @property
    def provenance_authenticated(self):
        return False


@dataclass(frozen=True, slots=True)
class CombinedRequest:
    authorization: AuthorizationRequest
    policy_id: str
    expected_policy_revision: int
    attribute_context: AttributeContext | None = None

    def __post_init__(self):
        if type(self.authorization) is not AuthorizationRequest:
            raise ValueError("Invalid authorization request")

        _identifier(self.policy_id, "policy_id")

        _integer(
            self.expected_policy_revision,
            1, MAX_REVISION,
            "expected_policy_revision",
        )

        if (
            self.attribute_context is not None
            and type(self.attribute_context) is not AttributeContext
        ):
            raise ValueError("Invalid attribute context")


@dataclass(frozen=True, slots=True)
class CombinedEvaluation:
    request_id: str
    subject: IdentityKey
    resource_reference: str
    action_reference: str
    policy_id: str
    policy_revision: int
    inventory_revision: int
    evaluated_at: datetime
    outcome: CombinedOutcome
    reason: CombinedReason
    base_evaluation: AuthorizationEvaluation
    matched_permissions: tuple[str, ...] = ()
    matched_attribute_rules: tuple[str, ...] = ()

    def __post_init__(self):
        for name in (
            "request_id",
            "resource_reference",
            "action_reference",
            "policy_id",
        ):
            _identifier(getattr(self, name), name)

        if type(self.subject) is not IdentityKey:
            raise ValueError("Invalid evaluation subject")

        _integer(
            self.policy_revision,
            1, MAX_REVISION, "policy_revision",
        )

        _integer(
            self.inventory_revision,
            0, MAX_REVISION, "inventory_revision",
        )

        _utc(self.evaluated_at, "evaluated_at")

        if type(self.outcome) is not CombinedOutcome:
            raise ValueError("Invalid combined outcome")

        if type(self.reason) is not CombinedReason:
            raise ValueError("Invalid combined reason")

        if type(self.base_evaluation) is not AuthorizationEvaluation:
            raise ValueError("Invalid base authorization evaluation")

        base = self.base_evaluation

        if (
            base.request_id != self.request_id
            or base.subject != self.subject
            or base.resource_reference != self.resource_reference
            or base.action_reference != self.action_reference
            or base.inventory_revision != self.inventory_revision
            or base.evaluated_at != self.evaluated_at
        ):
            raise ValueError("Base evaluation binding mismatch")

        for references, maximum in (
            (self.matched_permissions, MAX_ROLE_PERMISSIONS),
            (self.matched_attribute_rules, MAX_ATTRIBUTE_RULES),
        ):
            if type(references) is not tuple or len(references) > maximum:
                raise ValueError("Invalid matched references")

            for reference in references:
                _identifier(reference, "matched_reference")

            if references != tuple(sorted(set(references))):
                raise ValueError("Noncanonical matched references")

        permitted = self.outcome is CombinedOutcome.REFERENCE_PERMIT

        if permitted != (
            self.reason is CombinedReason.REFERENCE_PERMIT_ONLY
        ):
            raise ValueError("Outcome and reason mismatch")

        if permitted and (
            base.outcome is not AuthorizationOutcome.REFERENCE_PERMIT
            or not self.matched_permissions
            or not self.matched_attribute_rules
        ):
            raise ValueError("Incomplete reference approval")

        if self.reason is CombinedReason.RBAC_EXPLICIT_DENY:
            if not self.matched_permissions:
                raise ValueError("Missing RBAC deny reference")

        if self.reason is CombinedReason.ABAC_EXPLICIT_DENY:
            if not self.matched_attribute_rules:
                raise ValueError("Missing ABAC deny reference")

    @property
    def access_granted(self):
        return False

    @property
    def operationally_authorized(self):
        return False

    @property
    def operational_execution_authorized(self):
        return False

    @property
    def role_provenance_authenticated(self):
        return False

    @property
    def attribute_provenance_authenticated(self):
        return False

    @property
    def human_review_required(self):
        return True


def evaluate_combined(
    request: CombinedRequest,
    inventory: IdentityInventory,
    policy: CombinedPolicy,
    base_policy: AuthorizationPolicy,
) -> CombinedEvaluation:
    """Combine independently required reference-policy gates."""

    if type(request) is not CombinedRequest:
        raise ValueError("Invalid combined request")

    if type(inventory) is not IdentityInventory:
        raise ValueError("Invalid identity inventory")

    if type(policy) is not CombinedPolicy:
        raise ValueError("Invalid combined policy")

    if type(base_policy) is not AuthorizationPolicy:
        raise ValueError("Invalid base policy")

    access = request.authorization

    base = evaluate_authorization(
        access,
        inventory,
        base_policy,
    )

    def result(reason, permissions=(), attributes=()):
        outcome = (
            CombinedOutcome.REFERENCE_PERMIT
            if reason is CombinedReason.REFERENCE_PERMIT_ONLY
            else CombinedOutcome.DENIED
        )

        return CombinedEvaluation(
            access.request_id,
            access.subject,
            access.resource_reference,
            access.action_reference,
            policy.policy_id,
            policy.revision,
            inventory.revision,
            access.evaluated_at,
            outcome,
            reason,
            base,
            tuple(sorted(permissions)),
            tuple(sorted(attributes)),
        )

    if (
        request.policy_id != policy.policy_id
        or policy.base_policy_id != base_policy.policy_id
    ):
        return result(CombinedReason.POLICY_MISMATCH)

    if (
        request.expected_policy_revision != policy.revision
        or policy.base_policy_revision != base_policy.revision
    ):
        return result(CombinedReason.POLICY_REVISION_MISMATCH)

    if base.outcome is not AuthorizationOutcome.REFERENCE_PERMIT:
        return result(CombinedReason.BASE_AUTHORIZATION_DENIED)

    roles = frozenset(
        assignment.role_id
        for assignment in policy.assignments
        if assignment.subject == access.subject
    )

    permissions = tuple(
        permission for permission in policy.permissions
        if permission.role_id in roles
        and permission.resource_reference == access.resource_reference
        and permission.action_reference == access.action_reference
    )

    denied = tuple(
        item.permission_id for item in permissions
        if item.effect is RuleEffect.DENY
    )

    if denied:
        return result(
            CombinedReason.RBAC_EXPLICIT_DENY,
            permissions=denied,
        )

    permitted = tuple(
        item.permission_id for item in permissions
        if item.effect is RuleEffect.PERMIT
    )

    if not permitted:
        return result(CombinedReason.RBAC_DEFAULT_DENY)

    context = request.attribute_context

    if context is None:
        return result(
            CombinedReason.ATTRIBUTE_CONTEXT_MISSING,
            permissions=permitted,
        )

    if context.subject != access.subject:
        return result(CombinedReason.ATTRIBUTE_SUBJECT_MISMATCH)

    if context.resource_reference != access.resource_reference:
        return result(CombinedReason.ATTRIBUTE_RESOURCE_MISMATCH)

    if context.inventory_revision != inventory.revision:
        return result(CombinedReason.ATTRIBUTE_REVISION_MISMATCH)

    current = access.evaluated_at

    if context.observed_at > current:
        return result(CombinedReason.ATTRIBUTE_FUTURE)

    if current >= context.expires_at:
        return result(CombinedReason.ATTRIBUTE_EXPIRED)

    if current-context.observed_at >= timedelta(
        seconds=policy.maximum_attribute_age_seconds
    ):
        return result(CombinedReason.ATTRIBUTE_TOO_OLD)

    identity = inventory.get(access.subject)

    if context.observed_at < identity.updated_at:
        return result(
            CombinedReason.ATTRIBUTE_PRECEDES_IDENTITY_UPDATE
        )

    values = {
        item.key: item.value
        for item in context.attributes
    }

    candidates = tuple(sorted(
        (
            rule for rule in policy.attribute_rules
            if rule.resource_reference == access.resource_reference
            and rule.action_reference == access.action_reference
        ),
        key=lambda rule: rule.rule_id,
    ))

    # Missing or incompatible data in any applicable rule
    # prevents a reference permit, including uncertain deny rules.
    for rule in candidates:
        for condition in rule.conditions:
            if condition.key not in values:
                return result(CombinedReason.ATTRIBUTE_MISSING)

            if type(values[condition.key]) is not type(
                condition.expected
            ):
                return result(CombinedReason.ATTRIBUTE_TYPE_MISMATCH)

    matches = tuple(
        rule for rule in candidates
        if all(
            condition.matches(values[condition.key])
            for condition in rule.conditions
        )
    )

    denied_attributes = tuple(
        rule.rule_id for rule in matches
        if rule.effect is RuleEffect.DENY
    )

    if denied_attributes:
        return result(
            CombinedReason.ABAC_EXPLICIT_DENY,
            permitted,
            denied_attributes,
        )

    permitted_attributes = tuple(
        rule.rule_id for rule in matches
        if rule.effect is RuleEffect.PERMIT
    )

    if not permitted_attributes:
        return result(
            CombinedReason.ABAC_DEFAULT_DENY,
            permissions=permitted,
        )

    return result(
        CombinedReason.REFERENCE_PERMIT_ONLY,
        permitted,
        permitted_attributes,
    )
