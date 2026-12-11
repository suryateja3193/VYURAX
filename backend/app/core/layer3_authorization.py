"""Offline Layer 3 authorization reference policies.

A reference permit is not authenticated authorization.
No result from this module grants operational access.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from backend.app.models.layer3_identity_models import (
    IdentityLifecycle,
    _identifier,
    _integer,
    _utc,
)

from backend.app.core.layer3_identity_inventory import (
    IdentityInventory,
    IdentityKey,
    IdentityNotFoundError,
)

from backend.app.core.layer3_authentication import (
    AuthenticationEvaluation,
    AuthenticationOutcome,
    AuthenticationReason,
)


MAX_RULES = 1024
MAX_AUTHENTICATION_REFERENCE_AGE = 300
MAX_REVISION = 2**63-1


class RuleEffect(StrEnum):
    DENY = "DENY"
    PERMIT = "PERMIT"


class AuthorizationOutcome(StrEnum):
    DENIED = "DENIED"
    REFERENCE_PERMIT = "REFERENCE_PERMIT"


class AuthorizationReason(StrEnum):
    POLICY_MISMATCH = "POLICY_MISMATCH"
    POLICY_REVISION_MISMATCH = "POLICY_REVISION_MISMATCH"
    INVENTORY_REVISION_MISMATCH = "INVENTORY_REVISION_MISMATCH"
    INVENTORY_TIME_INVALID = "INVENTORY_TIME_INVALID"
    IDENTITY_UNKNOWN = "IDENTITY_UNKNOWN"
    IDENTITY_INACTIVE = "IDENTITY_INACTIVE"
    AUTHENTICATION_MISSING = "AUTHENTICATION_MISSING"
    AUTHENTICATION_DENIED = "AUTHENTICATION_DENIED"
    AUTHENTICATION_SUBJECT_MISMATCH = "AUTHENTICATION_SUBJECT_MISMATCH"
    AUTHENTICATION_POLICY_MISMATCH = "AUTHENTICATION_POLICY_MISMATCH"
    AUTHENTICATION_REVISION_MISMATCH = (
        "AUTHENTICATION_REVISION_MISMATCH"
    )
    AUTHENTICATION_FUTURE = "AUTHENTICATION_FUTURE"
    AUTHENTICATION_STALE = "AUTHENTICATION_STALE"
    AUTHENTICATION_PRECEDES_IDENTITY_UPDATE = (
        "AUTHENTICATION_PRECEDES_IDENTITY_UPDATE"
    )
    EXPLICIT_DENY = "EXPLICIT_DENY"
    DEFAULT_DENY = "DEFAULT_DENY"
    REFERENCE_PERMIT_ONLY = "REFERENCE_PERMIT_ONLY"


@dataclass(frozen=True, slots=True)
class AccessRule:
    rule_id: str
    subject: IdentityKey
    resource_reference: str
    action_reference: str
    effect: RuleEffect

    def __post_init__(self):
        _identifier(self.rule_id, "rule_id")
        _identifier(self.resource_reference, "resource_reference")
        _identifier(self.action_reference, "action_reference")

        if type(self.subject) is not IdentityKey:
            raise ValueError("Invalid rule subject")

        if type(self.effect) is not RuleEffect:
            raise ValueError("Invalid rule effect")


@dataclass(frozen=True, slots=True)
class AuthorizationPolicy:
    policy_id: str
    revision: int
    authentication_policy_id: str
    rules: tuple[AccessRule, ...] = ()
    maximum_authentication_age_seconds: int = 60

    def __post_init__(self):
        _identifier(self.policy_id, "policy_id")
        _identifier(
            self.authentication_policy_id,
            "authentication_policy_id",
        )

        _integer(self.revision, 1, MAX_REVISION, "revision")

        _integer(
            self.maximum_authentication_age_seconds,
            1, MAX_AUTHENTICATION_REFERENCE_AGE,
            "maximum_authentication_age_seconds",
        )

        if (
            type(self.rules) is not tuple
            or len(self.rules) > MAX_RULES
            or any(type(rule) is not AccessRule for rule in self.rules)
        ):
            raise ValueError("Invalid policy rule inventory")

        identifiers = tuple(rule.rule_id for rule in self.rules)

        if len(set(identifiers)) != len(identifiers):
            raise ValueError("Duplicate authorization rule identifier")

    @property
    def operationally_authenticated(self) -> bool:
        return False


@dataclass(frozen=True, slots=True)
class AuthorizationRequest:
    request_id: str
    subject: IdentityKey
    resource_reference: str
    action_reference: str
    policy_id: str
    expected_policy_revision: int
    expected_inventory_revision: int
    evaluated_at: datetime
    authentication: AuthenticationEvaluation | None = None

    def __post_init__(self):
        for name in (
            "request_id",
            "resource_reference",
            "action_reference",
            "policy_id",
        ):
            _identifier(getattr(self, name), name)

        if type(self.subject) is not IdentityKey:
            raise ValueError("Invalid authorization subject")

        _integer(
            self.expected_policy_revision,
            1, MAX_REVISION,
            "expected_policy_revision",
        )

        _integer(
            self.expected_inventory_revision,
            0, MAX_REVISION,
            "expected_inventory_revision",
        )

        _utc(self.evaluated_at, "evaluated_at")

        if (
            self.authentication is not None
            and type(self.authentication) is not AuthenticationEvaluation
        ):
            raise ValueError("Invalid authentication reference")


@dataclass(frozen=True, slots=True)
class AuthorizationEvaluation:
    request_id: str
    subject: IdentityKey
    resource_reference: str
    action_reference: str
    policy_id: str
    policy_revision: int
    inventory_revision: int
    evaluated_at: datetime
    outcome: AuthorizationOutcome
    reason: AuthorizationReason
    matched_rule_ids: tuple[str, ...] = ()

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
            self.policy_revision, 1,
            MAX_REVISION, "policy_revision",
        )

        _integer(
            self.inventory_revision, 0,
            MAX_REVISION, "inventory_revision",
        )

        _utc(self.evaluated_at, "evaluated_at")

        if type(self.outcome) is not AuthorizationOutcome:
            raise ValueError("Invalid authorization outcome")

        if type(self.reason) is not AuthorizationReason:
            raise ValueError("Invalid authorization reason")

        if (
            type(self.matched_rule_ids) is not tuple
            or len(self.matched_rule_ids) > MAX_RULES
        ):
            raise ValueError("Invalid matched rule references")

        for identifier in self.matched_rule_ids:
            _identifier(identifier, "matched_rule_id")

        if self.matched_rule_ids != tuple(
            sorted(set(self.matched_rule_ids))
        ):
            raise ValueError("Noncanonical matched rule identifiers")

        permitted = (
            self.outcome is AuthorizationOutcome.REFERENCE_PERMIT
        )

        if permitted != (
            self.reason is AuthorizationReason.REFERENCE_PERMIT_ONLY
        ):
            raise ValueError("Authorization outcome mismatch")

        requires_matches = self.reason in {
            AuthorizationReason.EXPLICIT_DENY,
            AuthorizationReason.REFERENCE_PERMIT_ONLY,
        }

        if requires_matches != bool(self.matched_rule_ids):
            raise ValueError("Matched rule evidence mismatch")

    @property
    def operationally_authorized(self) -> bool:
        return False

    @property
    def operational_execution_authorized(self) -> bool:
        return False

    @property
    def authentication_provenance_verified(self) -> bool:
        return False

    @property
    def policy_provenance_verified(self) -> bool:
        return False

    @property
    def access_granted(self) -> bool:
        return False

    @property
    def human_review_required(self) -> bool:
        return True


def evaluate_authorization(
    request: AuthorizationRequest,
    inventory: IdentityInventory,
    policy: AuthorizationPolicy,
) -> AuthorizationEvaluation:
    """Evaluate reference policies without granting access."""

    if type(request) is not AuthorizationRequest:
        raise ValueError("Invalid authorization request")

    if type(inventory) is not IdentityInventory:
        raise ValueError("Invalid identity inventory")

    if type(policy) is not AuthorizationPolicy:
        raise ValueError("Invalid authorization policy")

    def result(reason, matched=()):
        outcome = (
            AuthorizationOutcome.REFERENCE_PERMIT
            if reason is AuthorizationReason.REFERENCE_PERMIT_ONLY
            else AuthorizationOutcome.DENIED
        )

        return AuthorizationEvaluation(
            request.request_id,
            request.subject,
            request.resource_reference,
            request.action_reference,
            policy.policy_id,
            policy.revision,
            inventory.revision,
            request.evaluated_at,
            outcome,
            reason,
            tuple(sorted(matched)),
        )

    if request.policy_id != policy.policy_id:
        return result(AuthorizationReason.POLICY_MISMATCH)

    if request.expected_policy_revision != policy.revision:
        return result(
            AuthorizationReason.POLICY_REVISION_MISMATCH
        )

    if request.expected_inventory_revision != inventory.revision:
        return result(
            AuthorizationReason.INVENTORY_REVISION_MISMATCH
        )

    if (
        inventory.last_event is not None
        and request.evaluated_at < inventory.last_event.occurred_at
    ):
        return result(AuthorizationReason.INVENTORY_TIME_INVALID)

    try:
        entry = inventory.get(request.subject)

    except IdentityNotFoundError:
        return result(AuthorizationReason.IDENTITY_UNKNOWN)

    if entry.identity.lifecycle is not IdentityLifecycle.ACTIVE:
        return result(AuthorizationReason.IDENTITY_INACTIVE)

    authentication = request.authentication

    if authentication is None:
        return result(AuthorizationReason.AUTHENTICATION_MISSING)

    if authentication.subject != request.subject:
        return result(
            AuthorizationReason.AUTHENTICATION_SUBJECT_MISMATCH
        )

    if authentication.policy_id != policy.authentication_policy_id:
        return result(
            AuthorizationReason.AUTHENTICATION_POLICY_MISMATCH
        )

    if authentication.inventory_revision != inventory.revision:
        return result(
            AuthorizationReason.AUTHENTICATION_REVISION_MISMATCH
        )

    if authentication.evaluated_at > request.evaluated_at:
        return result(AuthorizationReason.AUTHENTICATION_FUTURE)

    if (
        request.evaluated_at-authentication.evaluated_at
        >= timedelta(
            seconds=policy.maximum_authentication_age_seconds
        )
    ):
        return result(AuthorizationReason.AUTHENTICATION_STALE)

    if authentication.evaluated_at < entry.updated_at:
        return result(
            AuthorizationReason.AUTHENTICATION_PRECEDES_IDENTITY_UPDATE
        )

    if (
        authentication.outcome
            is not AuthenticationOutcome.REFERENCE_CONSISTENT
        or authentication.reason
            is not AuthenticationReason.REFERENCE_ONLY
    ):
        return result(AuthorizationReason.AUTHENTICATION_DENIED)

    matching = tuple(
        rule for rule in policy.rules
        if rule.subject == request.subject
        and rule.resource_reference == request.resource_reference
        and rule.action_reference == request.action_reference
    )

    denied = tuple(
        rule.rule_id for rule in matching
        if rule.effect is RuleEffect.DENY
    )

    if denied:
        return result(AuthorizationReason.EXPLICIT_DENY, denied)

    permitted = tuple(
        rule.rule_id for rule in matching
        if rule.effect is RuleEffect.PERMIT
    )

    if permitted:
        return result(
            AuthorizationReason.REFERENCE_PERMIT_ONLY,
            permitted,
        )

    return result(AuthorizationReason.DEFAULT_DENY)
