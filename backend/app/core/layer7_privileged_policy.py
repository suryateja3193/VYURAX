"""Advisory default-deny privileged infrastructure policy evaluation."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer7_infrastructure_models import (
    ReferenceBoundary, AccountReference, ManagementBoundary, AdministrativeAction,
    AdministrativeRequest, ContextReference, ContextKind, detached, exact, identifier, revision, utc,
)
from backend.app.core.layer7_account_references import (
    Availability, AccountOutcome, assess_account_reference, fresh,
)


class PolicyEffect(str, Enum):
    ALLOW = 'ALLOW'
    DENY = 'DENY'


class PolicyOutcome(str, Enum):
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    DENIED_REFERENCE = 'DENIED_REFERENCE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


@dataclass(frozen=True, slots=True)
class PrivilegedRule(ReferenceBoundary):
    rule_id: str
    effect: PolicyEffect
    account: AccountReference
    boundary: ManagementBoundary
    action: AdministrativeAction
    purpose_reference: str
    identity: ContextReference
    authorization: ContextReference
    workload: ContextReference
    application: ContextReference

    def __post_init__(self):
        identifier(self.rule_id)
        exact(self.effect, PolicyEffect)
        exact(self.action, AdministrativeAction)
        if self.action is AdministrativeAction.UNKNOWN:
            raise ValueError('Unknown action cannot be a policy rule')
        identifier(self.purpose_reference)
        for name, cls in (('account', AccountReference), ('boundary', ManagementBoundary)):
            object.__setattr__(self, name, detached(getattr(self, name), cls))
        if self.account.scope != self.boundary.scope:
            raise ValueError('Rule scope mismatch')
        for name, kind in (('identity', ContextKind.IDENTITY), ('authorization', ContextKind.AUTHORIZATION),
                           ('workload', ContextKind.WORKLOAD), ('application', ContextKind.APPLICATION)):
            context = detached(getattr(self, name), ContextReference)
            if context.kind is not kind:
                raise ValueError('Rule context mismatch')
            object.__setattr__(self, name, context)

    def matches(self, request):
        return all(getattr(self, key) == getattr(request, key) for key in (
            'account', 'boundary', 'action', 'purpose_reference', 'identity', 'authorization', 'workload', 'application'))


@dataclass(frozen=True, slots=True)
class PrivilegedPolicy(ReferenceBoundary):
    boundary: ManagementBoundary
    policy_id: str
    revision: int
    effective_at: datetime
    rules: tuple[PrivilegedRule, ...] = ()

    def __post_init__(self):
        object.__setattr__(self, 'boundary', detached(self.boundary, ManagementBoundary))
        identifier(self.policy_id)
        revision(self.revision)
        utc(self.effective_at)
        if self.boundary.observed_at > self.effective_at or type(self.rules) is not tuple or len(self.rules) > 256:
            raise ValueError('Invalid policy')
        rules = tuple(detached(r, PrivilegedRule) for r in self.rules)
        if len({r.rule_id for r in rules}) != len(rules) or any(r.boundary != self.boundary for r in rules):
            raise ValueError('Conflicting policy rules')
        if any(max(r.account.observed_at, r.identity.observed_at, r.authorization.observed_at,
                   r.workload.observed_at, r.application.observed_at) > self.effective_at for r in rules):
            raise ValueError('Future policy references')
        object.__setattr__(self, 'rules', tuple(sorted(rules, key=lambda r: r.rule_id)))


@dataclass(frozen=True, slots=True)
class ContextAssessment(ReferenceBoundary):
    request: AdministrativeRequest
    context: ContextReference
    matched_reported: bool
    observed_at: datetime

    def __post_init__(self):
        object.__setattr__(self, 'request', detached(self.request, AdministrativeRequest))
        object.__setattr__(self, 'context', detached(self.context, ContextReference))
        exact(self.matched_reported, bool)
        utc(self.observed_at)
        if self.context != getattr(self.request, self.context.kind.value.lower()) or self.context.observed_at > self.observed_at:
            raise ValueError('Context assessment mismatch')


@dataclass(frozen=True, slots=True)
class PolicyAssessment(ReferenceBoundary):
    outcome: PolicyOutcome
    evaluated_at: datetime

    def __post_init__(self):
        exact(self.outcome, PolicyOutcome)
        utc(self.evaluated_at)


def assess_privileged_policy(request, policy, expected_policy_id, expected_policy_revision,
                             contexts, assets, expected_asset_revision, accounts,
                             expected_account_inventory_revision, identity, evaluated_at,
                             *, availability=Availability.AVAILABLE):
    utc(evaluated_at)
    O = PolicyOutcome
    def result(outcome):
        return PolicyAssessment(outcome, evaluated_at)
    try:
        request = detached(request, AdministrativeRequest)
        exact(availability, Availability)
        identifier(expected_policy_id)
        revision(expected_policy_revision)
        if availability is Availability.UNAVAILABLE:
            return result(O.UNAVAILABLE)
        if availability is Availability.UNKNOWN or policy is None:
            return result(O.UNKNOWN)
        policy = detached(policy, PrivilegedPolicy)
        if (policy.policy_id != expected_policy_id or policy.revision != expected_policy_revision
                or policy.boundary != request.boundary or policy.effective_at > request.observed_at
                or request.observed_at > evaluated_at):
            return result(O.REJECTED)
        if not all(fresh(t, evaluated_at) for t in (request.observed_at, request.boundary.observed_at)):
            return result(O.UNKNOWN)
        account = assess_account_reference(request, assets, expected_asset_revision, accounts,
                                           expected_account_inventory_revision, identity, evaluated_at)
        if account.outcome is not AccountOutcome.REVIEWABLE_REFERENCE:
            return result(O(account.outcome.value))
        matching = tuple(r for r in policy.rules if r.matches(request))
        if any(r.effect is PolicyEffect.DENY for r in matching) or not any(r.effect is PolicyEffect.ALLOW for r in matching):
            return result(O.DENIED_REFERENCE)
        if type(contexts) is not tuple or len(contexts) > 4:
            return result(O.REJECTED)
        reports = tuple(detached(c, ContextAssessment) for c in contexts)
        if len({c.context.kind for c in reports}) != len(reports) or any(c.request != request or c.observed_at > request.observed_at for c in reports):
            return result(O.REJECTED)
        if any(not c.matched_reported for c in reports):
            return result(O.DENIED_REFERENCE)
        if len(reports) != 4 or any(not fresh(c.observed_at, evaluated_at) or not fresh(c.context.observed_at, evaluated_at) for c in reports):
            return result(O.UNKNOWN)
        return result(O.REVIEWABLE_REFERENCE)
    except (ValueError, TypeError, AttributeError):
        return result(O.REJECTED)
