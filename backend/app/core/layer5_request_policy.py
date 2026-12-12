"""Bounded request metadata normalization and advisory API policy evaluation.

No URL parsing, raw traffic retention, credential processing, access grant,
request forwarding or enforcement. All inputs are unauthenticated references.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from backend.app.models.layer5_application_models import (
    ReferenceBoundary, RouteReference, PolicyReference, RequestReference,
    RequestMethod, ContentKind, ValidationState, MAX_CONTENT_BYTES,
    _copy, _exact, _identifier, _integer, _utc,
)
from backend.app.core.layer5_application_inventory import (
    InventoryOutcome, resolve_deployment_reference,
)

MAX_RULES = 256
MAX_REFERENCE_AGE = timedelta(seconds=300)


class RequestOutcome(str, Enum):
    REFERENCE_NORMALIZED = 'REFERENCE_NORMALIZED'
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    DENIED_REFERENCE = 'DENIED_REFERENCE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class RequestReason(str, Enum):
    REFERENCE_ONLY = 'REFERENCE_ONLY'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    SCOPE_MISMATCH = 'SCOPE_MISMATCH'
    TIME_CONFLICT = 'TIME_CONFLICT'
    STALE_REFERENCE = 'STALE_REFERENCE'
    INVENTORY_UNRESOLVED = 'INVENTORY_UNRESOLVED'
    INVENTORY_CONFLICT = 'INVENTORY_CONFLICT'
    POLICY_MISSING = 'POLICY_MISSING'
    EXPLICIT_DENY = 'EXPLICIT_DENY'
    DEFAULT_DENY = 'DEFAULT_DENY'
    VALIDATION_FAILED = 'VALIDATION_FAILED'
    CONTENT_CONDITION_FAILED = 'CONTENT_CONDITION_FAILED'
    IDENTITY_DENIED = 'IDENTITY_DENIED'
    EVIDENCE_UNKNOWN = 'EVIDENCE_UNKNOWN'
    EVIDENCE_UNAVAILABLE = 'EVIDENCE_UNAVAILABLE'


class RuleEffect(str, Enum):
    REVIEW = 'REVIEW'
    DENY = 'DENY'


class IdentityState(str, Enum):
    REPORTED_SATISFIED = 'REPORTED_SATISFIED'
    REPORTED_DENIED = 'REPORTED_DENIED'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'


O, R = RequestOutcome, RequestReason


@dataclass(frozen=True, slots=True)
class NormalizedRequest(ReferenceBoundary):
    outcome: RequestOutcome
    reason: RequestReason
    inventory_revision: int
    evaluated_at: datetime
    request: RequestReference | None = None

    def __post_init__(self):
        _exact(self.outcome, RequestOutcome)
        _exact(self.reason, RequestReason)
        _integer(self.inventory_revision)
        object.__setattr__(self, 'evaluated_at', _utc(self.evaluated_at))
        allowed = {
            O.REFERENCE_NORMALIZED: (R.REFERENCE_ONLY,),
            O.UNKNOWN: (R.INVENTORY_UNRESOLVED,),
            O.UNAVAILABLE: (R.EVIDENCE_UNAVAILABLE,),
            O.REJECTED: (R.INVALID_REFERENCE, R.SCOPE_MISMATCH, R.TIME_CONFLICT,
                         R.STALE_REFERENCE, R.INVENTORY_CONFLICT),
        }
        if self.reason not in allowed.get(self.outcome, ()):
            raise ValueError('Inconsistent normalization result')
        if self.outcome is O.REFERENCE_NORMALIZED:
            req = _copy(self.request, RequestReference)
            if req.observed_at > self.evaluated_at or self.evaluated_at-req.occurred_at >= MAX_REFERENCE_AGE or self.evaluated_at-req.route.observed_at >= MAX_REFERENCE_AGE:
                raise ValueError('Invalid normalized request time')
            object.__setattr__(self, 'request', req)
        elif self.request is not None:
            raise ValueError('Unresolved request cannot carry metadata')


@dataclass(frozen=True, slots=True)
class RequestRule(ReferenceBoundary):
    rule_id: str
    route: RouteReference
    effect: RuleEffect
    allowed_content: tuple[ContentKind, ...] = ()
    max_content_bytes: int | None = None

    def __post_init__(self):
        _identifier(self.rule_id)
        object.__setattr__(self, 'route', _copy(self.route, RouteReference))
        _exact(self.effect, RuleEffect)
        if type(self.allowed_content) is not tuple or len(self.allowed_content) > len(ContentKind):
            raise ValueError('Invalid content collection')
        for kind in self.allowed_content:
            _exact(kind, ContentKind)
            if kind is ContentKind.UNKNOWN:
                raise ValueError('Unknown content cannot be permitted')
        if len(set(self.allowed_content)) != len(self.allowed_content):
            raise ValueError('Duplicate content condition')
        if self.effect is RuleEffect.REVIEW:
            if not self.allowed_content:
                raise ValueError('Review requires explicit content conditions')
            _integer(self.max_content_bytes, MAX_CONTENT_BYTES, minimum=0)
        elif self.allowed_content or self.max_content_bytes is not None:
            raise ValueError('Denial cannot carry review conditions')
        object.__setattr__(self, 'allowed_content', tuple(sorted(self.allowed_content, key=lambda x: x.value)))


def _route_key(route):
    return route.scope, route.service_id, route.route_id, route.method, route.route_revision


@dataclass(frozen=True, slots=True)
class ApplicationRequestPolicy(ReferenceBoundary):
    reference: PolicyReference
    rules: tuple[RequestRule, ...] = ()

    def __post_init__(self):
        ref = _copy(self.reference, PolicyReference)
        if type(self.rules) is not tuple or len(self.rules) > MAX_RULES:
            raise ValueError('Invalid policy rule capacity')
        rules = tuple(_copy(x, RequestRule) for x in self.rules)
        if len({x.rule_id for x in rules}) != len(rules):
            raise ValueError('Duplicate rule identity')
        if any(x.route.scope != ref.scope or x.route.observed_at > ref.effective_at for x in rules):
            raise ValueError('Rule scope or effective time conflict')
        # Conflicting revisions of the same logical route in one policy are ambiguous.
        versions = {}
        for rule in rules:
            key = _route_key(rule.route)[:-1]
            if key in versions and versions[key] != rule.route.route_revision:
                raise ValueError('Conflicting route revisions')
            versions[key] = rule.route.route_revision
        object.__setattr__(self, 'reference', ref)
        object.__setattr__(self, 'rules', tuple(sorted(rules, key=lambda x: x.rule_id)))


@dataclass(frozen=True, slots=True)
class RequestIdentityContext(ReferenceBoundary):
    request: RequestReference
    identity: IdentityState
    authorization: IdentityState
    observed_at: datetime

    def __post_init__(self):
        req = _copy(self.request, RequestReference)
        _exact(self.identity, IdentityState)
        _exact(self.authorization, IdentityState)
        at = _utc(self.observed_at)
        if at < req.occurred_at:
            raise ValueError('Identity context precedes request')
        object.__setattr__(self, 'request', req)
        object.__setattr__(self, 'observed_at', at)


@dataclass(frozen=True, slots=True)
class ApplicationPolicyAssessment(ReferenceBoundary):
    outcome: RequestOutcome
    reason: RequestReason
    inventory_revision: int
    evaluated_at: datetime
    matched_rule_ids: tuple[str, ...] = ()

    def __post_init__(self):
        _exact(self.outcome, RequestOutcome)
        _exact(self.reason, RequestReason)
        _integer(self.inventory_revision)
        object.__setattr__(self, 'evaluated_at', _utc(self.evaluated_at))
        allowed = {
            O.REVIEWABLE_REFERENCE: (R.REFERENCE_ONLY,),
            O.DENIED_REFERENCE: (R.EXPLICIT_DENY, R.DEFAULT_DENY, R.VALIDATION_FAILED,
                                 R.CONTENT_CONDITION_FAILED, R.IDENTITY_DENIED),
            O.UNKNOWN: (R.POLICY_MISSING, R.EVIDENCE_UNKNOWN, R.INVENTORY_UNRESOLVED),
            O.UNAVAILABLE: (R.EVIDENCE_UNAVAILABLE,),
            O.REJECTED: (R.INVALID_REFERENCE, R.SCOPE_MISMATCH, R.TIME_CONFLICT,
                         R.STALE_REFERENCE, R.INVENTORY_CONFLICT),
        }
        if self.reason not in allowed.get(self.outcome, ()):
            raise ValueError('Inconsistent policy assessment')
        ids = self.matched_rule_ids
        if type(ids) is not tuple or len(ids) > MAX_RULES:
            raise ValueError('Invalid rule identities')
        for ident in ids:
            _identifier(ident)
        if len(set(ids)) != len(ids) or (self.outcome is O.REJECTED and ids):
            raise ValueError('Invalid matched rule identities')
        if self.reason in (R.REFERENCE_ONLY, R.EXPLICIT_DENY, R.VALIDATION_FAILED, R.CONTENT_CONDITION_FAILED, R.IDENTITY_DENIED) and not ids:
            raise ValueError('Missing matched rule identities')
        if self.reason in (R.DEFAULT_DENY, R.POLICY_MISSING, R.INVENTORY_UNRESOLVED) and ids:
            raise ValueError('Unexpected matched rule identities')
        object.__setattr__(self, 'matched_rule_ids', tuple(sorted(ids)))


def _binding(route, policy):
    scope = route.scope
    return dict(issuer_reference=scope.application.issuer_reference,
                application_id=scope.application.application_id,
                application_revision=scope.application_revision,
                deployment_id=scope.deployment_id, deployment_revision=scope.deployment_revision,
                service_id=route.service_id, route_id=route.route_id,
                method=route.method.value, route_revision=route.route_revision,
                policy_id=policy.policy_id, policy_revision=policy.policy_revision)


def normalize_application_request(record, route, policy, inventory, expected_inventory_revision, evaluated_at):
    """Accept only an exact bounded metadata record and explicit route/policy bindings."""
    _integer(expected_inventory_revision)
    now = _utc(evaluated_at)
    def result(outcome, reason, request=None):
        return NormalizedRequest(outcome, reason, expected_inventory_revision, now, request)
    try:
        route = _copy(route, RouteReference)
        policy = _copy(policy, PolicyReference)
        if route.scope != policy.scope:
            return result(O.REJECTED, R.SCOPE_MISMATCH)
        binding = _binding(route, policy)
        keys = set(binding) | {'request_id', 'content_kind', 'reported_content_bytes', 'validation', 'occurred_at', 'observed_at'}
        if type(record) is not dict or len(record) != len(keys) or any(type(k) is not str for k in record) or set(record) != keys:
            return result(O.REJECTED, R.INVALID_REFERENCE)
        for key, value in binding.items():
            if type(record[key]) is not type(value):
                return result(O.REJECTED, R.INVALID_REFERENCE)
            if record[key] != value:
                return result(O.REJECTED, R.SCOPE_MISMATCH)
        if type(record['content_kind']) is not str or type(record['validation']) is not str:
            return result(O.REJECTED, R.INVALID_REFERENCE)
        req = RequestReference(route, policy, record['request_id'], ContentKind(record['content_kind']),
                               record['reported_content_bytes'], ValidationState(record['validation']),
                               record['occurred_at'], record['observed_at'])
        if req.observed_at > now:
            return result(O.REJECTED, R.TIME_CONFLICT)
        if now-req.occurred_at >= MAX_REFERENCE_AGE or now-route.observed_at >= MAX_REFERENCE_AGE:
            return result(O.REJECTED, R.STALE_REFERENCE)
        if inventory is None:
            return result(O.UNAVAILABLE, R.EVIDENCE_UNAVAILABLE)
        resolved = resolve_deployment_reference(inventory, route.scope, expected_inventory_revision, now)
        if resolved.outcome in (InventoryOutcome.UNKNOWN_APPLICATION, InventoryOutcome.UNKNOWN_DEPLOYMENT, InventoryOutcome.LIFECYCLE_UNKNOWN, InventoryOutcome.NOT_ACTIVE):
            return result(O.UNKNOWN, R.INVENTORY_UNRESOLVED)
        if resolved.outcome is InventoryOutcome.STALE_REFERENCE:
            return result(O.REJECTED, R.STALE_REFERENCE)
        if resolved.outcome is InventoryOutcome.FUTURE_REFERENCE:
            return result(O.REJECTED, R.TIME_CONFLICT)
        if resolved.outcome is not InventoryOutcome.REFERENCE_FOUND:
            return result(O.REJECTED, R.INVENTORY_CONFLICT)
        if route.observed_at < resolved.deployment.observed_at or policy.effective_at < resolved.deployment.observed_at:
            return result(O.REJECTED, R.TIME_CONFLICT)
        return result(O.REFERENCE_NORMALIZED, R.REFERENCE_ONLY, req)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return result(O.REJECTED, R.INVALID_REFERENCE)


def assess_application_request_policy(record, route, policy_reference, inventory, expected_inventory_revision, evaluated_at, *, policy=None, identity_context=None):
    """Revalidate raw metadata; advisory review is never an access decision."""
    _integer(expected_inventory_revision)
    now = _utc(evaluated_at)
    def result(outcome, reason, ids=()):
        return ApplicationPolicyAssessment(outcome, reason, expected_inventory_revision, now, ids)
    normalized = normalize_application_request(record, route, policy_reference, inventory, expected_inventory_revision, now)
    if normalized.outcome is not O.REFERENCE_NORMALIZED:
        return result(normalized.outcome, normalized.reason)
    req = normalized.request
    try:
        if policy is None:
            return result(O.UNKNOWN, R.POLICY_MISSING)
        policy = _copy(policy, ApplicationRequestPolicy)
        if policy.reference != req.policy:
            return result(O.REJECTED, R.SCOPE_MISMATCH)
        if identity_context is not None:
            identity_context = _copy(identity_context, RequestIdentityContext)
            if identity_context.request != req:
                return result(O.REJECTED, R.SCOPE_MISMATCH)
            if identity_context.observed_at > now:
                return result(O.REJECTED, R.TIME_CONFLICT)
            if now-identity_context.observed_at >= MAX_REFERENCE_AGE:
                return result(O.REJECTED, R.STALE_REFERENCE)
        matched = tuple(x for x in policy.rules if _route_key(x.route) == _route_key(req.route))
        ids = tuple(x.rule_id for x in matched)
        if any(x.effect is RuleEffect.DENY for x in matched):
            return result(O.DENIED_REFERENCE, R.EXPLICIT_DENY, ids)
        if not matched:
            return result(O.DENIED_REFERENCE, R.DEFAULT_DENY)
        if req.validation is ValidationState.REPORTED_INVALID:
            return result(O.DENIED_REFERENCE, R.VALIDATION_FAILED, ids)
        states = () if identity_context is None else (identity_context.identity, identity_context.authorization)
        if IdentityState.REPORTED_DENIED in states:
            return result(O.DENIED_REFERENCE, R.IDENTITY_DENIED, ids)
        if req.content_kind is not ContentKind.UNKNOWN and any(req.content_kind not in x.allowed_content for x in matched):
            return result(O.DENIED_REFERENCE, R.CONTENT_CONDITION_FAILED, ids)
        if req.reported_content_bytes is not None and any(req.reported_content_bytes > x.max_content_bytes for x in matched):
            return result(O.DENIED_REFERENCE, R.CONTENT_CONDITION_FAILED, ids)
        if IdentityState.UNAVAILABLE in states:
            return result(O.UNAVAILABLE, R.EVIDENCE_UNAVAILABLE, ids)
        if (req.validation is ValidationState.UNKNOWN or req.content_kind is ContentKind.UNKNOWN
                or req.reported_content_bytes is None or states != (IdentityState.REPORTED_SATISFIED,)*2):
            return result(O.UNKNOWN, R.EVIDENCE_UNKNOWN, ids)
        return result(O.REVIEWABLE_REFERENCE, R.REFERENCE_ONLY, ids)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return result(O.REJECTED, R.INVALID_REFERENCE)
