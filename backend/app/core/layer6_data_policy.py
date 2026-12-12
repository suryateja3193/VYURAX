"""Bounded Layer 6 advisory access and privacy policy references."""
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.models.layer6_data_models import (
    ReferenceBoundary, PolicyReference, AccessReference, RetentionReference,
    ContextReference, ContextKind, DataAction, DataClassification, DestinationCategory,
    DisposalState, MAX_REPORTED_BYTES, _copy, _exact, _identifier, _integer, _set, _utc,
)
from backend.app.core.layer6_data_inventory import (
    DataInventory, InventoryOutcome, _inventory, resolve_data_asset_reference,
    resolve_data_copy_reference,
)

MAX_RULES = 256
MAX_REFERENCE_AGE = timedelta(seconds=300)
_CONTEXTS = tuple(ContextKind)
_COPY_REQUIRED = frozenset((DataAction.TRANSFER, DataAction.EXPORT, DataAction.DELETE))
_DESTINATION_REQUIRED = frozenset((DataAction.TRANSFER, DataAction.EXPORT))


class RuleEffect(str, Enum):
    REVIEW = 'REVIEW'
    DENY = 'DENY'


class ContextState(str, Enum):
    MATCH_REPORTED = 'MATCH_REPORTED'
    DENIED_REPORTED = 'DENIED_REPORTED'
    UNKNOWN = 'UNKNOWN'


class PolicyOutcome(str, Enum):
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    DENIED_REFERENCE = 'DENIED_REFERENCE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class PolicyReason(str, Enum):
    REFERENCE_ONLY = 'REFERENCE_ONLY'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    SOURCE_UNAVAILABLE = 'SOURCE_UNAVAILABLE'
    MISSING_REFERENCE = 'MISSING_REFERENCE'
    SCOPE_MISMATCH = 'SCOPE_MISMATCH'
    INVENTORY_UNRESOLVED = 'INVENTORY_UNRESOLVED'
    STALE_REFERENCE = 'STALE_REFERENCE'
    FUTURE_REFERENCE = 'FUTURE_REFERENCE'
    DESTINATION_UNKNOWN = 'DESTINATION_UNKNOWN'
    EXPLICIT_DENY = 'EXPLICIT_DENY'
    DEFAULT_DENY = 'DEFAULT_DENY'
    CONTEXT_UNKNOWN = 'CONTEXT_UNKNOWN'
    CONTEXT_DENIED = 'CONTEXT_DENIED'
    CONTEXT_MISMATCH = 'CONTEXT_MISMATCH'
    BYTE_LIMIT = 'BYTE_LIMIT'
    BYTE_COUNT_UNKNOWN = 'BYTE_COUNT_UNKNOWN'
    RETENTION_UNKNOWN = 'RETENTION_UNKNOWN'
    RETENTION_RESTRICTED = 'RETENTION_RESTRICTED'


@dataclass(frozen=True, slots=True)
class ContextRequirement:
    kind: ContextKind
    issuer_reference: str
    context_id: str
    context_revision: int

    def __post_init__(self):
        _exact(self.kind, ContextKind)
        _identifier(self.issuer_reference)
        _identifier(self.context_id)
        _integer(self.context_revision)

    def matches(self, context):
        return (self.kind, self.issuer_reference, self.context_id, self.context_revision) == (
            context.kind, context.issuer_reference, context.context_id, context.context_revision)


@dataclass(frozen=True, slots=True)
class ContextAssessment(ReferenceBoundary):
    access: AccessReference
    context: ContextReference
    state: ContextState
    observed_at: datetime

    def __post_init__(self):
        _set(self, 'access', _copy(self.access, AccessReference))
        _set(self, 'context', _copy(self.context, ContextReference))
        _exact(self.state, ContextState)
        _set(self, 'observed_at', _utc(self.observed_at))
        if self.observed_at < max(self.context.observed_at, self.access.policy.effective_at):
            raise ValueError('Context assessment chronology conflict')


def _valid_destination(action, destination):
    return (destination not in (DestinationCategory.UNKNOWN, DestinationCategory.NOT_APPLICABLE)
            if action in _DESTINATION_REQUIRED else destination is DestinationCategory.NOT_APPLICABLE)


@dataclass(frozen=True, slots=True)
class DataPolicyRule(ReferenceBoundary):
    rule_id: str
    effect: RuleEffect
    classification: DataClassification
    action: DataAction
    purpose_reference: str
    destination: DestinationCategory
    contexts: tuple[ContextRequirement, ...] = ()
    maximum_reported_bytes: int | None = None

    def __post_init__(self):
        _identifier(self.rule_id)
        _exact(self.effect, RuleEffect)
        _exact(self.classification, DataClassification)
        _exact(self.action, DataAction)
        _identifier(self.purpose_reference)
        _exact(self.destination, DestinationCategory)
        if self.classification is DataClassification.UNKNOWN or not _valid_destination(self.action, self.destination):
            raise ValueError('Unknown or inconsistent rule scope')
        _exact(self.contexts, tuple)
        if len(self.contexts) > len(_CONTEXTS):
            raise ValueError('Context capacity exceeded')
        values = tuple(_copy(c, ContextRequirement) for c in self.contexts)
        kinds = {c.kind for c in values}
        if self.effect is RuleEffect.REVIEW:
            if len(values) != len(_CONTEXTS) or kinds != set(_CONTEXTS):
                raise ValueError('All four independent context kinds required')
            if self.maximum_reported_bytes is not None:
                _integer(self.maximum_reported_bytes, MAX_REPORTED_BYTES, 0)
        elif values or self.maximum_reported_bytes is not None:
            raise ValueError('Explicit denial cannot be weakened by context or byte conditions')
        _set(self, 'contexts', tuple(sorted(values, key=lambda c: c.kind.value)))


@dataclass(frozen=True, slots=True)
class DataProtectionPolicy(ReferenceBoundary):
    reference: PolicyReference
    retention_obligation_id: str
    retention_obligation_revision: int
    rules: tuple[DataPolicyRule, ...] = ()

    def __post_init__(self):
        _set(self, 'reference', _copy(self.reference, PolicyReference))
        _identifier(self.retention_obligation_id)
        _integer(self.retention_obligation_revision)
        _exact(self.rules, tuple)
        if len(self.rules) > MAX_RULES:
            raise ValueError('Policy rule capacity exceeded')
        rules = tuple(_copy(r, DataPolicyRule) for r in self.rules)
        if len({r.rule_id for r in rules}) != len(rules):
            raise ValueError('Duplicate policy rule identity')
        _set(self, 'rules', tuple(sorted(rules, key=lambda r: r.rule_id)))


_REASON_OUTCOMES = {
    PolicyReason.REFERENCE_ONLY: PolicyOutcome.REVIEWABLE_REFERENCE,
    PolicyReason.INVALID_REFERENCE: PolicyOutcome.REJECTED,
    PolicyReason.SCOPE_MISMATCH: PolicyOutcome.REJECTED,
    PolicyReason.FUTURE_REFERENCE: PolicyOutcome.REJECTED,
    PolicyReason.SOURCE_UNAVAILABLE: PolicyOutcome.UNAVAILABLE,
}
for _reason in (PolicyReason.EXPLICIT_DENY, PolicyReason.DEFAULT_DENY, PolicyReason.CONTEXT_DENIED,
                PolicyReason.CONTEXT_MISMATCH, PolicyReason.BYTE_LIMIT, PolicyReason.RETENTION_RESTRICTED):
    _REASON_OUTCOMES[_reason] = PolicyOutcome.DENIED_REFERENCE


@dataclass(frozen=True, slots=True)
class DataPolicyAssessment(ReferenceBoundary):
    outcome: PolicyOutcome
    reason: PolicyReason
    evaluated_at: datetime
    inventory_revision: int

    def __post_init__(self):
        _exact(self.outcome, PolicyOutcome)
        _exact(self.reason, PolicyReason)
        _set(self, 'evaluated_at', _utc(self.evaluated_at))
        _integer(self.inventory_revision)
        if self.outcome is not _REASON_OUTCOMES.get(self.reason, PolicyOutcome.UNKNOWN):
            raise ValueError('Inconsistent policy assessment')


def evaluate_data_access_reference(access, policy, inventory, expected_inventory_revision, evaluated_at,
                                   *, context_assessments=(), retention=None,
                                   expected_storage_revision=None, available=True):
    """Assess supplied metadata only; never issue access grants or execute actions."""
    evaluated_at = _utc(evaluated_at)
    _integer(expected_inventory_revision)

    def result(reason):
        return DataPolicyAssessment(_REASON_OUTCOMES.get(reason, PolicyOutcome.UNKNOWN), reason,
                                    evaluated_at, expected_inventory_revision)

    def freshness(*timestamps):
        if any(t > evaluated_at for t in timestamps):
            return PolicyReason.FUTURE_REFERENCE
        if any(evaluated_at - t >= MAX_REFERENCE_AGE for t in timestamps):
            return PolicyReason.STALE_REFERENCE
        return None

    try:
        _exact(available, bool)
        if not available:
            return result(PolicyReason.SOURCE_UNAVAILABLE)
        if access is None or policy is None or inventory is None:
            return result(PolicyReason.MISSING_REFERENCE)
        access = _copy(access, AccessReference)
        policy = _copy(policy, DataProtectionPolicy)
        inventory = _inventory(inventory)
        if access.policy != policy.reference:
            return result(PolicyReason.SCOPE_MISMATCH)
        if inventory.observed_at > access.occurred_at:
            return result(PolicyReason.FUTURE_REFERENCE)
        if (reason := freshness(access.occurred_at, access.observed_at, inventory.observed_at)):
            return result(reason)
        ref = access.policy
        resolved = resolve_data_asset_reference(inventory, ref.scope, ref.classification_id,
                                                ref.classification_revision, expected_inventory_revision, evaluated_at)
        if resolved.outcome is not InventoryOutcome.REFERENCE_FOUND:
            return result(PolicyReason.INVENTORY_UNRESOLVED)
        if access.destination is DestinationCategory.UNKNOWN:
            return result(PolicyReason.DESTINATION_UNKNOWN)
        if not _valid_destination(access.action, access.destination):
            return result(PolicyReason.INVALID_REFERENCE)
        matching = tuple(r for r in policy.rules if (r.classification, r.action, r.purpose_reference, r.destination) == (
            resolved.classification.classification, access.action, access.purpose_reference, access.destination))
        if any(r.effect is RuleEffect.DENY for r in matching):
            return result(PolicyReason.EXPLICIT_DENY)
        if not matching:
            return result(PolicyReason.DEFAULT_DENY)
        if access.copy_scope is None:
            if expected_storage_revision is not None:
                return result(PolicyReason.SCOPE_MISMATCH)
            if access.action in _COPY_REQUIRED:
                return result(PolicyReason.MISSING_REFERENCE)
        else:
            if expected_storage_revision is None:
                return result(PolicyReason.MISSING_REFERENCE)
            _integer(expected_storage_revision)
            resolved = resolve_data_copy_reference(inventory, access.copy_scope, ref.classification_id,
                ref.classification_revision, expected_storage_revision, expected_inventory_revision, evaluated_at)
            if resolved.outcome is not InventoryOutcome.REFERENCE_FOUND:
                return result(PolicyReason.INVENTORY_UNRESOLVED)
        _exact(context_assessments, tuple)
        if len(context_assessments) > len(_CONTEXTS):
            return result(PolicyReason.INVALID_REFERENCE)
        assessments = {}
        for value in context_assessments:
            value = _copy(value, ContextAssessment)
            kind = value.context.kind
            if kind in assessments:
                return result(PolicyReason.INVALID_REFERENCE)
            if (value.access != access or value.context != getattr(access, kind.value.lower())):
                return result(PolicyReason.SCOPE_MISMATCH)
            if value.observed_at > access.occurred_at:
                return result(PolicyReason.FUTURE_REFERENCE)
            if (reason := freshness(value.observed_at, value.context.observed_at)):
                return result(reason)
            assessments[kind] = value
        if any(v.state is ContextState.DENIED_REPORTED for v in assessments.values()):
            return result(PolicyReason.CONTEXT_DENIED)
        if set(assessments) != set(_CONTEXTS) or any(v.state is ContextState.UNKNOWN for v in assessments.values()):
            return result(PolicyReason.CONTEXT_UNKNOWN)
        scoped = tuple(r for r in matching if all(c.matches(assessments[c.kind].context) for c in r.contexts))
        if not scoped:
            return result(PolicyReason.CONTEXT_MISMATCH)
        if not any(r.maximum_reported_bytes is None or (access.reported_bytes is not None and
                       access.reported_bytes <= r.maximum_reported_bytes) for r in scoped):
            return result(PolicyReason.BYTE_COUNT_UNKNOWN if access.reported_bytes is None else PolicyReason.BYTE_LIMIT)
        if retention is None:
            return result(PolicyReason.RETENTION_UNKNOWN)
        retention = _copy(retention, RetentionReference)
        if (retention.policy != ref or retention.obligation_id != policy.retention_obligation_id or
                retention.obligation_revision != policy.retention_obligation_revision):
            return result(PolicyReason.SCOPE_MISMATCH)
        if retention.observed_at > access.occurred_at:
            return result(PolicyReason.FUTURE_REFERENCE)
        if (reason := freshness(retention.observed_at)):
            return result(reason)
        if retention.disposal is DisposalState.DISPOSED_REPORTED:
            return result(PolicyReason.RETENTION_RESTRICTED)
        if retention.disposal is DisposalState.UNKNOWN or retention.retain_until is None:
            return result(PolicyReason.RETENTION_UNKNOWN)
        if access.action is DataAction.DELETE and access.occurred_at < retention.retain_until:
            return result(PolicyReason.RETENTION_RESTRICTED)
        return result(PolicyReason.REFERENCE_ONLY)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return result(PolicyReason.INVALID_REFERENCE)
