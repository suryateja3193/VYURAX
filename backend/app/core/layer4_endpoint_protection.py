"""Default-deny, reference-only endpoint protection policy evaluation."""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from backend.app.models.layer4_endpoint_models import (
    AssetKey, ReferenceBoundary, ProcessState, WorkloadReference,
    _exact, _identifier, _integer, _utc,
)
from backend.app.core.layer4_asset_inventory import _key, _boundary, _inventory
from backend.app.core.layer4_endpoint_telemetry import NormalizedTelemetry
from backend.app.core.layer4_process_monitoring import (
    ProcessObservation, ProcessOutcome, assess_process_references,
)
from backend.app.core.layer4_file_integrity import (
    FileObservation, IntegrityOutcome, IntegrityState, assess_file_integrity_references,
)
from backend.app.core.layer4_workload_isolation import (
    IsolationOutcome, IsolationControl, WorkloadIsolationObservation, IsolationPolicyReference,
    assess_workload_isolation_reference, _workload,
)

MAX_RULES = 256


class ProtectionAction(str, Enum):
    PROCESS_EXECUTION_REFERENCE = 'PROCESS_EXECUTION_REFERENCE'
    FILE_INTEGRITY_REFERENCE = 'FILE_INTEGRITY_REFERENCE'
    WORKLOAD_ISOLATION_REFERENCE = 'WORKLOAD_ISOLATION_REFERENCE'


class RuleEffect(str, Enum):
    REVIEW = 'REVIEW'
    DENY = 'DENY'


class ProtectionOutcome(str, Enum):
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    DENIED_REFERENCE = 'DENIED_REFERENCE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class ProtectionReason(str, Enum):
    REFERENCE_ONLY = 'REFERENCE_ONLY'
    DEFAULT_DENY = 'DEFAULT_DENY'
    EXPLICIT_DENY = 'EXPLICIT_DENY'
    CONDITION_NOT_MET = 'CONDITION_NOT_MET'
    EVIDENCE_UNKNOWN = 'EVIDENCE_UNKNOWN'
    EVIDENCE_UNAVAILABLE = 'EVIDENCE_UNAVAILABLE'
    EVIDENCE_REJECTED = 'EVIDENCE_REJECTED'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    POLICY_BINDING_MISMATCH = 'POLICY_BINDING_MISMATCH'
    SCOPE_MISMATCH = 'SCOPE_MISMATCH'
    POLICY_TIME_CONFLICT = 'POLICY_TIME_CONFLICT'
    CONTEXT_MISMATCH = 'CONTEXT_MISMATCH'


@dataclass(frozen=True, slots=True)
class ProtectionRule(ReferenceBoundary):
    rule_id: str
    action: ProtectionAction
    target_reference: str
    effect: RuleEffect

    def __post_init__(self):
        _identifier(self.rule_id)
        _exact(self.action, ProtectionAction)
        _identifier(self.target_reference)
        _exact(self.effect, RuleEffect)


@dataclass(frozen=True, slots=True)
class EndpointProtectionPolicy(ReferenceBoundary):
    policy_id: str
    policy_revision: int
    asset: AssetKey
    asset_revision: int
    effective_at: datetime
    rules: tuple[ProtectionRule, ...] = ()
    workload: WorkloadReference | None = None

    def __post_init__(self):
        _identifier(self.policy_id)
        _integer(self.policy_revision)
        object.__setattr__(self, 'asset', _key(self.asset))
        _integer(self.asset_revision)
        object.__setattr__(self, 'effective_at', _utc(self.effective_at))
        if type(self.rules) is not tuple or len(self.rules) > MAX_RULES:
            raise ValueError('Invalid rule inventory')
        copies = []
        for rule in self.rules:
            _exact(rule, ProtectionRule)
            _boundary(rule)
            copies.append(ProtectionRule(rule.rule_id, rule.action, rule.target_reference, rule.effect))
        if len({rule.rule_id for rule in copies}) != len(copies):
            raise ValueError('Duplicate rule identity')
        if self.workload is not None:
            work = _workload(self.workload)
            if (work.asset, work.asset_revision) != (self.asset, self.asset_revision):
                raise ValueError('Workload policy scope mismatch')
            if any(rule.action is not ProtectionAction.WORKLOAD_ISOLATION_REFERENCE
                   or rule.target_reference != work.workload_id for rule in copies):
                raise ValueError('Invalid workload policy rule scope')
            object.__setattr__(self, 'workload', work)
        elif any(rule.action is ProtectionAction.WORKLOAD_ISOLATION_REFERENCE for rule in copies):
            raise ValueError('Workload policy binding required')
        object.__setattr__(self, 'rules', tuple(sorted(copies, key=lambda item: item.rule_id)))


@dataclass(frozen=True, slots=True)
class ProtectionRequest(ReferenceBoundary):
    policy_id: str
    policy_revision: int
    asset: AssetKey
    asset_revision: int
    inventory_revision: int
    action: ProtectionAction
    target_reference: str
    workload: WorkloadReference | None = None

    def __post_init__(self):
        _identifier(self.policy_id)
        _integer(self.policy_revision)
        object.__setattr__(self, 'asset', _key(self.asset))
        _integer(self.asset_revision)
        _integer(self.inventory_revision)
        _exact(self.action, ProtectionAction)
        _identifier(self.target_reference)
        if self.action is ProtectionAction.WORKLOAD_ISOLATION_REFERENCE:
            work = _workload(self.workload)
            if (work.asset, work.asset_revision, work.workload_id) != (
                    self.asset, self.asset_revision, self.target_reference):
                raise ValueError('Request workload scope mismatch')
            object.__setattr__(self, 'workload', work)
        elif self.workload is not None:
            raise ValueError('Unexpected workload scope')


def _work_scope(work):
    if work is None:
        return None
    return (work.asset, work.asset_revision, work.workload_id,
            work.deployment_instance, work.configuration_revision)


@dataclass(frozen=True, slots=True)
class EndpointProtectionAssessment(ReferenceBoundary):
    outcome: ProtectionOutcome
    reason: ProtectionReason
    inventory_revision: int
    evaluated_at: datetime
    matched_rule_ids: tuple[str, ...] = ()
    access_granted: bool = field(default=False, init=False)
    policy_provenance_authenticated: bool = field(default=False, init=False)
    policy_evidence_binding_authenticated: bool = field(default=False, init=False)
    endpoint_policy_enforced: bool = field(default=False, init=False)
    process_termination_authorized: bool = field(default=False, init=False)
    filesystem_mutation_authorized: bool = field(default=False, init=False)
    workload_isolation_authorized: bool = field(default=False, init=False)
    host_quarantine_authorized: bool = field(default=False, init=False)

    def __post_init__(self):
        _exact(self.outcome, ProtectionOutcome)
        _exact(self.reason, ProtectionReason)
        _integer(self.inventory_revision)
        object.__setattr__(self, 'evaluated_at', _utc(self.evaluated_at))
        if type(self.matched_rule_ids) is not tuple or len(self.matched_rule_ids) > MAX_RULES:
            raise ValueError('Invalid matched rules')
        for name in self.matched_rule_ids:
            _identifier(name)
        if len(set(self.matched_rule_ids)) != len(self.matched_rule_ids):
            raise ValueError('Duplicate matched rule')
        O, R = ProtectionOutcome, ProtectionReason
        allowed = {
            O.REVIEWABLE_REFERENCE: (R.REFERENCE_ONLY,),
            O.DENIED_REFERENCE: (R.DEFAULT_DENY, R.EXPLICIT_DENY, R.CONDITION_NOT_MET),
            O.UNKNOWN: (R.EVIDENCE_UNKNOWN,),
            O.UNAVAILABLE: (R.EVIDENCE_UNAVAILABLE,),
            O.REJECTED: (R.EVIDENCE_REJECTED, R.INVALID_REFERENCE, R.POLICY_BINDING_MISMATCH,
                         R.SCOPE_MISMATCH, R.POLICY_TIME_CONFLICT, R.CONTEXT_MISMATCH),
        }
        if self.reason not in allowed[self.outcome]:
            raise ValueError('Inconsistent policy outcome')
        if self.reason in (R.REFERENCE_ONLY, R.EXPLICIT_DENY, R.CONDITION_NOT_MET) and not self.matched_rule_ids:
            raise ValueError('Matching rule required')
        if self.reason is R.DEFAULT_DENY and self.matched_rule_ids:
            raise ValueError('Default deny cannot have matching rules')
        object.__setattr__(self, 'matched_rule_ids', tuple(sorted(self.matched_rule_ids)))


def assess_endpoint_protection_reference(policy, request, entry, telemetry, inventory, evaluated_at,
                                         *, file_baselines=(), isolation_policy=None):
    """Re-evaluate one scoped observation; an advisory review is never a permit."""
    now = _utc(evaluated_at)
    snapshot = _inventory(inventory)
    O, R = ProtectionOutcome, ProtectionReason
    matched = ()

    def result(outcome, reason):
        return EndpointProtectionAssessment(outcome, reason, snapshot.revision, now, matched)

    try:
        _exact(policy, EndpointProtectionPolicy)
        _boundary(policy)
        policy = EndpointProtectionPolicy(policy.policy_id, policy.policy_revision, policy.asset,
                                          policy.asset_revision, policy.effective_at, policy.rules, policy.workload)
        _exact(request, ProtectionRequest)
        _boundary(request)
        request = ProtectionRequest(request.policy_id, request.policy_revision, request.asset,
                                    request.asset_revision, request.inventory_revision, request.action,
                                    request.target_reference, request.workload)
        if (policy.policy_id, policy.policy_revision) != (request.policy_id, request.policy_revision):
            return result(O.REJECTED, R.POLICY_BINDING_MISMATCH)
        if (policy.asset, policy.asset_revision, _work_scope(policy.workload)) != (
                request.asset, request.asset_revision, _work_scope(request.workload)):
            return result(O.REJECTED, R.SCOPE_MISMATCH)
        if policy.effective_at > now:
            return result(O.REJECTED, R.POLICY_TIME_CONFLICT)
        if request.inventory_revision != snapshot.revision:
            return result(O.REJECTED, R.CONTEXT_MISMATCH)
        rules = tuple(rule for rule in policy.rules if rule.action is request.action
                      and rule.target_reference == request.target_reference)
        matched = tuple(rule.rule_id for rule in rules)
        if any(rule.effect is RuleEffect.DENY for rule in rules):
            return result(O.DENIED_REFERENCE, R.EXPLICIT_DENY)
        if not rules:
            return result(O.DENIED_REFERENCE, R.DEFAULT_DENY)

        _exact(telemetry, NormalizedTelemetry)
        _boundary(telemetry)
        if telemetry.inventory_revision != snapshot.revision or _utc(telemetry.evaluated_at) != now:
            return result(O.REJECTED, R.CONTEXT_MISMATCH)
        if type(telemetry.observations) is not tuple or len(telemetry.observations) > 1:
            return result(O.REJECTED, R.EVIDENCE_REJECTED)
        if type(file_baselines) is not tuple:
            return result(O.REJECTED, R.INVALID_REFERENCE)
        if request.action is not ProtectionAction.FILE_INTEGRITY_REFERENCE and file_baselines:
            return result(O.REJECTED, R.INVALID_REFERENCE)
        if request.action is not ProtectionAction.WORKLOAD_ISOLATION_REFERENCE and isolation_policy is not None:
            return result(O.REJECTED, R.INVALID_REFERENCE)
        if entry is not None:
            expected_type = {
                ProtectionAction.PROCESS_EXECUTION_REFERENCE: ProcessObservation,
                ProtectionAction.FILE_INTEGRITY_REFERENCE: FileObservation,
                ProtectionAction.WORKLOAD_ISOLATION_REFERENCE: WorkloadIsolationObservation,
            }[request.action]
            _exact(entry, expected_type)
            _boundary(entry)
            obs = entry.observation
            if (obs.asset, obs.asset_revision) != (request.asset, request.asset_revision):
                return result(O.REJECTED, R.SCOPE_MISMATCH)
            if policy.effective_at > _utc(obs.occurred_at):
                return result(O.REJECTED, R.POLICY_TIME_CONFLICT)

        if request.action is ProtectionAction.PROCESS_EXECUTION_REFERENCE:
            if entry is not None and entry.process.execution_instance != request.target_reference:
                return result(O.REJECTED, R.SCOPE_MISMATCH)
            assessed = assess_process_references(() if entry is None else (entry,), telemetry, snapshot, now)
            _boundary(assessed)
            if assessed.outcome is ProcessOutcome.REFERENCE_VALIDATED:
                if len(assessed.observations) != 1:
                    return result(O.REJECTED, R.EVIDENCE_REJECTED)
                if assessed.unresolved_parents or assessed.observations[0].process.state is ProcessState.UNKNOWN:
                    return result(O.UNKNOWN, R.EVIDENCE_UNKNOWN)
                return result(O.REVIEWABLE_REFERENCE, R.REFERENCE_ONLY) if (
                    assessed.observations[0].process.state is ProcessState.RUNNING
                ) else result(O.DENIED_REFERENCE, R.CONDITION_NOT_MET)
        elif request.action is ProtectionAction.FILE_INTEGRITY_REFERENCE:
            if entry is not None and entry.file.object_reference != request.target_reference:
                return result(O.REJECTED, R.SCOPE_MISMATCH)
            assessed = assess_file_integrity_references(() if entry is None else (entry,), file_baselines,
                                                        telemetry, snapshot, now)
            _boundary(assessed)
            if assessed.outcome is IntegrityOutcome.REFERENCE_COMPARED:
                if len(assessed.comparisons) != 1:
                    return result(O.REJECTED, R.EVIDENCE_REJECTED)
                state = assessed.comparisons[0].state
                if state is IntegrityState.BASELINE_UNKNOWN:
                    return result(O.UNKNOWN, R.EVIDENCE_UNKNOWN)
                return result(O.REVIEWABLE_REFERENCE, R.REFERENCE_ONLY) if state is IntegrityState.MATCH_REPORTED else result(O.DENIED_REFERENCE, R.CONDITION_NOT_MET)
        else:
            _exact(isolation_policy, IsolationPolicyReference)
            _boundary(isolation_policy)
            # The endpoint policy cannot delegate to a narrower isolation policy.
            from_scope = (isolation_policy.asset, isolation_policy.asset_revision,
                          isolation_policy.workload_id, isolation_policy.deployment_instance,
                          isolation_policy.configuration_revision)
            if from_scope != _work_scope(request.workload):
                return result(O.REJECTED, R.SCOPE_MISMATCH)
            # Bind the two policy revisions explicitly; all isolation categories are required.
            if (isolation_policy.policy_id, isolation_policy.policy_revision) != (policy.policy_id, policy.policy_revision):
                return result(O.REJECTED, R.POLICY_BINDING_MISMATCH)
            if set(isolation_policy.required_controls) != set(IsolationControl):
                return result(O.REJECTED, R.EVIDENCE_REJECTED)
            if entry is not None and entry.workload != request.workload:
                return result(O.REJECTED, R.SCOPE_MISMATCH)
            assessed = assess_workload_isolation_reference(isolation_policy, entry, telemetry, snapshot, now)
            _boundary(assessed)
            if assessed.outcome is IsolationOutcome.REVIEWABLE_REFERENCE:
                return result(O.REVIEWABLE_REFERENCE, R.REFERENCE_ONLY)
            if assessed.outcome is IsolationOutcome.DENIED_REFERENCE:
                return result(O.DENIED_REFERENCE, R.CONDITION_NOT_MET)
        _boundary(assessed)
        if assessed.outcome.value == 'UNKNOWN':
            return result(O.UNKNOWN, R.EVIDENCE_UNKNOWN)
        if assessed.outcome.value == 'UNAVAILABLE':
            return result(O.UNAVAILABLE, R.EVIDENCE_UNAVAILABLE)
        return result(O.REJECTED, R.EVIDENCE_REJECTED)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return result(O.REJECTED, R.INVALID_REFERENCE)
