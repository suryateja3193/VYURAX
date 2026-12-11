"""Advisory endpoint indicators from revalidated offline references only."""
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from backend.app.models.layer4_endpoint_models import (
    ReferenceBoundary, ProcessState, _exact, _integer, _utc, _digest,
)
from backend.app.core.layer4_asset_inventory import _boundary, _inventory
from backend.app.core.layer4_endpoint_events import EventOutcome, process_endpoint_events
from backend.app.core.layer4_endpoint_protection import (
    ProtectionAction, ProtectionOutcome, ProtectionReason, ProtectionRequest,
    EndpointProtectionPolicy, assess_endpoint_protection_reference,
)
from backend.app.core.layer4_process_monitoring import (
    ProcessObservation, ProcessOutcome, assess_process_references,
)
from backend.app.core.layer4_file_integrity import (
    FileObservation, IntegrityOutcome, IntegrityState, assess_file_integrity_references,
)
from backend.app.core.layer4_workload_isolation import (
    WorkloadIsolationObservation, IsolationPolicyReference, IsolationControl,
    IsolationOutcome, assess_workload_isolation_reference,
)


class ThreatStatus(str, Enum):
    INDICATORS_PRESENT = 'INDICATORS_PRESENT'
    NO_RECOGNIZED_INDICATORS = 'NO_RECOGNIZED_INDICATORS'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class ThreatReason(str, Enum):
    REFERENCE_ONLY = 'REFERENCE_ONLY'
    EVENT_UNKNOWN = 'EVENT_UNKNOWN'
    EVENT_UNAVAILABLE = 'EVENT_UNAVAILABLE'
    EVENT_REJECTED = 'EVENT_REJECTED'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    SCOPE_MISMATCH = 'SCOPE_MISMATCH'
    DOMAIN_UNKNOWN = 'DOMAIN_UNKNOWN'
    DOMAIN_REJECTED = 'DOMAIN_REJECTED'
    POLICY_REJECTED = 'POLICY_REJECTED'


class ThreatIndicator(str, Enum):
    PROCESS_STATE_CONDITION_NOT_MET = 'PROCESS_STATE_CONDITION_NOT_MET'
    FILE_DIGEST_DISCREPANCY = 'FILE_DIGEST_DISCREPANCY'
    CONFIGURATION_REVISION_DISCREPANCY = 'CONFIGURATION_REVISION_DISCREPANCY'
    ISOLATION_CONTROL_REPORTED_ABSENT = 'ISOLATION_CONTROL_REPORTED_ABSENT'
    EXPLICIT_POLICY_DENIAL = 'EXPLICIT_POLICY_DENIAL'
    DEFAULT_POLICY_DENIAL = 'DEFAULT_POLICY_DENIAL'


@dataclass(frozen=True, slots=True)
class EndpointThreatAssessment(ReferenceBoundary):
    status: ThreatStatus
    reason: ThreatReason
    inventory_revision: int
    evaluated_at: datetime
    observation_sha256: str | None = None
    indicators: tuple[ThreatIndicator, ...] = ()
    ruleset_version: int = field(default=1, init=False)
    compromise_confirmed: bool = field(default=False, init=False)
    malicious_intent_established: bool = field(default=False, init=False)
    threat_absence_established: bool = field(default=False, init=False)
    evidence_provenance_authenticated: bool = field(default=False, init=False)
    typed_evidence_binding_authenticated: bool = field(default=False, init=False)
    event_delivery_performed: bool = field(default=False, init=False)
    runtime_persistence_performed: bool = field(default=False, init=False)
    remediation_authorized: bool = field(default=False, init=False)

    def __post_init__(self):
        _exact(self.status, ThreatStatus)
        _exact(self.reason, ThreatReason)
        _integer(self.inventory_revision)
        object.__setattr__(self, 'evaluated_at', _utc(self.evaluated_at))
        if type(self.indicators) is not tuple or len(self.indicators) > 2:
            raise ValueError('Invalid indicator inventory')
        if any(type(x) is not ThreatIndicator for x in self.indicators) or len(set(self.indicators)) != len(self.indicators):
            raise ValueError('Invalid indicator identity')
        S, R = ThreatStatus, ThreatReason
        allowed = {
            S.INDICATORS_PRESENT: (R.REFERENCE_ONLY,),
            S.NO_RECOGNIZED_INDICATORS: (R.REFERENCE_ONLY,),
            S.UNKNOWN: (R.EVENT_UNKNOWN, R.DOMAIN_UNKNOWN),
            S.UNAVAILABLE: (R.EVENT_UNAVAILABLE,),
            S.REJECTED: (R.EVENT_REJECTED, R.INVALID_REFERENCE, R.SCOPE_MISMATCH,
                         R.DOMAIN_REJECTED, R.POLICY_REJECTED),
        }
        if self.reason not in allowed[self.status] or bool(self.indicators) != (self.status is S.INDICATORS_PRESENT):
            raise ValueError('Inconsistent classification')
        if self.status in (S.INDICATORS_PRESENT, S.NO_RECOGNIZED_INDICATORS):
            _digest(self.observation_sha256)
        elif self.observation_sha256 is not None:
            raise ValueError('Unaccepted classification contains event reference')


def classify_endpoint_threats(envelopes, telemetry, inventory, evaluated_at, *,
                              policy=None, request=None, entry=None,
                              file_baselines=(), isolation_policy=None):
    """Classify one unique event and its caller-supplied typed reference.

    Reprocess raw evidence and independently validate the domain before evaluating
    policy, including when the policy denies early. No claim is made that the
    typed reference was parsed from the hashed evidence or that a threat exists.
    """
    now = _utc(evaluated_at)
    snapshot = _inventory(inventory)
    S, R, I = ThreatStatus, ThreatReason, ThreatIndicator

    def result(status, reason, fingerprint=None, indicators=()):
        return EndpointThreatAssessment(status, reason, snapshot.revision, now,
                                        fingerprint, tuple(indicators))

    try:
        events = process_endpoint_events(envelopes, telemetry, snapshot, now)
        _boundary(events)
        if events.outcome is EventOutcome.UNKNOWN:
            return result(S.UNKNOWN, R.EVENT_UNKNOWN)
        if events.outcome is EventOutcome.UNAVAILABLE:
            return result(S.UNAVAILABLE, R.EVENT_UNAVAILABLE)
        if events.outcome is not EventOutcome.REFERENCE_ACCEPTED:
            return result(S.REJECTED, R.EVENT_REJECTED)
        # Domain and policy contracts currently evaluate a single observation.
        if len(events.events) != 1 or events.duplicates or len(telemetry.observations) != 1:
            return result(S.REJECTED, R.SCOPE_MISMATCH)
        event = events.events[0]
        _exact(policy, EndpointProtectionPolicy)
        _boundary(policy)
        _exact(request, ProtectionRequest)
        _boundary(request)
        policy = EndpointProtectionPolicy(policy.policy_id, policy.policy_revision, policy.asset,
                                          policy.asset_revision, policy.effective_at, policy.rules, policy.workload)
        request = ProtectionRequest(request.policy_id, request.policy_revision, request.asset,
                                    request.asset_revision, request.inventory_revision, request.action,
                                    request.target_reference, request.workload)
        if (policy.policy_id, policy.policy_revision, policy.asset, policy.asset_revision) != (
                request.policy_id, request.policy_revision, request.asset, request.asset_revision):
            return result(S.REJECTED, R.SCOPE_MISMATCH)
        action = request.action
        expected = {
            ProtectionAction.PROCESS_EXECUTION_REFERENCE: ProcessObservation,
            ProtectionAction.FILE_INTEGRITY_REFERENCE: FileObservation,
            ProtectionAction.WORKLOAD_ISOLATION_REFERENCE: WorkloadIsolationObservation,
        }
        _exact(action, ProtectionAction)
        _exact(entry, expected[action])
        _boundary(entry)
        obs = event.observation
        if (entry.observation != obs or (request.asset, request.asset_revision) != (obs.asset, obs.asset_revision)
                or request.inventory_revision != snapshot.revision or policy.effective_at > obs.occurred_at):
            return result(S.REJECTED, R.SCOPE_MISMATCH)
        if type(file_baselines) is not tuple or (file_baselines and action is not ProtectionAction.FILE_INTEGRITY_REFERENCE):
            return result(S.REJECTED, R.INVALID_REFERENCE)
        if isolation_policy is not None and action is not ProtectionAction.WORKLOAD_ISOLATION_REFERENCE:
            return result(S.REJECTED, R.INVALID_REFERENCE)
        indicators = []
        if action is ProtectionAction.PROCESS_EXECUTION_REFERENCE:
            entry = ProcessObservation(entry.process, entry.observation)
            if entry.process.execution_instance != request.target_reference:
                return result(S.REJECTED, R.SCOPE_MISMATCH)
            domain = assess_process_references((entry,), telemetry, snapshot, now)
            _boundary(domain)
            if domain.outcome is not ProcessOutcome.REFERENCE_VALIDATED:
                return result(S.REJECTED, R.DOMAIN_REJECTED)
            if domain.unresolved_parents or entry.process.state is ProcessState.UNKNOWN:
                return result(S.UNKNOWN, R.DOMAIN_UNKNOWN)
            if entry.process.state is not ProcessState.RUNNING:
                indicators.append(I.PROCESS_STATE_CONDITION_NOT_MET)
        elif action is ProtectionAction.FILE_INTEGRITY_REFERENCE:
            entry = FileObservation(entry.file, entry.observation)
            if entry.file.object_reference != request.target_reference:
                return result(S.REJECTED, R.SCOPE_MISMATCH)
            domain = assess_file_integrity_references((entry,), file_baselines, telemetry, snapshot, now)
            _boundary(domain)
            if domain.outcome is not IntegrityOutcome.REFERENCE_COMPARED:
                return result(S.REJECTED, R.DOMAIN_REJECTED)
            state = domain.comparisons[0].state
            if state is IntegrityState.BASELINE_UNKNOWN:
                return result(S.UNKNOWN, R.DOMAIN_UNKNOWN)
            if state is IntegrityState.DIGEST_MISMATCH:
                indicators.append(I.FILE_DIGEST_DISCREPANCY)
            elif state is IntegrityState.CONFIGURATION_REVISION_MISMATCH:
                indicators.append(I.CONFIGURATION_REVISION_DISCREPANCY)
        else:
            entry = WorkloadIsolationObservation(entry.workload, entry.observation, entry.policy_id,
                                                 entry.policy_revision, entry.controls)
            _exact(isolation_policy, IsolationPolicyReference)
            _boundary(isolation_policy)
            if (entry.workload != request.workload or entry.workload.workload_id != request.target_reference
                    or (isolation_policy.policy_id, isolation_policy.policy_revision) != (policy.policy_id, policy.policy_revision)
                    or set(isolation_policy.required_controls) != set(IsolationControl)):
                return result(S.REJECTED, R.SCOPE_MISMATCH)
            domain = assess_workload_isolation_reference(isolation_policy, entry, telemetry, snapshot, now)
            _boundary(domain)
            if domain.outcome is IsolationOutcome.UNKNOWN:
                return result(S.UNKNOWN, R.DOMAIN_UNKNOWN)
            if domain.outcome is IsolationOutcome.DENIED_REFERENCE:
                indicators.append(I.ISOLATION_CONTROL_REPORTED_ABSENT)
            elif domain.outcome is not IsolationOutcome.REVIEWABLE_REFERENCE:
                return result(S.REJECTED, R.DOMAIN_REJECTED)
        assessed = assess_endpoint_protection_reference(policy, request, entry, telemetry, snapshot, now,
                                                       file_baselines=file_baselines, isolation_policy=isolation_policy)
        _boundary(assessed)
        if assessed.outcome is ProtectionOutcome.UNKNOWN:
            return result(S.UNKNOWN, R.DOMAIN_UNKNOWN)
        if assessed.outcome is ProtectionOutcome.DENIED_REFERENCE:
            if assessed.reason is ProtectionReason.EXPLICIT_DENY:
                indicators.append(I.EXPLICIT_POLICY_DENIAL)
            elif assessed.reason is ProtectionReason.DEFAULT_DENY:
                indicators.append(I.DEFAULT_POLICY_DENIAL)
            elif assessed.reason is not ProtectionReason.CONDITION_NOT_MET or not indicators:
                return result(S.REJECTED, R.POLICY_REJECTED)
        elif assessed.outcome is not ProtectionOutcome.REVIEWABLE_REFERENCE or indicators:
            return result(S.REJECTED, R.POLICY_REJECTED)
        return result(S.INDICATORS_PRESENT if indicators else S.NO_RECOGNIZED_INDICATORS,
                      R.REFERENCE_ONLY, event.observation_sha256, indicators)
    except (TypeError, ValueError, AttributeError, OverflowError):
        return result(S.REJECTED, R.INVALID_REFERENCE)
