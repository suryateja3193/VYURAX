"""Independent critical asset reference assessment; no live detection or authority."""
from dataclasses import dataclass
from enum import Enum
from backend.app.models.layer8_critical_asset_models import ReferenceBoundary, AssetScope, detached, exact, utc
from backend.app.core.layer8_asset_events import normalize_asset_events, EventState, EventKind, Availability
from backend.app.core.layer8_asset_policy import AccessContext, assess_asset_policy, PolicyState
from backend.app.core.layer8_asset_integrity import assess_asset_integrity, IntegrityState
from backend.app.core.layer8_asset_dependencies import assess_asset_dependencies, DependencyState
from backend.app.core.layer8_continuity import assess_continuity, ContinuityState
from backend.app.core.layer8_backup_readiness import assess_backup_readiness, BackupState


class ThreatOutcome(str, Enum):
    ADVISORY_INDICATORS = 'ADVISORY_INDICATORS'
    NO_RECOGNIZED_INDICATORS = 'NO_RECOGNIZED_INDICATORS'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class Indicator(str, Enum):
    POLICY_DENIAL = 'POLICY_DENIAL'
    INTEGRITY_DRIFT = 'INTEGRITY_DRIFT'
    DEPENDENCY_DENIAL = 'DEPENDENCY_DENIAL'
    DEPENDENCY_CYCLE = 'DEPENDENCY_CYCLE'
    OBJECTIVES_EXCEEDED = 'OBJECTIVES_EXCEEDED'
    BACKUP_NOT_READY = 'BACKUP_NOT_READY'


@dataclass(frozen=True, slots=True)
class ThreatAssessment(ReferenceBoundary):
    outcome: ThreatOutcome
    indicators: tuple = ()

    def __post_init__(self):
        exact(self.outcome, ThreatOutcome)
        if (type(self.indicators) is not tuple or len(self.indicators) > len(Indicator)
                or any(type(x) is not Indicator for x in self.indicators)
                or len(set(self.indicators)) != len(self.indicators)
                or bool(self.indicators) != (self.outcome is ThreatOutcome.ADVISORY_INDICATORS)):
            raise ValueError('Invalid indicator references')


def classify_asset_threat(inventory, scope, entries, expected_source_reference, now, *,
                          access_context, policy, expected_policy_reference, expected_policy_revision,
                          integrity, baseline, current, expected_configuration_reference,
                          expected_baseline_revision, expected_current_revision, boundaries,
                          objective, estimate, expected_plan_reference, expected_plan_revision,
                          backup, exercise, expected_backup_reference, expected_backup_revision,
                          event_availability=Availability.AVAILABLE):
    O = ThreatOutcome
    try:
        scope = detached(scope, AssetScope)
        access_context = detached(access_context, AccessContext)
        utc(now)
        if access_context.scope != scope:
            return ThreatAssessment(O.REJECTED)
        batch = normalize_asset_events(inventory, scope, entries, expected_source_reference, now,
                                       availability=event_availability)
        states = (
            assess_asset_policy(inventory, access_context, policy, expected_policy_reference, expected_policy_revision, now).state,
            assess_asset_integrity(inventory, scope, integrity, baseline, current, expected_configuration_reference,
                                   expected_baseline_revision, expected_current_revision, now).state,
            assess_asset_dependencies(inventory, scope, boundaries, now).state,
            assess_continuity(inventory, scope, objective, estimate, expected_plan_reference, expected_plan_revision, boundaries, now).state,
            assess_backup_readiness(inventory, scope, objective, estimate, expected_plan_reference, expected_plan_revision,
                                    boundaries, backup, exercise, expected_backup_reference, expected_backup_revision, now).state,
        )
        if batch.state is EventState.REJECTED or any(s.name == 'REJECTED' for s in states):
            return ThreatAssessment(O.REJECTED)
        if batch.state is EventState.UNAVAILABLE:
            return ThreatAssessment(O.UNAVAILABLE)
        if (batch.state is not EventState.NORMALIZED_REFERENCE or any(s.name == 'UNKNOWN' for s in states)
                or {e.kind for e in batch.events} != set(EventKind) - {EventKind.UNKNOWN}):
            return ThreatAssessment(O.UNKNOWN)
        mapping = ((PolicyState.DENIED, Indicator.POLICY_DENIAL), (IntegrityState.REPORTED_DRIFT, Indicator.INTEGRITY_DRIFT),
                   (DependencyState.DENIED, Indicator.DEPENDENCY_DENIAL), (DependencyState.CYCLE, Indicator.DEPENDENCY_CYCLE),
                   (ContinuityState.REPORTED_EXCEEDS_OBJECTIVES, Indicator.OBJECTIVES_EXCEEDED),
                   (BackupState.REPORTED_NOT_READY, Indicator.BACKUP_NOT_READY))
        indicators = tuple(ind for state, ind in mapping if any(s is state for s in states))
        return ThreatAssessment(O.ADVISORY_INDICATORS if indicators else O.NO_RECOGNIZED_INDICATORS, indicators)
    except (ValueError, TypeError, AttributeError, OverflowError):
        return ThreatAssessment(O.REJECTED)
