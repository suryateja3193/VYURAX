"""Recompute advisory infrastructure indicators from synthetic references only."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer7_infrastructure_models import AdministrativeRequest, ReferenceBoundary, detached, exact, utc
from backend.app.core.layer7_account_references import Availability
from backend.app.core.layer7_operation_events import EventOutcome, normalize_operation_events
from backend.app.core.layer7_privileged_policy import PolicyOutcome, assess_privileged_policy
from backend.app.core.layer7_session_references import SessionOutcome, assess_administrative_session
from backend.app.core.layer7_management_boundary import BoundaryOutcome, assess_management_boundary
from backend.app.core.layer7_configuration_integrity import ConfigurationOutcome, assess_configuration


class ThreatOutcome(str, Enum):
    ADVISORY_INDICATORS = 'ADVISORY_INDICATORS'
    NO_RECOGNIZED_INDICATORS = 'NO_RECOGNIZED_INDICATORS'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


class Indicator(str, Enum):
    POLICY_DENIAL = 'POLICY_DENIAL'
    SESSION_DENIAL = 'SESSION_DENIAL'
    BOUNDARY_DENIAL = 'BOUNDARY_DENIAL'
    CONFIGURATION_DRIFT = 'CONFIGURATION_DRIFT'


@dataclass(frozen=True, slots=True)
class ThreatAssessment(ReferenceBoundary):
    outcome: ThreatOutcome
    evaluated_at: datetime
    indicators: tuple[Indicator, ...] = ()

    def __post_init__(self):
        exact(self.outcome, ThreatOutcome); utc(self.evaluated_at)
        if type(self.indicators) is not tuple or len(self.indicators) > len(Indicator):
            raise ValueError('Invalid indicators')
        for indicator in self.indicators:
            exact(indicator, Indicator)
        if tuple(i for i in Indicator if i in self.indicators) != self.indicators:
            raise ValueError('Noncanonical indicators')
        if bool(self.indicators) != (self.outcome is ThreatOutcome.ADVISORY_INDICATORS):
            raise ValueError('Inconsistent outcome')


def classify_privileged_threat(entries, request, expected_source_reference, evaluated_at, *,
                               policy, expected_policy_id, expected_policy_revision, contexts,
                               assets, expected_inventory_revision, accounts,
                               expected_account_inventory_revision, identity,
                               session, expected_session_id, expected_session_revision,
                               boundary, expected_boundary_id, expected_boundary_revision, boundary_contexts,
                               current_configuration, baseline_configuration, configuration_id,
                               expected_current_revision, expected_baseline_revision,
                               event_availability=Availability.AVAILABLE,
                               policy_availability=Availability.AVAILABLE,
                               session_availability=Availability.AVAILABLE,
                               boundary_availability=Availability.AVAILABLE,
                               configuration_availability=Availability.AVAILABLE):
    """Assess current references, not historical authorization or authenticated activity."""
    utc(evaluated_at)
    O = ThreatOutcome
    def result(outcome, indicators=()):
        return ThreatAssessment(outcome, evaluated_at, indicators)
    try:
        request = detached(request, AdministrativeRequest)
        for availability in (event_availability, policy_availability, session_availability, boundary_availability, configuration_availability):
            exact(availability, Availability)
        events = normalize_operation_events(entries, request, expected_source_reference, evaluated_at, availability=event_availability)
        if events.outcome is not EventOutcome.NORMALIZED_REFERENCE:
            return result(O(events.outcome.value))
        common = dict(policy=policy, expected_policy_id=expected_policy_id,
                      expected_policy_revision=expected_policy_revision, contexts=contexts,
                      assets=assets, expected_asset_revision=expected_inventory_revision,
                      accounts=accounts, expected_account_inventory_revision=expected_account_inventory_revision,
                      identity=identity)
        p = assess_privileged_policy(request, evaluated_at=evaluated_at, availability=policy_availability, **common)
        s = assess_administrative_session(session, request, expected_session_id, expected_session_revision,
                                          evaluated_at, availability=session_availability, **common)
        b = assess_management_boundary(request, boundary, expected_boundary_id, expected_boundary_revision,
                                       boundary_contexts, assets, expected_inventory_revision, evaluated_at,
                                       availability=boundary_availability)
        c = assess_configuration(current_configuration, baseline_configuration, request.account.scope,
                                 configuration_id, expected_current_revision, expected_baseline_revision,
                                 assets, expected_inventory_revision, evaluated_at, availability=configuration_availability)
        values = tuple(x.outcome.value for x in (p,s,b,c))
        # A complete classification is required before returning actionable advisory indicators.
        for failure in (O.REJECTED, O.UNAVAILABLE, O.UNKNOWN):
            if failure.value in values:
                return result(failure)
        indicators = tuple(i for i, present in (
            (Indicator.POLICY_DENIAL, p.outcome is PolicyOutcome.DENIED_REFERENCE),
            (Indicator.SESSION_DENIAL, s.outcome is SessionOutcome.DENIED_REFERENCE),
            (Indicator.BOUNDARY_DENIAL, b.outcome is BoundaryOutcome.DENIED_REFERENCE),
            (Indicator.CONFIGURATION_DRIFT, c.outcome is ConfigurationOutcome.DRIFT_REPORTED),
        ) if present)
        return result(O.ADVISORY_INDICATORS if indicators else O.NO_RECOGNIZED_INDICATORS, indicators)
    except (ValueError, TypeError, AttributeError):
        return result(O.REJECTED)
