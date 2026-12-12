"""Compare scoped reported configuration digests; no live attestation."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer7_infrastructure_models import (
    AssetScope, ConfigurationReference, ReferenceBoundary, detached, exact, identifier, revision, utc,
)
from backend.app.core.layer7_infrastructure_inventory import InventoryOutcome, resolve_infrastructure_asset
from backend.app.core.layer7_account_references import Availability, fresh


class ConfigurationOutcome(str, Enum):
    MATCH_REPORTED = 'MATCH_REPORTED'
    DRIFT_REPORTED = 'DRIFT_REPORTED'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


@dataclass(frozen=True, slots=True)
class ConfigurationAssessment(ReferenceBoundary):
    outcome: ConfigurationOutcome
    evaluated_at: datetime

    def __post_init__(self):
        exact(self.outcome, ConfigurationOutcome)
        utc(self.evaluated_at)


def assess_configuration(current, baseline, scope, configuration_id, expected_current_revision,
                         expected_baseline_revision, inventory, expected_inventory_revision,
                         evaluated_at, *, availability=Availability.AVAILABLE):
    utc(evaluated_at)
    O = ConfigurationOutcome
    def result(outcome):
        return ConfigurationAssessment(outcome, evaluated_at)
    try:
        scope = detached(scope, AssetScope)
        identifier(configuration_id)
        revision(expected_current_revision)
        revision(expected_baseline_revision)
        revision(expected_inventory_revision)
        exact(availability, Availability)
        if availability is Availability.UNAVAILABLE:
            return result(O.UNAVAILABLE)
        if availability is Availability.UNKNOWN or current is None or baseline is None or inventory is None:
            return result(O.UNKNOWN)
        current = detached(current, ConfigurationReference)
        baseline = detached(baseline, ConfigurationReference)
        if (current.scope != scope or baseline.scope != scope or current.configuration_id != configuration_id
                or baseline.configuration_id != configuration_id or current.revision != expected_current_revision
                or baseline.revision != expected_baseline_revision or baseline.revision > current.revision
                or not baseline.observed_at <= current.observed_at <= evaluated_at):
            return result(O.REJECTED)
        resolution = resolve_infrastructure_asset(inventory, scope, expected_inventory_revision, evaluated_at)
        if resolution.outcome in (InventoryOutcome.REVISION_MISMATCH, InventoryOutcome.FUTURE_REFERENCE):
            return result(O.REJECTED)
        if resolution.outcome is not InventoryOutcome.REFERENCE_FOUND or not fresh(current.observed_at, evaluated_at):
            return result(O.UNKNOWN)
        if current.revision == baseline.revision and current.reported_sha256 != baseline.reported_sha256:
            return result(O.REJECTED)
        return result(O.MATCH_REPORTED if current.reported_sha256 == baseline.reported_sha256 else O.DRIFT_REPORTED)
    except (ValueError, TypeError, AttributeError):
        return result(O.REJECTED)
