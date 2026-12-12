"""Independent management boundary and trust-context reference validation."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer7_infrastructure_models import (
    AdministrativeRequest, ManagementBoundary, ContextKind, ReferenceBoundary, detached, exact, identifier, revision, utc,
)
from backend.app.core.layer7_privileged_policy import ContextAssessment
from backend.app.core.layer7_account_references import Availability, fresh
from backend.app.core.layer7_infrastructure_inventory import InventoryOutcome, resolve_infrastructure_asset


class BoundaryOutcome(str, Enum):
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    DENIED_REFERENCE = 'DENIED_REFERENCE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


@dataclass(frozen=True, slots=True)
class BoundaryAssessment(ReferenceBoundary):
    outcome: BoundaryOutcome
    evaluated_at: datetime

    def __post_init__(self):
        exact(self.outcome, BoundaryOutcome)
        utc(self.evaluated_at)


def assess_management_boundary(request, boundary, expected_boundary_id, expected_boundary_revision,
                               contexts, inventory, expected_inventory_revision, evaluated_at,
                               *, availability=Availability.AVAILABLE):
    utc(evaluated_at)
    O = BoundaryOutcome
    def result(outcome):
        return BoundaryAssessment(outcome, evaluated_at)
    try:
        request = detached(request, AdministrativeRequest)
        identifier(expected_boundary_id)
        revision(expected_boundary_revision)
        revision(expected_inventory_revision)
        exact(availability, Availability)
        if availability is Availability.UNAVAILABLE:
            return result(O.UNAVAILABLE)
        if availability is Availability.UNKNOWN or boundary is None or inventory is None or contexts is None:
            return result(O.UNKNOWN)
        boundary = detached(boundary, ManagementBoundary)
        if (boundary != request.boundary or boundary.boundary_id != expected_boundary_id
                or boundary.revision != expected_boundary_revision or request.observed_at > evaluated_at):
            return result(O.REJECTED)
        asset = resolve_infrastructure_asset(inventory, boundary.scope, expected_inventory_revision, evaluated_at)
        if asset.outcome in (InventoryOutcome.REVISION_MISMATCH, InventoryOutcome.FUTURE_REFERENCE):
            return result(O.REJECTED)
        if asset.outcome is not InventoryOutcome.REFERENCE_FOUND or not all(fresh(t,evaluated_at) for t in (request.observed_at,boundary.observed_at)):
            return result(O.UNKNOWN)
        if type(contexts) is not tuple or len(contexts) > len(ContextKind):
            return result(O.REJECTED)
        reports = tuple(detached(c, ContextAssessment) for c in contexts)
        if len({c.context.kind for c in reports}) != len(reports) or any(c.request != request or c.observed_at > evaluated_at for c in reports):
            return result(O.REJECTED)
        if any(not c.matched_reported for c in reports):
            return result(O.DENIED_REFERENCE)
        if len(reports) != len(ContextKind) or any(not fresh(c.observed_at,evaluated_at) or not fresh(c.context.observed_at,evaluated_at) for c in reports):
            return result(O.UNKNOWN)
        return result(O.REVIEWABLE_REFERENCE)
    except (ValueError, TypeError, AttributeError):
        return result(O.REJECTED)
