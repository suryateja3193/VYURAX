"""Read-only Layer 5 monitoring with explicit evidence boundaries.

A configured reference provider is a trusted application dependency
that must only return previously evaluated reference assessments.

No provider is configured by default. Supplied assessments are not
authenticated operational evidence and confer no execution authority.
"""

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
    MAX_COMPONENT_GENERATION,
)

from backend.app.core.layer5_request_policy import ApplicationPolicyAssessment, RequestOutcome, RequestReason
from backend.app.core.layer5_application_integrity import ApplicationIntegrityAssessment, IntegrityOutcome, IntegrityReason
from backend.app.core.layer5_application_events import EventBatchResult, EventOutcome, EventReason
from backend.app.core.layer5_application_events import ApplicationThreatAssessment, ThreatOutcome, ThreatReason
from backend.app.core.layer5_aslfr_integration import Layer5RecoveryAssessment, RecoveryOutcome, RecoveryReason
from backend.app.core.layer5_cadr_integration import Layer5RotationAssessment, RotationOutcome, RotationReason
from backend.app.core.layer5_acrr_integration import Layer5RemediationAssessment, RemediationOutcome, RemediationReason
from backend.app.core.layer5_application_inventory import ApplicationInventory, _inventory
from dataclasses import fields, replace
from backend.app.models.layer5_application_models import _boundary as validate_boundary

MAX_AGE = timedelta(seconds=300)
MAX_REGISTRY_COMPONENTS = 256
MAX_REFERENCE_RECORDS = 32

EXPECTED_COMPONENT_IDS = frozenset(
    f"L5-{formation}-{role}"
    for formation in ("PRIMARY", "SECONDARY")
    for role in ("ACTIVE", "STANDBY")
)

REFERENCE_DOMAINS = ('APPLICATION_INVENTORY', 'REQUEST_POLICY', 'INTEGRITY', 'SECURITY_EVENTS', 'APPLICATION_THREATS', 'ASLFR', 'CADR', 'ACRR')

ASSESSMENT_TYPES = {
    ApplicationPolicyAssessment: ('REQUEST_POLICY', "evaluated_at", "outcome", RequestOutcome, RequestReason),
    ApplicationIntegrityAssessment: ('INTEGRITY', "evaluated_at", "outcome", IntegrityOutcome, IntegrityReason),
    EventBatchResult: ('SECURITY_EVENTS', "evaluated_at", "outcome", EventOutcome, EventReason),
    ApplicationThreatAssessment: ('APPLICATION_THREATS', "evaluated_at", "outcome", ThreatOutcome, ThreatReason),
    Layer5RecoveryAssessment: ('ASLFR', "evaluated_at", "outcome", RecoveryOutcome, RecoveryReason),
    Layer5RotationAssessment: ('CADR', "evaluated_at", "outcome", RotationOutcome, RotationReason),
    Layer5RemediationAssessment: ('ACRR', "evaluated_at", "outcome", RemediationOutcome, RemediationReason),
}

def _time(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc)


def _boundary():
    return {
        "read_only": True,
        "reference_only": True,
        "snapshot_atomic": False,
        "operational_evidence_authenticated": False,
        "verified_live_capabilities": 0,
        "live_application_enforcement_verified": False,
        "operational_execution_authorized": False,
        "operationally_authorized": False,
        "automatic_recovery_authorized": False,
        "automatic_rotation_authorized": False,
        "automatic_remediation_authorized": False,
        "application_access_granted": False,
        "application_policy_enforced": False,
        "live_application_collection_verified": False,
        "source_provenance_authenticated": False,
        "trust_restoration_authorized": False,
        "production_readiness_established": False,
        "human_review_required": True,
    }


def _component_record(key, item):
    if (
        type(key) is not str
        or key not in EXPECTED_COMPONENT_IDS
        or type(item) is not SecurityComponent
        or item.component_id != key
        or type(item.layer_id) is not int
        or item.layer_id != 5
        or type(item.formation) is not Formation
        or type(item.role) is not ComponentRole
        or type(item.status) is not ComponentStatus
        or type(item.config_verified) is not bool
        or type(item.component_generation) is not int
        or not 0 <= item.component_generation
            <= MAX_COMPONENT_GENERATION
    ):
        raise ValueError("Invalid component report")

    expected_formation = (
        "primary" if "-PRIMARY-" in key else "secondary"
    )

    if item.formation.value != expected_formation:
        raise ValueError("Component formation mismatch")

    ComponentManager._validate_component(item)

    if item.role is ComponentRole.ACTIVE:
        if item.standby_for is not None:
            raise ValueError("Invalid active assignment")

    elif (
        item.standby_for not in EXPECTED_COMPONENT_IDS
        or item.standby_for == key
        or not item.standby_for.startswith(
            f"L5-{item.formation.value.upper()}-"
        )
    ):
        raise ValueError("Invalid standby assignment")

    # Explicit allowlist: do not serialize the complete component.
    return {
        "component_id": key,
        "formation": item.formation.value,
        "role": item.role.value,
        "reported_status": item.status.value,
        "generation": item.component_generation,
        "standby_for": item.standby_for,
        "config_verified_reported": item.config_verified,
        "operational_health_verified": False,
    }


def _collect_components(manager):
    result = {
        "state": "UNAVAILABLE",
        "expected_count": 4,
        "reported_count": 0,
        "components": [],
        "missing_component_ids": sorted(EXPECTED_COMPONENT_IDS),
        "operational_health_verified": False,
        "evidence_freshness_verified": False,
    }

    try:
        mapping = manager.components

        if (
            not isinstance(mapping, Mapping)
            or len(mapping) > MAX_REGISTRY_COMPONENTS
        ):
            raise ValueError("Invalid component mapping")

        records = []
        invalid = False

        for key, item in mapping.items():
            relevant = (
                isinstance(key, str)
                and key.startswith("L5-")
            ) or (
                isinstance(item, SecurityComponent)
                and (
                    item.layer_id == 5
                    or (
                        isinstance(item.component_id, str)
                        and item.component_id.startswith("L5-")
                    )
                )
            )

            if not relevant:
                continue

            try:
                records.append(_component_record(key, item))
            except (ValueError, TypeError, AttributeError):
                invalid = True

        seen = {item["component_id"] for item in records}

        if len(seen) != len(records):
            invalid = True

        for formation in ("primary", "secondary"):
            members = [
                item for item in records
                if item["formation"] == formation
            ]

            if len(members) == 2:
                active = [
                    item for item in members
                    if item["role"] == ComponentRole.ACTIVE.value
                ]

                standby = [
                    item for item in members
                    if item["role"] == ComponentRole.STANDBY.value
                ]

                if (
                    len(active) != 1
                    or len(standby) != 1
                    or standby[0]["standby_for"]
                    != active[0]["component_id"]
                ):
                    invalid = True

        if invalid:
            result["state"] = "CONFLICTING"
            return result

        result["components"] = sorted(
            records, key=lambda item: item["component_id"]
        )
        result["reported_count"] = len(records)
        result["missing_component_ids"] = sorted(
            EXPECTED_COMPONENT_IDS-seen
        )

        result["state"] = (
            "RUNTIME_REPORTED"
            if seen == EXPECTED_COMPONENT_IDS
            else "PARTIAL"
            if records
            else "UNKNOWN"
        )

    except Exception:
        # Never expose internal exception text or credentials.
        result["state"] = "UNAVAILABLE"

    return result


def _reference_row(domain, state, outcome=None, timestamp=None):
    return {
        "domain": domain,
        "state": state,
        "reported_outcome": outcome,
        "assessed_at": timestamp,
        "operational_evidence_authenticated": False,
        "operational_execution_authorized": False,
    }


def _project_reference(item, evaluated_at):
    if type(item) is ApplicationInventory:
        domain = "APPLICATION_INVENTORY"
        try:
            item = _inventory(item)
            timestamp = _time(item.observed_at)
            if timestamp > evaluated_at:
                return _reference_row(domain, "CONFLICTING")
            if evaluated_at - timestamp >= MAX_AGE:
                return _reference_row(domain, "STALE")
            return _reference_row(domain, "OFFLINE_REFERENCE", "INVENTORY_REPORTED", timestamp.isoformat())
        except Exception:
            return _reference_row(domain, "CONFLICTING")
    domain, time_field, outcome_field, outcome_type, reason_type = ASSESSMENT_TYPES[type(item)]
    try:
        validate_boundary(item)
        for flag in fields(item):
            if not flag.init and flag.default is False and getattr(item, flag.name) is not False:
                return _reference_row(domain, "CONFLICTING")
        if type(item.reason) is not reason_type:
            return _reference_row(domain, "CONFLICTING")
        # Reconstruct to recheck the accepted model's structural invariants.
        # This is NOT a second independent execution of the assessment.
        item = replace(item)
        timestamp = _time(getattr(item, time_field))
        outcome = getattr(item, outcome_field)
        if type(outcome) is not outcome_type or timestamp > evaluated_at:
            return _reference_row(domain, "CONFLICTING")
        if evaluated_at - timestamp >= MAX_AGE:
            return _reference_row(domain, "STALE")
        if outcome.value in ("UNKNOWN", "SOURCE_UNKNOWN", "NO_OBSERVATIONS"):
            return _reference_row(domain, "UNKNOWN")
        if outcome.value in ("UNAVAILABLE", "SOURCE_UNAVAILABLE"):
            return _reference_row(domain, "UNAVAILABLE")
        return _reference_row(domain, "OFFLINE_REFERENCE", outcome.value, timestamp.isoformat())
    except Exception:
        return _reference_row(domain, "CONFLICTING")


def _collect_references(provider, evaluated_at):
    domains = REFERENCE_DOMAINS

    rows = {
        domain: _reference_row(domain, "UNKNOWN")
        for domain in domains
    }

    if provider is None:
        return list(rows.values())

    try:
        supplied = provider()

        if (
            type(supplied) is not tuple
            or len(supplied) > MAX_REFERENCE_RECORDS
        ):
            raise ValueError("Invalid reference inventory")

        seen = set()

        for item in supplied:
            if type(item) is not ApplicationInventory and type(item) not in ASSESSMENT_TYPES:
                raise ValueError("Unexpected reference assessment type")

            row = _project_reference(item, evaluated_at)
            domain = row["domain"]

            if domain in seen:
                rows[domain] = _reference_row(
                    domain, "CONFLICTING"
                )
            elif domain not in seen:
                rows[domain] = row

            seen.add(domain)

        return list(rows.values())

    except Exception:
        return [
            _reference_row(domain, "UNAVAILABLE")
            for domain in domains
        ]


class Layer5MonitoringReader:
    """Expose reference summaries without collecting application evidence."""

    def __init__(
        self,
        component_manager,
        *,
        reference_provider=None,
    ):
        if (
            reference_provider is not None
            and not callable(reference_provider)
        ):
            raise TypeError("Invalid reference provider")

        self._component_manager = component_manager
        self._reference_provider = reference_provider

    def snapshot(self, evaluated_at=None):
        timestamp = _time(
            datetime.now(timezone.utc)
            if evaluated_at is None
            else evaluated_at
        )

        return {
            "schema_version": 1,
            "layer_id": 5,
            "classification": "LAYER5_ADVISORY_MONITORING",
            "collected_at": timestamp.isoformat(),
            "reference_provider_configured":
                self._reference_provider is not None,
            "application_collector_configured": False,
            "reference_capabilities": [
                {
                    "domain": domain,
                    "implementation_scope": "OFFLINE_REFERENCE",
                    "current_observation": "UNKNOWN",
                }
                for domain in REFERENCE_DOMAINS
            ],
            "component_inventory": _collect_components(
                self._component_manager
            ),
            "assessments": _collect_references(
                self._reference_provider,
                timestamp,
            ),
            **_boundary(),
        }
