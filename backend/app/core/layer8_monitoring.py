"""Read-only Layer 8 monitoring with explicit evidence boundaries.

A configured reference provider is a trusted application dependency
that must only return tuples of (previously evaluated assessment, reported UTC timestamp).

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

from dataclasses import fields
from backend.app.models.layer8_critical_asset_models import detached
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory
from backend.app.core.layer8_asset_policy import PolicyAssessment, PolicyState
from backend.app.core.layer8_asset_integrity import IntegrityAssessment, IntegrityState
from backend.app.core.layer8_asset_dependencies import DependencyAssessment, DependencyState
from backend.app.core.layer8_continuity import ContinuityAssessment, ContinuityState
from backend.app.core.layer8_backup_readiness import BackupAssessment, BackupState
from backend.app.core.layer8_asset_events import EventBatch, EventState
from backend.app.core.layer8_threat_classification import ThreatAssessment, ThreatOutcome
from backend.app.core.layer8_aslfr_integration import Layer8RecoveryAssessment, RecoveryOutcome
from backend.app.core.layer8_cadr_integration import Layer8RotationAssessment, RotationOutcome
from backend.app.core.layer8_acrr_integration import Layer8RemediationAssessment, RemediationOutcome

MAX_AGE = timedelta(seconds=300)
MAX_REGISTRY_COMPONENTS = 256
MAX_REFERENCE_RECORDS = 32

EXPECTED_COMPONENT_IDS = frozenset(
    f"L8-{formation}-{role}"
    for formation in ("PRIMARY", "SECONDARY")
    for role in ("ACTIVE", "STANDBY")
)

REFERENCE_DOMAINS = ('ASSET_INVENTORY', 'ASSET_POLICY', 'ASSET_INTEGRITY', 'DEPENDENCY_BOUNDARY', 'CONTINUITY', 'BACKUP_READINESS', 'SECURITY_EVENTS', 'ASSET_THREATS', 'ASLFR', 'CADR', 'ACRR')

ASSESSMENT_TYPES = {
    PolicyAssessment: ('ASSET_POLICY', PolicyState),
    IntegrityAssessment: ('ASSET_INTEGRITY', IntegrityState),
    DependencyAssessment: ('DEPENDENCY_BOUNDARY', DependencyState),
    ContinuityAssessment: ('CONTINUITY', ContinuityState),
    BackupAssessment: ('BACKUP_READINESS', BackupState),
    EventBatch: ('SECURITY_EVENTS', EventState),
    ThreatAssessment: ('ASSET_THREATS', ThreatOutcome),
    Layer8RecoveryAssessment: ('ASLFR', RecoveryOutcome),
    Layer8RotationAssessment: ('CADR', RotationOutcome),
    Layer8RemediationAssessment: ('ACRR', RemediationOutcome),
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
        "source_freshness_verified": False,
        "backup_executed": False,
        "operational_evidence_authenticated": False,
        "verified_live_capabilities": 0,
        "live_asset_protection_verified": False,
        "operational_execution_authorized": False,
        "operationally_authorized": False,
        "automatic_recovery_authorized": False,
        "automatic_rotation_authorized": False,
        "automatic_remediation_authorized": False,
        "asset_access_granted": False,
        "asset_policy_enforced": False,
        "live_critical_asset_collection_verified": False,
        "source_provenance_authenticated": False,
        "trust_restoration_authorized": False,
        "production_readiness_established": False,
        "live_configuration_integrity_verified": False,
        "live_asset_event_collection_verified": False,
        "restoration_executed": False,
        "dependency_trust_authenticated": False,
        "durable_asset_event_deduplication_established": False,
        "asset_component_binding_authenticated": False,
        "human_review_required": True,
    }


def _component_record(key, item):
    if (
        type(key) is not str
        or key not in EXPECTED_COMPONENT_IDS
        or type(item) is not SecurityComponent
        or item.component_id != key
        or type(item.layer_id) is not int
        or item.layer_id != 8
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
            f"L8-{item.formation.value.upper()}-"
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
                and key.startswith("L8-")
            ) or (
                isinstance(item, SecurityComponent)
                and (
                    item.layer_id == 8
                    or (
                        isinstance(item.component_id, str)
                        and item.component_id.startswith("L8-")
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
        "source_freshness_verified": False,
        "operational_evidence_authenticated": False,
        "operational_execution_authorized": False,
    }


def _project_reference(item, reported_at, evaluated_at):
    kind = type(item)
    domain = "ASSET_INVENTORY" if kind is CriticalAssetInventory else ASSESSMENT_TYPES[kind][0]
    try:
        for flag in fields(item):
            if not flag.init and type(flag.default) is bool and getattr(item, flag.name) is not flag.default:
                return _reference_row(domain, "CONFLICTING")
        item = detached(item, kind)
        timestamp = _time(reported_at)
        # A provider timestamp is reported metadata, not verified source freshness.
        if hasattr(item, 'evaluated_at') and _time(item.evaluated_at) != timestamp:
            return _reference_row(domain, "CONFLICTING")
        if timestamp > evaluated_at:
            return _reference_row(domain, "CONFLICTING")
        if evaluated_at - timestamp >= MAX_AGE:
            return _reference_row(domain, "STALE")
        if kind is CriticalAssetInventory:
            return _reference_row(domain, "OFFLINE_REFERENCE", "INVENTORY_REPORTED", timestamp.isoformat())
        outcome = item.outcome if hasattr(item, 'outcome') else item.state
        if type(outcome) is not ASSESSMENT_TYPES[kind][1]:
            return _reference_row(domain, "CONFLICTING")
        if outcome.value == "UNKNOWN":
            return _reference_row(domain, "UNKNOWN")
        if outcome.value == "UNAVAILABLE":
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

        for entry in supplied:
            if type(entry) is not tuple or len(entry) != 2:
                raise ValueError("Invalid reported assessment entry")
            item, reported_at = entry
            if type(item) is not CriticalAssetInventory and type(item) not in ASSESSMENT_TYPES:
                raise ValueError("Unexpected reference assessment type")

            row = _project_reference(item, reported_at, evaluated_at)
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


class Layer8MonitoringReader:
    """Expose reference summaries without collecting critical asset evidence."""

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
            "layer_id": 8,
            "classification": "LAYER8_ADVISORY_MONITORING",
            "collected_at": timestamp.isoformat(),
            "reference_provider_configured":
                self._reference_provider is not None,
            "asset_collector_configured": False,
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
