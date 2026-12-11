"""Read-only Layer 4 monitoring with explicit evidence boundaries.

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

from backend.app.core.layer4_endpoint_telemetry import NormalizedTelemetry, TelemetryOutcome, TelemetryReason
from backend.app.core.layer4_process_monitoring import ProcessAssessment, ProcessOutcome, ProcessReason
from backend.app.core.layer4_file_integrity import FileIntegrityAssessment, IntegrityOutcome, IntegrityReason
from backend.app.core.layer4_workload_isolation import WorkloadIsolationAssessment, IsolationOutcome, IsolationReason
from backend.app.core.layer4_endpoint_protection import EndpointProtectionAssessment, ProtectionOutcome, ProtectionReason
from backend.app.core.layer4_endpoint_events import EndpointEventResult, EventOutcome, EventReason
from backend.app.core.layer4_endpoint_threats import EndpointThreatAssessment, ThreatStatus, ThreatReason
from backend.app.core.layer4_aslfr_integration import Layer4RecoveryAssessment, RecoveryOutcome, RecoveryReason
from backend.app.core.layer4_cadr_integration import Layer4RotationAssessment, RotationOutcome, RotationReason
from backend.app.core.layer4_acrr_integration import Layer4RemediationAssessment, RemediationOutcome, RemediationReason
from dataclasses import replace
from backend.app.core.layer4_asset_inventory import _boundary as validate_boundary

MAX_AGE = timedelta(seconds=300)
MAX_REGISTRY_COMPONENTS = 256
MAX_REFERENCE_RECORDS = 32

EXPECTED_COMPONENT_IDS = frozenset(
    f"L4-{formation}-{role}"
    for formation in ("PRIMARY", "SECONDARY")
    for role in ("ACTIVE", "STANDBY")
)

REFERENCE_DOMAINS = ('ASSET_INVENTORY', 'TELEMETRY', 'PROCESS', 'FILE_INTEGRITY', 'WORKLOAD_ISOLATION', 'ENDPOINT_POLICY', 'SECURITY_EVENTS', 'ENDPOINT_THREATS', 'ASLFR', 'CADR', 'ACRR')

ASSESSMENT_TYPES = {
    NormalizedTelemetry: ('TELEMETRY', "evaluated_at", 'outcome', TelemetryOutcome, TelemetryReason),
    ProcessAssessment: ('PROCESS', "evaluated_at", 'outcome', ProcessOutcome, ProcessReason),
    FileIntegrityAssessment: ('FILE_INTEGRITY', "evaluated_at", 'outcome', IntegrityOutcome, IntegrityReason),
    WorkloadIsolationAssessment: ('WORKLOAD_ISOLATION', "evaluated_at", 'outcome', IsolationOutcome, IsolationReason),
    EndpointProtectionAssessment: ('ENDPOINT_POLICY', "evaluated_at", 'outcome', ProtectionOutcome, ProtectionReason),
    EndpointEventResult: ('SECURITY_EVENTS', "evaluated_at", 'outcome', EventOutcome, EventReason),
    EndpointThreatAssessment: ('ENDPOINT_THREATS', "evaluated_at", 'status', ThreatStatus, ThreatReason),
    Layer4RecoveryAssessment: ('ASLFR', "evaluated_at", 'outcome', RecoveryOutcome, RecoveryReason),
    Layer4RotationAssessment: ('CADR', "evaluated_at", 'outcome', RotationOutcome, RotationReason),
    Layer4RemediationAssessment: ('ACRR', "evaluated_at", 'outcome', RemediationOutcome, RemediationReason),
}

RESTRICTED_FLAGS = {
    NormalizedTelemetry: (),
    ProcessAssessment: ('live_process_collection_verified', 'process_evidence_binding_authenticated', 'process_termination_authorized'),
    FileIntegrityAssessment: ('live_file_collection_verified', 'baseline_provenance_authenticated', 'file_evidence_binding_authenticated', 'filesystem_mutation_authorized', 'malicious_modification_confirmed'),
    WorkloadIsolationAssessment: ('workload_isolation_authorized', 'workload_isolation_verified', 'policy_provenance_authenticated', 'isolation_evidence_binding_authenticated', 'access_granted'),
    EndpointProtectionAssessment: ('access_granted', 'policy_provenance_authenticated', 'policy_evidence_binding_authenticated', 'endpoint_policy_enforced', 'process_termination_authorized', 'filesystem_mutation_authorized', 'workload_isolation_authorized', 'host_quarantine_authorized'),
    EndpointEventResult: ('durable_deduplication_established', 'runtime_persistence_performed', 'event_delivery_performed', 'evidence_provenance_authenticated'),
    EndpointThreatAssessment: ('compromise_confirmed', 'malicious_intent_established', 'threat_absence_established', 'evidence_provenance_authenticated', 'typed_evidence_binding_authenticated', 'event_delivery_performed', 'runtime_persistence_performed', 'remediation_authorized'),
    Layer4RecoveryAssessment: ('recovery_executed', 'ownership_acquired', 'external_fencing_verified', 'integrated_health_verified', 'component_transition_persisted', 'automatic_recovery_authorized'),
    Layer4RotationAssessment: ('rotation_executed', 'automatic_rotation_authorized', 'durable_rotation_ownership_acquired', 'detached_cadr_engine_execution_verified', 'integrated_health_verified', 'durable_strategy_revision_verified', 'operational_rate_limit_verified', 'component_transition_persisted'),
    Layer4RemediationAssessment: ('remediation_executed', 'automatic_remediation_authorized', 'ownership_acquired', 'trust_restoration_authorized', 'durable_endpoint_action_idempotency_established', 'typed_evidence_binding_authenticated'),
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
        "live_endpoint_enforcement_verified": False,
        "operational_execution_authorized": False,
        "operationally_authorized": False,
        "automatic_recovery_authorized": False,
        "automatic_rotation_authorized": False,
        "automatic_remediation_authorized": False,
        "host_quarantine_authorized": False,
        "process_termination_authorized": False,
        "filesystem_mutation_authorized": False,
        "workload_isolation_authorized": False,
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
        or item.layer_id != 4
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
            f"L4-{item.formation.value.upper()}-"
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
                and key.startswith("L4-")
            ) or (
                isinstance(item, SecurityComponent)
                and (
                    item.layer_id == 4
                    or (
                        isinstance(item.component_id, str)
                        and item.component_id.startswith("L4-")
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
    domain, time_field, outcome_field, outcome_type, reason_type = ASSESSMENT_TYPES[type(item)]
    try:
        validate_boundary(item)
        for flag in RESTRICTED_FLAGS[type(item)]:
            if getattr(item, flag) is not False:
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
    domains = tuple(
        value[0] for value in ASSESSMENT_TYPES.values()
    )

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
            if type(item) not in ASSESSMENT_TYPES:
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


class Layer4MonitoringReader:
    """Expose reference summaries without collecting endpoint evidence."""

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
            "layer_id": 4,
            "classification": "LAYER4_ADVISORY_MONITORING",
            "collected_at": timestamp.isoformat(),
            "reference_provider_configured":
                self._reference_provider is not None,
            "endpoint_agent_configured": False,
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
