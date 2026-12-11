"""Read-only Layer 3 monitoring with explicit evidence boundaries.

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

from backend.app.core.layer3_identity_threats import (
    IdentityThreatAssessment,
    ClassificationStatus,
)

from backend.app.core.layer3_aslfr_integration import (
    Layer3RecoveryAssessment,
    RecoveryReferenceOutcome,
)

from backend.app.core.layer3_cadr_integration import (
    Layer3RotationAssessment,
    RotationReferenceOutcome,
)

from backend.app.core.layer3_acrr_integration import (
    Layer3RemediationAssessment,
    IdentityRemediationOutcome,
)


MAX_AGE = timedelta(seconds=300)
MAX_REGISTRY_COMPONENTS = 256
MAX_REFERENCE_RECORDS = 32

EXPECTED_COMPONENT_IDS = frozenset(
    f"L3-{formation}-{role}"
    for formation in ("PRIMARY", "SECONDARY")
    for role in ("ACTIVE", "STANDBY")
)

REFERENCE_DOMAINS = (
    "IDENTITY_INVENTORY",
    "AUTHENTICATION",
    "AUTHORIZATION",
    "RBAC_ABAC",
    "LEAST_PRIVILEGE",
    "SESSION_CREDENTIAL_LIFECYCLE",
)

ASSESSMENT_TYPES = {
    IdentityThreatAssessment: (
        "IDENTITY_THREATS",
        "assessed_at",
        "status",
        ClassificationStatus,
    ),
    Layer3RecoveryAssessment: (
        "ASLFR",
        "evaluated_at",
        "outcome",
        RecoveryReferenceOutcome,
    ),
    Layer3RotationAssessment: (
        "CADR",
        "evaluated_at",
        "outcome",
        RotationReferenceOutcome,
    ),
    Layer3RemediationAssessment: (
        "ACRR",
        "evaluated_at",
        "outcome",
        IdentityRemediationOutcome,
    ),
}

RESTRICTED_FLAGS = (
    "operationally_authorized",
    "operational_execution_authorized",
    "access_granted",
    "source_provenance_authenticated",
    "external_identity_verified",
    "snapshot_provenance_authenticated",
    "compromise_confirmed",
    "malicious_intent_established",
    "threat_absence_established",
    "remediation_authorized",
    "recovery_executed",
    "rotation_executed",
    "remediation_executed",
    "external_recovery_verified",
    "actual_fencing_verified",
    "external_configuration_changed",
    "external_configuration_verified",
    "external_remediation_verified",
    "account_suspended",
    "credential_revoked",
    "sessions_terminated",
    "privileges_expanded",
    "privileges_restored",
    "trust_restored",
    "identity_policy_bypassed",
    "journal_mutated",
    "ownership_acquired",
    "durable_rotation_ownership_acquired",
    "durable_idempotency_enforced",
    "operational_rate_limit_verified",
    "identity_evidence_provenance_authenticated",
    "identity_operation_binding_authenticated",
    "runtime_persistence_performed",
    "event_delivery_performed",
    "sessions_restored",
    "credentials_restored",
)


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
        "live_identity_enforcement_verified": False,
        "operational_execution_authorized": False,
        "operationally_authorized": False,
        "automatic_recovery_authorized": False,
        "automatic_rotation_authorized": False,
        "automatic_remediation_authorized": False,
        "account_modification_authorized": False,
        "credential_revocation_authorized": False,
        "session_termination_authorized": False,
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
        or item.layer_id != 3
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
            f"L3-{item.formation.value.upper()}-"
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
                and key.startswith("L3-")
            ) or (
                isinstance(item, SecurityComponent)
                and (
                    item.layer_id == 3
                    or (
                        isinstance(item.component_id, str)
                        and item.component_id.startswith("L3-")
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
    domain, time_field, outcome_field, outcome_type = (
        ASSESSMENT_TYPES[type(item)]
    )

    try:
        if (
            item.operational_execution_authorized is not False
            or item.operationally_authorized is not False
            or item.human_review_required is not True
        ):
            return _reference_row(domain, "CONFLICTING")

        for flag in RESTRICTED_FLAGS:
            if hasattr(item, flag) and getattr(item, flag) is not False:
                return _reference_row(domain, "CONFLICTING")

        timestamp = _time(getattr(item, time_field))
        outcome = getattr(item, outcome_field)

        if type(outcome) is not outcome_type:
            return _reference_row(domain, "CONFLICTING")

        if timestamp > evaluated_at:
            return _reference_row(domain, "CONFLICTING")

        if evaluated_at-timestamp >= MAX_AGE:
            return _reference_row(domain, "STALE")

        if outcome.value in (
            "UNKNOWN",
            "TELEMETRY_UNKNOWN",
            "TELEMETRY_UNAVAILABLE",
        ):
            return _reference_row(domain, "UNKNOWN")

        if outcome.value == "UPSTREAM_RESTRICTION_MISMATCH":
            return _reference_row(domain, "CONFLICTING")

        return _reference_row(
            domain,
            "OFFLINE_REFERENCE",
            outcome.value,
            timestamp.isoformat(),
        )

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

            if domain in seen and rows[domain] != row:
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


class Layer3MonitoringReader:
    """Expose reference summaries without collecting credentials."""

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
            "layer_id": 3,
            "classification": "LAYER3_ADVISORY_MONITORING",
            "collected_at": timestamp.isoformat(),
            "reference_provider_configured":
                self._reference_provider is not None,
            "identity_provider_configured": False,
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
