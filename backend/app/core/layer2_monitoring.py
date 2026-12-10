"""Read-only Layer 2 runtime monitoring.

Logical component state and static architecture references do not
establish live network isolation, authenticated security evidence,
operational defensive execution, or production readiness.
"""

import hashlib
import json

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone

from backend.app.core.component_manager import (
    SecurityComponent,
    Formation as RuntimeFormation,
    ComponentRole,
    ComponentStatus,
    MAX_COMPONENT_GENERATION,
)

from backend.app.core.layer2_zones import (
    SECURITY_ZONES,
    DEFAULT_DENY_MATRIX,
    LAYER2_COMPONENT_IDENTITIES,
    ReferenceDecision,
    get_component_formation,
)

from backend.app.core.layer2_runtime_contracts import (
    MonitoringCapability,
    MonitoringObservation,
    ObservationKind,
    ReportedState,
    assess_layer2_monitoring,
    monitoring_payload,
)


LAYER2_MONITORING_VERSION = 1
MAX_REGISTRY_COMPONENTS = 128

LAYER2_MONITORING_FUNCTIONS = frozenset({
    "network_segmentation",
    "network_segmentation_and_traffic_control",
})

FORMATION_NAMES = {
    RuntimeFormation.PRIMARY: "Chakravyuham",
    RuntimeFormation.SECONDARY: "Chakrashakata",
}


def _utc_now():
    return datetime.now(timezone.utc)


def _fingerprint(value):
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(
        b"VYURAX-LAYER2-MONITORING-V1\0"+encoded
    ).hexdigest()


def _component_record(key, item):
    if (
        type(item) is not SecurityComponent
        or type(key) is not str
        or key not in LAYER2_COMPONENT_IDENTITIES
        or item.component_id != key
        or type(item.layer_id) is not int
        or item.layer_id != 2
        or type(item.formation) is not RuntimeFormation
        or item.formation.value.upper() !=
            get_component_formation(key).value
        or item.function not in LAYER2_MONITORING_FUNCTIONS
        or type(item.role) is not ComponentRole
        or type(item.status) is not ComponentStatus
        or type(item.config_verified) is not bool
        or type(item.component_generation) is not int
        or not 0 <= item.component_generation <=
            MAX_COMPONENT_GENERATION
    ):
        raise ValueError("Invalid Layer 2 component snapshot")

    if item.role is ComponentRole.ACTIVE:
        if item.standby_for is not None:
            raise ValueError("Invalid active assignment")

    elif (
        type(item.standby_for) is not str
        or item.standby_for == key
        or item.standby_for not in LAYER2_COMPONENT_IDENTITIES
        or get_component_formation(item.standby_for) !=
            get_component_formation(key)
    ):
        raise ValueError("Invalid standby assignment")

    return {
        "component_id": key,
        "layer_id": 2,
        "formation": item.formation.value,
        "role": item.role.value,
        "status": item.status.value,
        "function": "network_segmentation",
        "standby_for": item.standby_for,
        "config_verified_reported": item.config_verified,
        "component_generation": item.component_generation,
        "live_security_verified": False,
    }


class Layer2MonitoringReader:
    """Collect bounded, detached Layer 2 runtime reports."""

    def __init__(self, component_manager):
        if component_manager is None:
            raise ValueError("Component manager required")

        self._component_manager = component_manager

    def _collect_components(self):
        result = {
            "source": "component_manager",
            "state": "UNAVAILABLE",
            "expected_count": 4,
            "reported_count": 0,
            "components": [],
            "missing_component_ids":
                sorted(LAYER2_COMPONENT_IDENTITIES),
            "invalid_component_count": 0,
            "inventory_complete": False,
            "operational_health_verified": False,
            "reason_codes": [],
        }

        try:
            # Read the synchronized, detached mapping once.
            mapping = self._component_manager.components

            if (
                not isinstance(mapping, Mapping)
                or len(mapping) > MAX_REGISTRY_COMPONENTS
            ):
                raise ValueError("Invalid registry mapping")

            records = []
            invalid = 0
            seen = set()

            for key, item in mapping.items():
                relevant = (
                    isinstance(key, str)
                    and key.startswith("L2-")
                ) or (
                    isinstance(item, SecurityComponent)
                    and (
                        item.layer_id == 2
                        or (
                            isinstance(item.component_id, str)
                            and item.component_id.startswith("L2-")
                        )
                    )
                )

                if not relevant:
                    continue

                try:
                    entry = _component_record(key, item)

                    if key in seen:
                        raise ValueError("Duplicate identity")

                    seen.add(key)
                    records.append(entry)

                except (TypeError, ValueError, AttributeError):
                    invalid += 1

            missing = sorted(
                LAYER2_COMPONENT_IDENTITIES-seen
            )

            result.update({
                "reported_count": len(records),
                "components": sorted(
                    records,
                    key=lambda item: item["component_id"],
                ),
                "missing_component_ids": missing,
                "invalid_component_count": invalid,
                "inventory_complete":
                    not missing and invalid == 0,
            })

            if invalid:
                result["state"] = "CONFLICTING"
                result["reason_codes"] = [
                    "INVALID_COMPONENT_REFERENCE"
                ]

            elif missing:
                result["state"] = "INCOMPLETE"
                result["reason_codes"] = [
                    "COMPONENT_REFERENCE_MISSING"
                ]

            else:
                result["state"] = "RUNTIME_REPORTED"
                result["reason_codes"] = [
                    "DETACHED_COMPONENT_INVENTORY"
                ]

        except Exception:
            # Do not expose exception strings or private paths.
            result["reason_codes"] = [
                "COMPONENT_SOURCE_UNAVAILABLE"
            ]

        return result

    @staticmethod
    def _formations(inventory):
        reports = []

        for formation, name in FORMATION_NAMES.items():
            members = [
                item for item in inventory["components"]
                if item["formation"] == formation.value
            ]

            active = [
                item for item in members
                if item["role"] == "active"
            ]

            standby = [
                item for item in members
                if item["role"] == "standby"
            ]

            pair_consistent = (
                len(members) == 2
                and len(active) == 1
                and len(standby) == 1
                and standby[0]["standby_for"] ==
                    active[0]["component_id"]
                and inventory["state"] != "CONFLICTING"
            )

            if inventory["state"] == "UNAVAILABLE":
                state = "UNAVAILABLE"

            elif inventory["state"] == "CONFLICTING":
                state = "CONFLICTING"

            elif len(members) != 2:
                state = "INCOMPLETE"

            elif not pair_consistent:
                state = "CONFLICTING"

            else:
                state = "RUNTIME_REPORTED"

            reports.append({
                "formation": formation.value,
                "name": name,
                "state": state,
                "component_count": len(members),
                "active_component_id":
                    active[0]["component_id"]
                    if len(active) == 1 else None,
                "standby_component_id":
                    standby[0]["component_id"]
                    if len(standby) == 1 else None,
                "pair_reference_consistent": pair_consistent,
                "operational_readiness_verified": False,
            })

        return reports

    @staticmethod
    def _segmentation():
        zones = [
            {
                "zone_id": zone.zone_id,
                "formation": zone.formation.value.lower(),
                "name": zone.name.value,
                "restriction": zone.restriction.value,
            }
            for zone in SECURITY_ZONES.values()
        ]

        deny_count = sum(
            pair.decision is ReferenceDecision.DENY
            for pair in DEFAULT_DENY_MATRIX.values()
        )

        consistent = (
            len(zones) == 12
            and len(DEFAULT_DENY_MATRIX) == 144
            and deny_count == 144
        )

        return {
            "state": (
                "OFFLINE_REFERENCE"
                if consistent else "CONFLICTING"
            ),
            "reference_consistent": consistent,
            "zone_count": len(zones),
            "directed_policy_count": len(DEFAULT_DENY_MATRIX),
            "default_deny_count": deny_count,
            "zones": zones,
            "live_topology_verified": False,
            "live_segmentation_verified": False,
            "live_policy_verified": False,
            "operational_allow_rules_verified": False,
        }

    def snapshot(self):
        collected_at = _utc_now()

        inventory = self._collect_components()
        formations = self._formations(inventory)
        segmentation = self._segmentation()

        mechanisms = {
            name: {
                "implementation": "OFFLINE_REFERENCE",
                "runtime_operation_state": "NOT_ESTABLISHED",
                "operational_execution_authorized": False,
                "live_operation_verified": False,
            }
            for name in ("ASLFR", "CADR", "ACRR")
        }

        observations = []

        def observe(capability, kind, state, evidence):
            observations.append(
                MonitoringObservation(
                    capability=capability,
                    kind=kind,
                    reported_state=state,
                    observer_id="layer2-monitoring-reader",
                    observed_at=collected_at,
                    evidence_sha256=_fingerprint(evidence),
                )
            )

        def runtime_state(state):
            if state == "RUNTIME_REPORTED":
                return ReportedState.AVAILABLE

            if state == "UNAVAILABLE":
                return ReportedState.UNAVAILABLE

            return ReportedState.DEGRADED

        observe(
            MonitoringCapability.COMPONENT_INVENTORY,
            ObservationKind.RUNTIME_REPORT,
            runtime_state(inventory["state"]),
            inventory,
        )

        formation_state = (
            ReportedState.AVAILABLE
            if all(
                item["state"] == "RUNTIME_REPORTED"
                for item in formations
            )
            else (
                ReportedState.UNAVAILABLE
                if inventory["state"] == "UNAVAILABLE"
                else ReportedState.DEGRADED
            )
        )

        observe(
            MonitoringCapability.FORMATION_STATUS,
            ObservationKind.RUNTIME_REPORT,
            formation_state,
            formations,
        )

        for capability in (
            MonitoringCapability.NETWORK_SEGMENTATION,
            MonitoringCapability.SECURITY_POLICY,
        ):
            observe(
                capability,
                ObservationKind.OFFLINE_REFERENCE,
                ReportedState.AVAILABLE
                if segmentation["reference_consistent"]
                else ReportedState.DEGRADED,
                segmentation,
            )

        # Mechanism availability means only that the accepted
        # offline implementation exists. No operation is evaluated.
        for capability in (
            MonitoringCapability.ASLFR,
            MonitoringCapability.CADR,
            MonitoringCapability.ACRR,
        ):
            observe(
                capability,
                ObservationKind.OFFLINE_REFERENCE,
                ReportedState.AVAILABLE,
                mechanisms[capability.value],
            )

        # Telemetry and event observations have no dedicated
        # verified live provider in this integration step.
        # Their capabilities therefore remain MISSING.

        observations = tuple(observations)

        result = assess_layer2_monitoring(
            observations,
            expected_observations=observations,
            evaluated_at=collected_at,
            maximum_age=timedelta(seconds=60),
        )

        payload = monitoring_payload(result)

        payload.update({
            "reader_version": LAYER2_MONITORING_VERSION,
            "collected_at": collected_at.isoformat(),
            "reference_comparison_scope":
                "LOCAL_SELF_CONSISTENCY_ONLY",
            "independent_evidence_validation": False,
            "component_inventory": inventory,
            "formations": formations,
            "segmentation": segmentation,
            "defensive_mechanisms": mechanisms,
            "telemetry_live_verified": False,
            "event_delivery_live_verified": False,
            "automatic_failover_authorized": False,
            "automatic_rotation_authorized": False,
            "automatic_remediation_authorized": False,
            "quarantine_release_authorized": False,
            "trust_restoration_authorized": False,
            "firewall_mutation_authorized": False,
        })

        return payload
