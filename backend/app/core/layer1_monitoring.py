"""Read-only monitoring bridge for supplied Layer 1 observations."""

from collections.abc import Mapping
from datetime import datetime, timezone
from dataclasses import replace

from backend.app.core.component_manager import (
    SecurityComponent,
    ComponentManager,
)

from backend.app.core.runtime_observation_integration import (
    RuntimeObservationIntegrationService,
    MAX_OBSERVATION_AGE,
    REQUIRED_DOMAINS,
)


EXPECTED_COMPONENT_IDS = frozenset(
    f"L1-{formation}-{role}"
    for formation in ("PRIMARY", "SECONDARY")
    for role in ("ACTIVE", "STANDBY")
)


class Layer1MonitoringReader:
    """Collect detached component scopes and advisory observations.

    A provider, when configured, receives a detached component.
    Its results are supplied evidence, not authenticated evidence.
    Providers are trusted application dependencies and must be read-only.
    No provider is configured by default.
    """

    def __init__(self, component_manager, *, observation_provider=None):
        if observation_provider is not None and not callable(
            observation_provider
        ):
            raise TypeError("Invalid observation provider.")

        self._component_manager = component_manager
        self._provider = observation_provider

    @staticmethod
    def _boundary():
        return {
            "read_only": True,
            "evidence_authenticated": False,
            "operational_status_verified": False,
            "laboratory_isolation_verified": False,
            "operational_execution_authorized": False,
            "automatic_recovery_authorized": False,
            "automatic_rotation_authorized": False,
            "automatic_remediation_authorized": False,
            "firewall_mutation_authorized": False,
            "sensor_execution_authorized": False,
            "trust_restoration_authorized": False,
            "reintegration_authorized": False,
        }

    def _collect_components(self):
        components = self._component_manager.components

        if not isinstance(components, Mapping):
            raise ValueError("Invalid component inventory.")

        selected = []

        for key, component in components.items():
            if getattr(component, "layer_id", None) != 1:
                continue

            if type(component) is not SecurityComponent:
                raise TypeError("Invalid Layer 1 component.")

            component = replace(component)

            ComponentManager._validate_component(component)

            if key != component.component_id:
                raise ValueError("Component identity mismatch.")

            if component.component_id not in EXPECTED_COMPONENT_IDS:
                raise ValueError("Unexpected Layer 1 component.")

            expected_formation = (
                "primary"
                if "-PRIMARY-" in component.component_id
                else "secondary"
            )

            if component.formation.value != expected_formation:
                raise ValueError("Component formation mismatch.")

            selected.append(component)

        return tuple(sorted(
            selected,
            key=lambda item: item.component_id,
        ))

    def snapshot(self):
        collected_at = datetime.now(timezone.utc)

        result = {
            "schema_version": 1,
            "classification": "LAYER1_ADVISORY_MONITORING",
            "snapshot_type": "best_effort",
            "atomic": False,
            "collected_at": collected_at.isoformat(),
            "provider_configured": self._provider is not None,
            "required_domains": [
                domain.value for domain in REQUIRED_DOMAINS
            ],
            "expected_components": 4,
            "observed_components": 0,
            "missing_component_ids": sorted(EXPECTED_COMPONENT_IDS),
            "component_inventory_complete": False,
            "components": [],
            "status": "unavailable",
            "error": None,
            **self._boundary(),
        }

        try:
            components = self._collect_components()

        except Exception:
            result["error"] = "LAYER1_COMPONENT_INVENTORY_UNAVAILABLE"
            return result

        observed_ids = {
            component.component_id
            for component in components
        }

        missing = EXPECTED_COMPONENT_IDS - observed_ids

        result["observed_components"] = len(components)
        result["missing_component_ids"] = sorted(missing)
        result["component_inventory_complete"] = not missing

        if not components:
            result["error"] = "LAYER1_COMPONENT_INVENTORY_EMPTY"
            return result

        failures = 0

        for component in components:
            item = {
                "component_id": component.component_id,
                "formation": component.formation.value,
                "layer_id": 1,
                "role": component.role.value,
                "component_generation":
                    component.component_generation,
                "observations": None,
                "error": None,
            }

            try:
                observations = (
                    ()
                    if self._provider is None
                    else self._provider(replace(component))
                )

                # Recompute freshness at each request.
                # Never refresh the original observation timestamp.
                evaluated_at = datetime.now(timezone.utc)

                snapshot = RuntimeObservationIntegrationService.evaluate(
                    observations,
                    formation=component.formation.value,
                    layer_id=1,
                    component_id=component.component_id,
                    component_generation=component.component_generation,
                    evaluated_at=evaluated_at,
                    max_age=MAX_OBSERVATION_AGE,
                )

                item["observations"] = {
                    **snapshot.payload(),
                    "snapshot_id": snapshot.snapshot_id,
                }

            except Exception:
                failures += 1

                item["error"] = (
                    "LAYER1_OBSERVATION_SOURCE_UNAVAILABLE"
                )

            result["components"].append(item)

        if failures == len(components):
            result["status"] = "unavailable"

        elif failures or missing:
            result["status"] = "partial"

        elif self._provider is None:
            result["status"] = "not_configured"

        else:
            result["status"] = "available"

        # Collection availability is not security health.
        return result
