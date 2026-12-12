"""Read-only monitoring service for VYURAX."""

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from backend.app.core.acrr_monitoring import (
    ACRRMonitoringReader,
)


from backend.app.core.layer1_monitoring import Layer1MonitoringReader
from backend.app.core.layer2_monitoring import Layer2MonitoringReader
from backend.app.core.layer3_monitoring import Layer3MonitoringReader
from backend.app.core.layer4_monitoring import Layer4MonitoringReader
from backend.app.core.layer5_monitoring import Layer5MonitoringReader
from backend.app.core.layer6_monitoring import Layer6MonitoringReader
from backend.app.core.layer7_monitoring import Layer7MonitoringReader
from backend.app.core.layer8_monitoring import Layer8MonitoringReader


class MonitoringService:
    """
    Collect operational monitoring data from existing VYURAX components.

    This service does not perform security operations or mutate runtime state.
    ComponentManager's live component collection is not lock-protected, so
    live component data is explicitly reported as a best-effort snapshot.
    """

    VALID_RECOVERY_STATES = {
        "PREPARED",
        "COMPLETED",
        "ABORTED",
        "REQUIRES_RECONCILIATION",
    }

    def __init__(
        self,
        component_manager,
        aslfr_engine,
        rotation_coordinator,
        cadr_engine,
        integration_engine,
        firewall_audit_store=None,
        *,
        acrr_reader=None,
        layer1_observation_provider=None, layer3_reference_provider=None, layer4_reference_provider=None, layer5_reference_provider=None, layer6_reference_provider=None, layer7_reference_provider=None, layer8_reference_provider=None,
    ):
        self._require_methods(
            "component_manager",
            component_manager,
            ("get_component",),
        )
        self._require_methods(
            "rotation_coordinator",
            rotation_coordinator,
            ("get_all_states",),
        )
        self._require_methods(
            "cadr_engine",
            cadr_engine,
            ("get_monitoring_snapshot",),
        )

        if firewall_audit_store is not None:
            self._require_methods(
                "firewall_audit_store",
                firewall_audit_store,
                ("get_firewall_action_records",),
            )

        self.component_manager = component_manager
        self.aslfr_engine = aslfr_engine
        self.rotation_coordinator = rotation_coordinator
        self.cadr_engine = cadr_engine
        self.integration_engine = integration_engine
        self.firewall_audit_store = firewall_audit_store

        if (
            acrr_reader is not None
            and type(acrr_reader) is not ACRRMonitoringReader
        ):

            raise ValueError(
                "Invalid ACRR monitoring reader."
            )

        self._acrr_reader = acrr_reader

        self._layer1_reader = Layer1MonitoringReader(
            component_manager,
            observation_provider=layer1_observation_provider,
        )

        self._layer8_reader = Layer8MonitoringReader(
            component_manager,
            reference_provider=layer8_reference_provider,
        )

        self._layer7_reader = Layer7MonitoringReader(
            component_manager,
            reference_provider=layer7_reference_provider,
        )

        self._layer6_reader = Layer6MonitoringReader(
            component_manager,
            reference_provider=layer6_reference_provider,
        )

        self._layer5_reader = Layer5MonitoringReader(
            component_manager,
            reference_provider=layer5_reference_provider,
        )

        self._layer4_reader = Layer4MonitoringReader(
            component_manager,
            reference_provider=layer4_reference_provider,
        )

        self._layer3_reader = Layer3MonitoringReader(
            component_manager,
            reference_provider=layer3_reference_provider,
        )

        self._layer2_reader = Layer2MonitoringReader(
            component_manager,
        )

    @staticmethod
    def _require_methods(
        dependency_name: str,
        dependency: object,
        required_methods: tuple[str, ...],
    ) -> None:
        """Validate that a dependency exposes required callable methods."""

        if dependency is None:
            raise ValueError(
                f"Required dependency is missing: {dependency_name}."
            )

        for method_name in required_methods:
            if not callable(getattr(dependency, method_name, None)):
                raise ValueError(
                    f"Invalid {dependency_name}: "
                    f"missing callable method '{method_name}'."
                )

    @staticmethod
    def _timestamp() -> str:
        """Return a timezone-aware UTC collection timestamp."""

        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _value(value: Any) -> Any:
        """Convert enum-like values to their serializable values."""

        return getattr(value, "value", value)

    @staticmethod
    def _source_result(
        source_name: str,
        collector,
    ) -> dict:
        """Collect one source without hiding failures in other sources."""

        collected_at = MonitoringService._timestamp()

        try:
            data = collector()

            return {
                "source": source_name,
                "available": True,
                "collected_at": collected_at,
                "data": data,
                "error": None,
            }

        except Exception:
            return {
                "source": source_name,
                "available": False,
                "collected_at": collected_at,
                "data": None,
                "error": "MONITORING_SOURCE_UNAVAILABLE",
            }

    def get_health(self) -> dict:
        """Report monitoring-source availability."""

        sources = {
            "components": self._source_result(
                "components",
                self._collect_live_components,
            ),
            "formations": self._source_result(
                "formations",
                self._collect_formations,
            ),
            "cadr": self._source_result(
                "cadr",
                self._collect_cadr,
            ),
            "aslfr": self._source_result(
                "aslfr",
                self._collect_recovery_records,
            ),
            "events": self._source_result(
                "events",
                self._collect_outbox_status,
            ),
            "firewall_audit": self._source_result(
                "firewall_audit",
                self._collect_firewall_audit,
            ),
        }

        available = sum(
            1 for source in sources.values()
            if source["available"]
        )

        total = len(sources)

        return {
            "collected_at": self._timestamp(),
            "status": (
                "healthy"
                if available == total
                else "degraded"
                if available > 0
                else "unavailable"
            ),
            "available_sources": available,
            "total_sources": total,
            "sources": sources,
        }

    def _collect_live_components(self) -> dict:
        """
        Collect best-effort live component information.

        ComponentManager exposes a detached, synchronized component mapping.
        This collection is not an atomic snapshot of the entire runtime.
        """

        components = getattr(
            self.component_manager,
            "components",
            None,
        )

        if not isinstance(components, Mapping):
            raise RuntimeError(
                "ComponentManager live component collection is unavailable."
            )

        records = []

        for component_id, component in list(components.items()):
            records.append({
                "component_id": str(component_id),
                "layer_id": getattr(component, "layer_id", None),
                "formation": self._value(
                    getattr(component, "formation", None)
                ),
                "function": getattr(component, "function", None),
                "role": self._value(
                    getattr(component, "role", None)
                ),
                "status": self._value(
                    getattr(component, "status", None)
                ),
                "standby_for": getattr(
                    component,
                    "standby_for",
                    None,
                ),
                "config_verified": getattr(
                    component,
                    "config_verified",
                    None,
                ),
            })

        records.sort(key=lambda item: item["component_id"])

        status_counts = {}

        for record in records:
            status = str(record["status"])
            status_counts[status] = status_counts.get(status, 0) + 1

        return {
            "snapshot_type": "best_effort_live",
            "atomic": False,
            "total": len(records),
            "status_counts": status_counts,
            "components": records,
        }

    def _collect_persisted_components(self) -> dict:
        """Collect the persisted component snapshot, if configured."""

        store = getattr(
            self.component_manager,
            "event_store",
            None,
        )

        if store is None:
            raise RuntimeError(
                "No component persistence store is configured."
            )

        self._require_methods(
            "component persistence store",
            store,
            ("get_components",),
        )

        records = store.get_components()

        return {
            "snapshot_type": "persisted",
            "atomic_with_live_state": False,
            "total": len(records),
            "components": records,
        }

    def get_components(self) -> dict:
        """Return live and persisted component snapshots independently."""

        live = self._source_result(
            "live_components",
            self._collect_live_components,
        )

        persisted = self._source_result(
            "persisted_components",
            self._collect_persisted_components,
        )

        return {
            "collected_at": self._timestamp(),
            "live": live,
            "persisted": persisted,
        }

    def _collect_formations(self) -> dict:
        """Collect primary and secondary formation coordination state."""

        states = self.rotation_coordinator.get_all_states()

        if not isinstance(states, dict):
            raise RuntimeError(
                "RotationCoordinator returned an invalid state snapshot."
            )

        return states

    def get_formations(self) -> dict:
        """Return formation coordination state."""

        return self._source_result(
            "formations",
            self._collect_formations,
        )

    def _collect_cadr(self) -> dict:
        """Collect the defensive CADR monitoring snapshot."""

        snapshot = self.cadr_engine.get_monitoring_snapshot()

        if not isinstance(snapshot, dict):
            raise RuntimeError(
                "CADR Engine returned an invalid monitoring snapshot."
            )

        return snapshot

    def get_cadr(self) -> dict:
        """Return CADR strategy, assignment, and rotation information."""

        return self._source_result(
            "cadr",
            self._collect_cadr,
        )

    def _collect_recovery_records(self) -> dict:
        """Collect persisted ASLFR recovery journal records."""

        store = getattr(
            self.aslfr_engine,
            "recovery_store",
            None,
        )

        if store is None:
            raise RuntimeError(
                "No ASLFR recovery store is configured."
            )

        self._require_methods(
            "ASLFR recovery store",
            store,
            ("get_recovery_records",),
        )

        records = store.get_recovery_records()

        if not isinstance(records, list):
            raise RuntimeError(
                "Recovery store returned an invalid record collection."
            )

        unresolved_states = {
            "PREPARED",
            "REQUIRES_RECONCILIATION",
        }

        unresolved = [
            record
            for record in records
            if str(record.get("state", "")).upper()
            in unresolved_states
        ]

        state_counts = {}

        for record in records:
            state = str(record.get("state", "UNKNOWN")).upper()
            state_counts[state] = state_counts.get(state, 0) + 1

        return {
            "total_records": len(records),
            "unresolved_records": len(unresolved),
            "state_counts": state_counts,
            "records": records,
        }

    def get_aslfr(self) -> dict:
        """Return ASLFR recovery journal monitoring information."""

        return self._source_result(
            "aslfr",
            self._collect_recovery_records,
        )

    def _collect_outbox_status(self) -> dict:
        """Collect durable event-delivery statistics."""

        store = getattr(
            self.integration_engine,
            "outbox_store",
            None,
        )

        if store is None:
            raise RuntimeError(
                "No durable event outbox store is configured."
            )

        self._require_methods(
            "event outbox store",
            store,
            ("get_outbox_status",),
        )

        status = store.get_outbox_status()

        if not isinstance(status, dict):
            raise RuntimeError(
                "Event outbox returned an invalid status."
            )

        return status

    def get_events(self) -> dict:
        """Return durable event-delivery status."""

        return self._source_result(
            "events",
            self._collect_outbox_status,
        )

    def _collect_firewall_audit(self) -> dict:
        """Collect firewall action audit records without changing them."""

        if self.firewall_audit_store is None:
            raise RuntimeError(
                "No firewall audit store was supplied to MonitoringService."
            )

        records = (
            self.firewall_audit_store.get_firewall_action_records()
        )

        if not isinstance(records, list):
            raise RuntimeError(
                "Firewall audit store returned an invalid record collection."
            )

        state_counts = {}

        for record in records:
            state = str(record.get("state", "UNKNOWN")).upper()
            state_counts[state] = state_counts.get(state, 0) + 1

        return {
            "total_records": len(records),
            "state_counts": state_counts,
            "records": records,
        }

    def get_audit(self) -> dict:
        """Return read-only firewall audit history."""

        return self._source_result(
            "firewall_audit",
            self._collect_firewall_audit,
        )

    def get_overview(self) -> dict:
        """Collect the main monitoring sections independently."""

        return {
            "collected_at": self._timestamp(),
            "components": self.get_components(),
            "formations": self.get_formations(),
            "aslfr": self.get_aslfr(),
            "cadr": self.get_cadr(),
            "events": self.get_events(),
            "firewall_audit": self.get_audit(),
        }


    def get_acrr(self) -> dict:
        """Collect historical ACRR monitoring without authorization.

        ACRR availability is independent of legacy health
        accounting. Reader failures are sanitized.
        """

        error = "ACRR_READER_NOT_CONFIGURED"

        if self._acrr_reader is not None:

            try:

                return self._acrr_reader.snapshot()

            except Exception:

                # Do not expose exception text, database
                # locations or private runtime information.

                error = "ACRR_SNAPSHOT_UNAVAILABLE"

        return {
            "collected_at": self._timestamp(),
            "read_only": True,
            "classification": "HISTORICAL_MONITORING",
            "operational_authorization": False,
            "evidence_authentication_performed": False,
            "approval_authentication_performed": False,
            "available_sources": 0,
            "total_sources": 5,
            "sources": {
                name: {
                    "status": "unavailable",
                    "data": None,
                    "error": error,
                }
                for name in (
                    "remediations",
                    "verification_evidence",
                    "approvals",
                    "ownership",
                    "orchestration",
                )
            },
        }

    def get_layer1(self) -> dict:
        """Return read-only Layer 1 advisory observations."""

        return self._layer1_reader.snapshot()

    def get_layer2(self) -> dict:
        """Return read-only Layer 2 monitoring reports."""

        return self._layer2_reader.snapshot()

    def get_layer3(self) -> dict:
        """Return read-only Layer 3 advisory monitoring."""
        return self._layer3_reader.snapshot()

    def get_layer4(self) -> dict:
        """Return read-only Layer 4 advisory monitoring."""
        return self._layer4_reader.snapshot()

    def get_layer5(self) -> dict:
        """Return read-only Layer 5 advisory monitoring."""
        return self._layer5_reader.snapshot()

    def get_layer6(self) -> dict:
        """Return read-only Layer 6 advisory monitoring."""
        return self._layer6_reader.snapshot()

    def get_layer7(self) -> dict:
        """Return read-only Layer 7 advisory monitoring."""
        return self._layer7_reader.snapshot()

    def get_layer8(self) -> dict:
        """Return read-only Layer 8 advisory monitoring."""
        return self._layer8_reader.snapshot()
