
from dataclasses import dataclass
from enum import Enum


class Formation(str, Enum):
    PRIMARY = "primary"
    SECONDARY = "secondary"


class ComponentRole(str, Enum):
    ACTIVE = "active"
    STANDBY = "standby"


class ComponentStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    SUSPECTED_COMPROMISE = "suspected_compromise"
    COMPROMISED = "compromised"
    FENCED = "fenced"


@dataclass
class SecurityComponent:
    component_id: str
    layer_id: int
    formation: Formation
    function: str
    role: ComponentRole
    status: ComponentStatus
    standby_for: str | None = None
    config_verified: bool = False


class ComponentManager:
    """
    Manage VYURAX security components.

    Supports optional durable component registration and restoration
    through EventStore while preserving in-memory operation.
    """

    def __init__(self, event_store=None):
        self.components: dict[str, SecurityComponent] = {}
        self.event_store = event_store

    @staticmethod
    def _validate_component(component: SecurityComponent) -> None:
        if not isinstance(component, SecurityComponent):
            raise TypeError("Expected a SecurityComponent instance.")

        if (
            not isinstance(component.component_id, str)
            or not component.component_id.strip()
            or component.component_id != component.component_id.strip()
        ):
            raise ValueError("Invalid component ID.")

        if (
            isinstance(component.layer_id, bool)
            or not isinstance(component.layer_id, int)
            or not 1 <= component.layer_id <= 8
        ):
            raise ValueError("Layer ID must be between 1 and 8.")

        if not isinstance(component.formation, Formation):
            raise ValueError("Invalid component formation.")

        if not isinstance(component.function, str) or not component.function.strip():
            raise ValueError("Component function cannot be empty.")

        if not isinstance(component.role, ComponentRole):
            raise ValueError("Invalid component role.")

        if not isinstance(component.status, ComponentStatus):
            raise ValueError("Invalid component status.")

        if not isinstance(component.config_verified, bool):
            raise ValueError("config_verified must be a boolean.")

        if component.role == ComponentRole.ACTIVE:
            if component.standby_for is not None:
                raise ValueError(
                    "An active component cannot declare standby_for."
                )

        if component.role == ComponentRole.STANDBY:
            if (
                not isinstance(component.standby_for, str)
                or not component.standby_for.strip()
            ):
                raise ValueError(
                    "A standby must identify the component it replaces."
                )

    def register(self, component: SecurityComponent) -> None:
        """Register a uniquely identified security component."""

        self._validate_component(component)

        if component.component_id in self.components:
            raise ValueError(
                f"Component already registered: {component.component_id}"
            )

        # Persist before making the component available in memory.
        if self.event_store is not None:
            persisted = self.event_store.store_component(
                component,
                allow_update=False,
            )

            if persisted is not True:
                raise RuntimeError(
                    "Component registration could not be persisted."
                )

        self.components[component.component_id] = component

    def register_many(
        self,
        components: list[SecurityComponent] | tuple[SecurityComponent, ...],
    ) -> None:
        """
        Register multiple components atomically.

        Validates the entire batch before persistence and updates
        the in-memory registry only after durable persistence succeeds.
        """

        if not isinstance(components, (list, tuple)) or not components:
            raise ValueError(
                "Components must be a non-empty list or tuple."
            )

        prepared = {}

        for component in components:
            self._validate_component(component)

            component_id = component.component_id

            if component_id in self.components:
                raise ValueError(
                    f"Component already registered: {component_id}"
                )

            if component_id in prepared:
                raise ValueError(
                    f"Duplicate component ID in batch: {component_id}"
                )

            prepared[component_id] = component

        if self.event_store is not None:
            persisted = self.event_store.store_components(
                components,
                allow_update=False,
            )

            if persisted is not True:
                raise RuntimeError(
                    "Component batch registration could not be persisted."
                )

        self.components.update(prepared)

    def load_persisted_components(self) -> int:
        """
        Restore component snapshots from EventStore.

        Existing in-memory components are not overwritten.
        Restoration is atomic with respect to the in-memory registry.
        Returns the number of restored components.
        """

        if self.event_store is None:
            raise RuntimeError(
                "EventStore is required to restore components."
            )

        records = self.event_store.get_components()
        restored_components = {}

        for record in records:
            component_id = record["component_id"]

            if (
                component_id in self.components
                or component_id in restored_components
            ):
                raise ValueError(
                    f"Component already registered: {component_id}"
                )

            component = SecurityComponent(
                component_id=component_id,
                layer_id=record["layer_id"],
                formation=Formation(record["formation"]),
                function=record["function"],
                role=ComponentRole(record["role"]),
                status=ComponentStatus(record["status"]),
                standby_for=record["standby_for"],
                config_verified=record["config_verified"],
            )

            self._validate_component(component)
            restored_components[component_id] = component

        self.components.update(restored_components)

        return len(restored_components)

    def get_component(
        self, component_id: str
    ) -> SecurityComponent:

        if component_id not in self.components:
            raise KeyError(
                f"Unknown component: {component_id}"
            )

        return self.components[component_id]

    def validate_standby_pair(
        self,
        active_id: str,
        standby_id: str
    ) -> bool:
        """
        Verify that a standby belongs to the same layer,
        formation and defensive function as its active component.
        """

        active = self.get_component(active_id)
        standby = self.get_component(standby_id)

        if active.role != ComponentRole.ACTIVE:
            raise ValueError("Source component is not active.")

        if standby.role != ComponentRole.STANDBY:
            raise ValueError("Replacement is not a standby.")

        if standby.standby_for != active.component_id:
            raise ValueError(
                "Standby is not assigned to this active component."
            )

        if active.layer_id != standby.layer_id:
            raise ValueError(
                "Cross-layer recovery is prohibited."
            )

        if active.formation != standby.formation:
            raise ValueError(
                "Cross-formation recovery is prohibited."
            )

        if active.function != standby.function:
            raise ValueError(
                "Standby function does not match active function."
            )

        return True

    def get_authorized_standby(
        self, active_id: str
    ) -> SecurityComponent:
        """
        Return the eligible, same-layer standby.
        This method does not perform actual failover.
        """

        active = self.get_component(active_id)

        if active.role != ComponentRole.ACTIVE:
            raise ValueError("Source component is not active.")

        candidates = [
            component
            for component in self.components.values()
            if component.role == ComponentRole.STANDBY
            and component.standby_for == active_id
        ]

        eligible = []

        for standby in candidates:
            if standby.status != ComponentStatus.HEALTHY:
                continue

            if not standby.config_verified:
                continue

            try:
                self.validate_standby_pair(
                    active_id, standby.component_id
                )
                eligible.append(standby)

            except ValueError:
                continue

        if len(eligible) == 0:
            raise RuntimeError(
                f"No eligible trusted standby for {active_id}"
            )

        if len(eligible) > 1:
            raise RuntimeError(
                f"Multiple eligible standbys for {active_id}; "
                "explicit selection is required."
            )

        return eligible[0]
