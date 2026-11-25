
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

    def __init__(self):
        self.components: dict[str, SecurityComponent] = {}

    def register(self, component: SecurityComponent) -> None:
        """Register a uniquely identified security component."""

        if component.component_id in self.components:
            raise ValueError(
                f"Component already registered: "
                f"{component.component_id}"
            )

        if not 1 <= component.layer_id <= 8:
            raise ValueError("Layer ID must be between 1 and 8.")

        if not component.component_id.strip():
            raise ValueError("Component ID cannot be empty.")

        if not component.function.strip():
            raise ValueError("Component function cannot be empty.")

        if component.role == ComponentRole.ACTIVE:
            if component.standby_for is not None:
                raise ValueError(
                    "An active component cannot declare standby_for."
                )

        if component.role == ComponentRole.STANDBY:
            if not component.standby_for:
                raise ValueError(
                    "A standby must identify the component it replaces."
                )

        self.components[component.component_id] = component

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
