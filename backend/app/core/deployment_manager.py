
import re

from backend.app.core.component_manager import (
    ComponentManager,
    SecurityComponent,
    Formation,
    ComponentRole,
    ComponentStatus,
)
from backend.app.core.layer_registry import LAYER_REGISTRY


class DeploymentManager:
    """
    Simulate deployment of VYURAX primary and secondary formations.

    Each security layer receives one active and one standby
    component in each formation.

    All components are registered as one atomic batch.
    """

    def __init__(self, component_manager: ComponentManager):
        if not isinstance(component_manager, ComponentManager):
            raise TypeError(
                "A valid ComponentManager instance is required."
            )

        self.component_manager = component_manager

    @staticmethod
    def _get_function_id(layer_name: str) -> str:
        """Convert a canonical layer name into a stable function ID."""

        return re.sub(
            r"[^a-z0-9]+",
            "_",
            layer_name.lower(),
        ).strip("_")

    def build_deployment_plan(
        self,
    ) -> tuple[SecurityComponent, ...]:
        """
        Construct the complete 32-component deployment plan.

        No components are registered or persisted by this method.
        """

        components = []

        formations = (
            Formation.PRIMARY,
            Formation.SECONDARY,
        )

        for formation in formations:
            formation_name = formation.value.upper()

            for layer_id, layer_name in LAYER_REGISTRY.items():
                function_id = self._get_function_id(layer_name)

                active_id = (
                    f"L{layer_id}-{formation_name}-ACTIVE"
                )

                standby_id = (
                    f"L{layer_id}-{formation_name}-STANDBY"
                )

                active = SecurityComponent(
                    component_id=active_id,
                    layer_id=layer_id,
                    formation=formation,
                    function=function_id,
                    role=ComponentRole.ACTIVE,
                    status=ComponentStatus.HEALTHY,
                    standby_for=None,
                    config_verified=True,
                )

                standby = SecurityComponent(
                    component_id=standby_id,
                    layer_id=layer_id,
                    formation=formation,
                    function=function_id,
                    role=ComponentRole.STANDBY,
                    status=ComponentStatus.HEALTHY,
                    standby_for=active_id,
                    config_verified=True,
                )

                components.extend((active, standby))

        plan = tuple(components)

        self._validate_deployment_plan(plan)

        return plan

    @staticmethod
    def _validate_deployment_plan(
        components: tuple[SecurityComponent, ...],
    ) -> None:
        """Validate deployment completeness and component relationships."""

        expected_count = len(LAYER_REGISTRY) * 2 * 2

        if len(components) != expected_count:
            raise ValueError(
                "Deployment plan must contain exactly 32 components."
            )

        component_map = {}

        for component in components:
            ComponentManager._validate_component(component)

            if component.component_id in component_map:
                raise ValueError(
                    f"Duplicate deployment component ID: "
                    f"{component.component_id}"
                )

            component_map[component.component_id] = component

        for formation in (
            Formation.PRIMARY,
            Formation.SECONDARY,
        ):
            formation_name = formation.value.upper()

            for layer_id, layer_name in LAYER_REGISTRY.items():
                function_id = DeploymentManager._get_function_id(
                    layer_name
                )

                active_id = (
                    f"L{layer_id}-{formation_name}-ACTIVE"
                )

                standby_id = (
                    f"L{layer_id}-{formation_name}-STANDBY"
                )

                active = component_map.get(active_id)
                standby = component_map.get(standby_id)

                if active is None or standby is None:
                    raise ValueError(
                        "Deployment plan has incomplete layer coverage."
                    )

                if (
                    active.layer_id != layer_id
                    or standby.layer_id != layer_id
                    or active.formation != formation
                    or standby.formation != formation
                ):
                    raise ValueError(
                        "Deployment component has incorrect layer "
                        "or formation assignment."
                    )

                if (
                    active.role != ComponentRole.ACTIVE
                    or standby.role != ComponentRole.STANDBY
                ):
                    raise ValueError(
                        "Deployment component has an incorrect role."
                    )

                if standby.standby_for != active.component_id:
                    raise ValueError(
                        "Standby ownership does not match its active."
                    )

                if (
                    active.function != function_id
                    or standby.function != function_id
                ):
                    raise ValueError(
                        "Deployment component has an incorrect "
                        "security function."
                    )

                if (
                    active.status != ComponentStatus.HEALTHY
                    or standby.status != ComponentStatus.HEALTHY
                    or not active.config_verified
                    or not standby.config_verified
                ):
                    raise ValueError(
                        "Initial deployment components must be healthy "
                        "with verified configurations."
                    )

    def deploy(self) -> tuple[SecurityComponent, ...]:
        """
        Validate and atomically register the complete deployment.

        Persistence failures or duplicate registrations are propagated
        without reporting a successful deployment.
        """

        deployment_plan = self.build_deployment_plan()

        self.component_manager.register_many(
            deployment_plan
        )

        return deployment_plan

