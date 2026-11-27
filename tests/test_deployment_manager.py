
import pytest

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
)
from backend.app.core.deployment_manager import DeploymentManager
from backend.app.core.layer_registry import LAYER_REGISTRY
from backend.app.core.event_store import EventStore

@pytest.fixture
def component_manager():
    return ComponentManager()


@pytest.fixture
def deployment_manager(component_manager):
    return DeploymentManager(component_manager)


def test_deployment_plan_contains_exactly_32_components(
    deployment_manager,
):
    plan = deployment_manager.build_deployment_plan()

    assert len(plan) == 32


def test_deployment_plan_contains_both_formations(
    deployment_manager,
):
    plan = deployment_manager.build_deployment_plan()

    primary = [
        component for component in plan
        if component.formation == Formation.PRIMARY
    ]

    secondary = [
        component for component in plan
        if component.formation == Formation.SECONDARY
    ]

    assert len(primary) == 16
    assert len(secondary) == 16


def test_each_layer_has_one_active_and_one_standby_per_formation(
    deployment_manager,
):
    plan = deployment_manager.build_deployment_plan()

    for formation in Formation:
        for layer_id in LAYER_REGISTRY:
            components = [
                component for component in plan
                if component.formation == formation
                and component.layer_id == layer_id
            ]

            assert len(components) == 2

            assert sum(
                component.role == ComponentRole.ACTIVE
                for component in components
            ) == 1

            assert sum(
                component.role == ComponentRole.STANDBY
                for component in components
            ) == 1


def test_deployment_component_ids_are_unique(
    deployment_manager,
):
    plan = deployment_manager.build_deployment_plan()

    component_ids = [
        component.component_id for component in plan
    ]

    assert len(component_ids) == len(set(component_ids))


def test_standby_ownership_matches_active_component(
    deployment_manager,
):
    plan = deployment_manager.build_deployment_plan()

    component_map = {
        component.component_id: component
        for component in plan
    }

    for standby in plan:
        if standby.role != ComponentRole.STANDBY:
            continue

        active = component_map[standby.standby_for]

        assert active.role == ComponentRole.ACTIVE
        assert active.layer_id == standby.layer_id
        assert active.formation == standby.formation
        assert active.function == standby.function


def test_primary_and_secondary_component_ids_are_independent(
    deployment_manager,
):
    plan = deployment_manager.build_deployment_plan()

    primary_ids = {
        component.component_id
        for component in plan
        if component.formation == Formation.PRIMARY
    }

    secondary_ids = {
        component.component_id
        for component in plan
        if component.formation == Formation.SECONDARY
    }

    assert primary_ids.isdisjoint(secondary_ids)


def test_deployment_uses_canonical_layer_function_ids(
    deployment_manager,
):
    plan = deployment_manager.build_deployment_plan()

    for component in plan:
        expected_function = (
            LAYER_REGISTRY[component.layer_id]
            .lower()
            .replace(" ", "_")
        )

        assert component.function == expected_function


def test_all_initial_components_are_healthy_and_verified(
    deployment_manager,
):
    plan = deployment_manager.build_deployment_plan()

    for component in plan:
        assert component.status == ComponentStatus.HEALTHY
        assert component.config_verified is True


def test_build_deployment_plan_does_not_register_components(
    deployment_manager,
    component_manager,
):
    plan = deployment_manager.build_deployment_plan()

    assert len(plan) == 32
    assert component_manager.components == {}


def test_invalid_component_manager_is_rejected():
    with pytest.raises(TypeError):
        DeploymentManager(object())


def test_deploy_registers_all_32_components(
    deployment_manager,
    component_manager,
):
    deployed = deployment_manager.deploy()

    assert len(deployed) == 32
    assert len(component_manager.components) == 32


def test_deploy_registers_all_16_components_per_formation(
    deployment_manager,
    component_manager,
):
    deployment_manager.deploy()

    for formation in Formation:
        registered = [
            component
            for component in component_manager.components.values()
            if component.formation == formation
        ]

        assert len(registered) == 16


def test_deploy_authorizes_every_standby(
    deployment_manager,
    component_manager,
):
    deployment_manager.deploy()

    for component in component_manager.components.values():
        if component.role != ComponentRole.ACTIVE:
            continue

        standby = component_manager.get_authorized_standby(
            component.component_id
        )

        assert standby.role == ComponentRole.STANDBY
        assert standby.standby_for == component.component_id


def test_repeated_deployment_is_rejected_without_modifying_registry(
    deployment_manager,
    component_manager,
):
    deployment_manager.deploy()

    original_components = dict(component_manager.components)

    with pytest.raises(ValueError, match="already registered"):
        deployment_manager.deploy()

    assert component_manager.components == original_components
    assert len(component_manager.components) == 32


def test_deploy_persists_all_32_components(tmp_path):
    event_store = EventStore(tmp_path / "deployment.db")
    component_manager = ComponentManager(event_store)
    deployment_manager = DeploymentManager(component_manager)

    deployment_manager.deploy()

    persisted = event_store.get_components()

    assert len(persisted) == 32


def test_deployment_can_be_restored_from_persistence(tmp_path):
    event_store = EventStore(tmp_path / "deployment.db")
    original_manager = ComponentManager(event_store)
    deployment_manager = DeploymentManager(original_manager)

    deployment_manager.deploy()

    restored_manager = ComponentManager(event_store)
    restored_manager.load_persisted_components()

    assert len(restored_manager.components) == 32

    for component_id, component in original_manager.components.items():
        assert component_id in restored_manager.components
        assert restored_manager.components[component_id] == component


def test_deployment_persistence_failure_does_not_register_components(
    tmp_path,
    monkeypatch,
):
    event_store = EventStore(tmp_path / "deployment.db")
    component_manager = ComponentManager(event_store)
    deployment_manager = DeploymentManager(component_manager)

    def fail_persistence(*args, **kwargs):
        raise RuntimeError("Simulated deployment persistence failure")

    monkeypatch.setattr(
        event_store,
        "store_components",
        fail_persistence,
    )

    with pytest.raises(
        RuntimeError,
        match="Simulated deployment persistence failure",
    ):
        deployment_manager.deploy()

    assert component_manager.components == {}
    assert event_store.get_components() == []


def test_primary_standbys_never_reference_secondary_actives(
    deployment_manager,
):
    plan = deployment_manager.build_deployment_plan()

    component_map = {
        component.component_id: component
        for component in plan
    }

    for standby in plan:
        if (
            standby.formation != Formation.PRIMARY
            or standby.role != ComponentRole.STANDBY
        ):
            continue

        active = component_map[standby.standby_for]

        assert active.formation == Formation.PRIMARY


def test_secondary_standbys_never_reference_primary_actives(
    deployment_manager,
):
    plan = deployment_manager.build_deployment_plan()

    component_map = {
        component.component_id: component
        for component in plan
    }

    for standby in plan:
        if (
            standby.formation != Formation.SECONDARY
            or standby.role != ComponentRole.STANDBY
        ):
            continue

        active = component_map[standby.standby_for]

        assert active.formation == Formation.SECONDARY

