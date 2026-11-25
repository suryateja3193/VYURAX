
import pytest

from backend.app.core.component_manager import (
    ComponentManager,
    SecurityComponent,
    Formation,
    ComponentRole,
    ComponentStatus,
)


@pytest.fixture
def manager():
    return ComponentManager()


def create_component(
    component_id,
    layer_id,
    formation,
    function,
    role,
    standby_for=None,
    config_verified=False,
):
    return SecurityComponent(
        component_id=component_id,
        layer_id=layer_id,
        formation=formation,
        function=function,
        role=role,
        status=ComponentStatus.HEALTHY,
        standby_for=standby_for,
        config_verified=config_verified,
    )


def test_register_primary_firewall(manager):
    firewall = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    manager.register(firewall)

    assert manager.get_component(
        "L1-PRIMARY-FW-01"
    ) == firewall


def test_valid_same_layer_standby(manager):
    active = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    standby = create_component(
        "L1-PRIMARY-FW-02",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.STANDBY,
        standby_for="L1-PRIMARY-FW-01",
        config_verified=True,
    )

    manager.register(active)
    manager.register(standby)

    assert manager.validate_standby_pair(
        active.component_id,
        standby.component_id,
    )


def test_cross_layer_recovery_is_rejected(manager):
    active = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    invalid_standby = create_component(
        "L2-PRIMARY-FW-02",
        2,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.STANDBY,
        standby_for="L1-PRIMARY-FW-01",
        config_verified=True,
    )

    manager.register(active)
    manager.register(invalid_standby)

    with pytest.raises(ValueError, match="Cross-layer"):
        manager.validate_standby_pair(
            active.component_id,
            invalid_standby.component_id,
        )


def test_cross_formation_recovery_is_rejected(manager):
    active = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    invalid_standby = create_component(
        "L1-SECONDARY-FW-02",
        1,
        Formation.SECONDARY,
        "external_firewall",
        ComponentRole.STANDBY,
        standby_for="L1-PRIMARY-FW-01",
        config_verified=True,
    )

    manager.register(active)
    manager.register(invalid_standby)

    with pytest.raises(ValueError, match="Cross-formation"):
        manager.validate_standby_pair(
            active.component_id,
            invalid_standby.component_id,
        )


def test_unverified_standby_is_not_selected(manager):
    active = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    standby = create_component(
        "L1-PRIMARY-FW-02",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.STANDBY,
        standby_for="L1-PRIMARY-FW-01",
        config_verified=False,
    )

    manager.register(active)
    manager.register(standby)

    with pytest.raises(RuntimeError, match="No eligible"):
        manager.get_authorized_standby(active.component_id)


def test_verified_standby_is_selected(manager):
    active = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    standby = create_component(
        "L1-PRIMARY-FW-02",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.STANDBY,
        standby_for="L1-PRIMARY-FW-01",
        config_verified=True,
    )

    manager.register(active)
    manager.register(standby)

    selected = manager.get_authorized_standby(
        active.component_id
    )

    assert selected.component_id == standby.component_id


def test_duplicate_component_registration_is_rejected(manager):
    component = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    manager.register(component)

    with pytest.raises(ValueError, match="already registered"):
        manager.register(component)

