import pytest

from backend.app.core.event_store import EventStore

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


def test_component_registration_persists_to_event_store(tmp_path):
    store = EventStore(tmp_path / "component_manager.db")
    manager = ComponentManager(event_store=store)

    component = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    manager.register(component)

    records = store.get_components()

    assert len(records) == 1
    assert records[0]["component_id"] == "L1-PRIMARY-FW-01"
    assert records[0]["role"] == "active"


def test_registration_rejects_component_id_already_in_event_store(
    tmp_path,
):
    store = EventStore(tmp_path / "duplicate_component.db")

    first_manager = ComponentManager(event_store=store)

    original = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    first_manager.register(original)

    second_manager = ComponentManager(event_store=store)

    replacement = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "replacement_firewall",
        ComponentRole.ACTIVE,
    )

    with pytest.raises(ValueError, match="already registered"):
        second_manager.register(replacement)

    persisted = store.get_components("L1-PRIMARY-FW-01")

    assert len(persisted) == 1
    assert persisted[0]["function"] == "external_firewall"


def test_components_restore_after_manager_restart(tmp_path):
    database_path = tmp_path / "component_restart.db"

    first_store = EventStore(database_path)
    first_manager = ComponentManager(event_store=first_store)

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

    first_manager.register(active)
    first_manager.register(standby)

    second_store = EventStore(database_path)
    second_manager = ComponentManager(event_store=second_store)

    restored_count = second_manager.load_persisted_components()

    assert restored_count == 2

    restored_active = second_manager.get_component(
        "L1-PRIMARY-FW-01"
    )
    restored_standby = second_manager.get_component(
        "L1-PRIMARY-FW-02"
    )

    assert restored_active.role == ComponentRole.ACTIVE
    assert restored_standby.role == ComponentRole.STANDBY
    assert restored_standby.standby_for == "L1-PRIMARY-FW-01"
    assert restored_standby.config_verified is True

    assert second_manager.validate_standby_pair(
        restored_active.component_id,
        restored_standby.component_id,
    )


def test_restored_verified_standby_is_authorized(tmp_path):
    store = EventStore(tmp_path / "authorized_standby.db")
    manager = ComponentManager(event_store=store)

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

    restored_manager = ComponentManager(
        event_store=EventStore(tmp_path / "authorized_standby.db")
    )
    restored_manager.load_persisted_components()

    selected = restored_manager.get_authorized_standby(
        "L1-PRIMARY-FW-01"
    )

    assert selected.component_id == "L1-PRIMARY-FW-02"


def test_restore_failure_does_not_partially_modify_registry(
    tmp_path,
    monkeypatch,
):
    store = EventStore(tmp_path / "atomic_restore.db")
    manager = ComponentManager(event_store=store)

    valid_record = {
        "component_id": "L1-PRIMARY-FW-01",
        "layer_id": 1,
        "formation": "primary",
        "function": "external_firewall",
        "role": "active",
        "status": "healthy",
        "standby_for": None,
        "config_verified": False,
    }

    invalid_record = {
        "component_id": "L1-PRIMARY-FW-02",
        "layer_id": 1,
        "formation": "invalid_formation",
        "function": "external_firewall",
        "role": "active",
        "status": "healthy",
        "standby_for": None,
        "config_verified": False,
    }

    monkeypatch.setattr(
        store,
        "get_components",
        lambda: [valid_record, invalid_record],
    )

    with pytest.raises(ValueError):
        manager.load_persisted_components()

    assert manager.components == {}


def test_load_persisted_components_requires_event_store():
    manager = ComponentManager()

    with pytest.raises(RuntimeError, match="EventStore is required"):
        manager.load_persisted_components()


def test_register_many_adds_all_components(manager):
    active = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
        config_verified=True,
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

    manager.register_many([active, standby])

    assert len(manager.components) == 2
    assert manager.get_component(active.component_id) == active
    assert manager.get_component(standby.component_id) == standby


def test_register_many_rejects_duplicate_ids_without_partial_registration(
    manager,
):
    active = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    duplicate = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    with pytest.raises(ValueError, match="Duplicate component ID"):
        manager.register_many([active, duplicate])

    assert manager.components == {}


def test_register_many_does_not_update_memory_when_persistence_fails(
    tmp_path,
    monkeypatch,
):
    event_store = EventStore(tmp_path / "batch_registration.db")
    manager = ComponentManager(event_store=event_store)

    active = create_component(
        "L1-PRIMARY-FW-01",
        1,
        Formation.PRIMARY,
        "external_firewall",
        ComponentRole.ACTIVE,
    )

    def fail_batch(*args, **kwargs):
        raise RuntimeError("Simulated persistence failure.")

    monkeypatch.setattr(event_store, "store_components", fail_batch)

    with pytest.raises(RuntimeError, match="Simulated persistence failure"):
        manager.register_many([active])

    assert manager.components == {}
    assert event_store.get_components() == []

