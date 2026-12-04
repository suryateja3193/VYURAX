import pytest

from fastapi.testclient import TestClient

from backend.app.core.component_manager import ComponentManager
from backend.app.core.deployment_manager import DeploymentManager
from backend.app.core.event_store import EventStore
from backend.app.runtime import create_runtime_app


TEST_API_KEY = "test-runtime-monitoring-key"
TEST_EVENT_SECRET = bytes(range(32))


def configure_runtime(monkeypatch, database_path):
    monkeypatch.setenv(
        "VYURAX_MONITORING_API_KEY",
        TEST_API_KEY,
    )
    monkeypatch.setenv(
        "VYURAX_EVENT_SHARED_SECRET",
        TEST_EVENT_SECRET.hex(),
    )
    monkeypatch.setenv(
        "VYURAX_EVENT_STORE_PATH",
        str(database_path),
    )


def test_runtime_startup_builds_complete_read_only_monitoring_stack(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "runtime.db"
    configure_runtime(monkeypatch, database_path)

    application = create_runtime_app()

    with TestClient(
        application,
        headers={"X-API-Key": TEST_API_KEY},
    ) as client:
        runtime = application.state.runtime

        assert len(runtime.component_manager.components) == 32
        assert runtime.component_manager.event_store is runtime.event_store
        assert runtime.aslfr_engine.recovery_store is runtime.event_store
        assert runtime.integration_engine.outbox_store is runtime.event_store
        assert runtime.monitoring_service.firewall_audit_store is runtime.event_store

        health = client.get("/api/v1/monitoring/health")

        assert health.status_code == 200
        assert health.json()["status"] == "healthy"
        assert health.json()["available_sources"] == 6
        assert health.json()["total_sources"] == 6

        components = client.get("/api/v1/monitoring/components")

        assert components.status_code == 200
        assert components.json()["live"]["data"]["total"] == 32
        assert components.json()["persisted"]["data"]["total"] == 32

        assert runtime.rotation_coordinator.get_state(
            "primary"
        ).current_layer == 1

        assert runtime.rotation_coordinator.get_state(
            "secondary"
        ).current_layer == 8

        assert runtime.cadr_engine.rotation_history == []
        assert runtime.aslfr_engine.recovery_log == []
        assert runtime.integration_engine.delivered_event_ids == set()

    assert application.state.runtime is None
    assert application.state.monitoring_service is None
    assert application.state.monitoring_api_key is None


def test_runtime_monitoring_endpoints_reject_missing_api_key(
    tmp_path,
    monkeypatch,
):
    configure_runtime(
        monkeypatch,
        tmp_path / "authenticated-runtime.db",
    )

    application = create_runtime_app()

    with TestClient(application) as client:
        response = client.get("/api/v1/monitoring/health")

        assert response.status_code == 401


def test_runtime_startup_fails_when_configuration_is_missing(
    monkeypatch,
):
    monkeypatch.delenv(
        "VYURAX_MONITORING_API_KEY",
        raising=False,
    )
    monkeypatch.delenv(
        "VYURAX_EVENT_SHARED_SECRET",
        raising=False,
    )
    monkeypatch.delenv(
        "VYURAX_EVENT_STORE_PATH",
        raising=False,
    )

    application = create_runtime_app()

    with pytest.raises(
        RuntimeError,
        match="VYURAX_MONITORING_API_KEY must be configured",
    ):
        with TestClient(application):
            pass


def test_runtime_refuses_incomplete_persisted_deployment(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "incomplete-runtime.db"

    store = EventStore(database_path)
    manager = ComponentManager(event_store=store)
    plan = DeploymentManager(manager).build_deployment_plan()
    manager.register_many(plan[:1])

    configure_runtime(monkeypatch, database_path)
    application = create_runtime_app()

    with pytest.raises(
        RuntimeError,
        match="Persisted deployment is incomplete or inconsistent",
    ):
        with TestClient(application):
            pass

def test_runtime_restart_restores_persisted_component_state(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "restart-runtime.db"
    configure_runtime(monkeypatch, database_path)

    first_application = create_runtime_app()

    with TestClient(first_application) as first_client:
        assert first_client.get(
            "/api/v1/monitoring/health",
            headers={"X-API-Key": TEST_API_KEY},
        ).status_code == 200

        runtime = first_application.state.runtime
        component = runtime.component_manager.get_component(
            "L1-PRIMARY-ACTIVE"
        )

        from backend.app.core.component_manager import ComponentStatus

        component.status = ComponentStatus.DEGRADED

        assert runtime.event_store.store_component(
            component,
            allow_update=True,
        ) is True

    second_application = create_runtime_app()

    with TestClient(second_application) as second_client:
        runtime = second_application.state.runtime

        restored = runtime.component_manager.get_component(
            "L1-PRIMARY-ACTIVE"
        )

        assert restored.status == ComponentStatus.DEGRADED
        assert len(runtime.component_manager.components) == 32

        health = second_client.get(
            "/api/v1/monitoring/health",
            headers={"X-API-Key": TEST_API_KEY},
        )

        assert health.status_code == 200
        assert health.json()["status"] == "healthy"


def test_runtime_restart_accepts_persisted_successful_failover(
    tmp_path,
    monkeypatch,
):
    from backend.app.core.component_manager import ComponentStatus

    database_path = tmp_path / "failover-restart-runtime.db"
    configure_runtime(monkeypatch, database_path)

    first_application = create_runtime_app()

    with TestClient(first_application) as first_client:
        assert first_client.get(
            "/api/v1/monitoring/health",
            headers={"X-API-Key": TEST_API_KEY},
        ).status_code == 200

        runtime = first_application.state.runtime
        active_id = "L1-PRIMARY-ACTIVE"

        active = runtime.component_manager.get_component(active_id)

        assert active.status is ComponentStatus.HEALTHY
        assert active.component_generation == 0

        failed = runtime.component_manager.update_component_status(
            active_id,
            ComponentStatus.UNAVAILABLE,
            expected_generation=active.component_generation,
        )

        assert failed.status is ComponentStatus.UNAVAILABLE
        assert failed.component_generation == 1

        assert runtime.component_manager.get_component_snapshot(
            active_id
        ) == failed

        persisted = runtime.event_store.get_components(active_id)

        assert len(persisted) == 1
        assert persisted[0]["status"] == "unavailable"
        assert persisted[0]["component_generation"] == 1

        assert active.status is ComponentStatus.HEALTHY
        assert active.component_generation == 0

        replacement = runtime.aslfr_engine.failover(
            active_id,
            health_check=lambda component: True,
        )

        old_active = runtime.component_manager.get_component(active_id)

        assert replacement.role.value == "active"
        assert old_active.role.value == "standby"
        assert old_active.standby_for == replacement.component_id

        assert old_active.component_generation == 2
        assert replacement.component_generation == 1

        committed_rows = {
            row["component_id"]: row
            for row in runtime.event_store.get_components()
        }

        assert len(committed_rows) == 32

        assert committed_rows[active_id]["component_generation"] == 2

        assert (
            committed_rows[replacement.component_id]["component_generation"]
            == 1
        )

        assert committed_rows[active_id]["role"] == "standby"

        assert (
            committed_rows[replacement.component_id]["role"]
            == "active"
        )

    second_application = create_runtime_app()

    with TestClient(second_application) as second_client:
        runtime = second_application.state.runtime

        restored_old_active = runtime.component_manager.get_component(
            active_id
        )
        restored_replacement = runtime.component_manager.get_component(
            replacement.component_id
        )

        assert restored_old_active.role.value == "standby"
        assert restored_old_active.standby_for == replacement.component_id
        assert restored_replacement.role.value == "active"
        assert restored_replacement.standby_for is None

        assert restored_old_active == old_active
        assert restored_replacement == replacement

        assert restored_old_active is not old_active
        assert restored_replacement is not replacement

        assert restored_old_active.component_generation == 2
        assert restored_replacement.component_generation == 1

        assert {
            row["component_id"]: row
            for row in runtime.event_store.get_components()
        } == committed_rows

        health = second_client.get(
            "/api/v1/monitoring/health",
            headers={"X-API-Key": TEST_API_KEY},
        )

        assert health.status_code == 200
        assert health.json()["status"] == "healthy"


@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/v1/monitoring/health",
        "/api/v1/monitoring/overview",
        "/api/v1/monitoring/components",
        "/api/v1/monitoring/formations",
        "/api/v1/monitoring/aslfr",
        "/api/v1/monitoring/cadr",
        "/api/v1/monitoring/events",
        "/api/v1/monitoring/audit",
    ],
)
def test_all_runtime_monitoring_endpoints_require_api_key(
    endpoint,
    tmp_path,
    monkeypatch,
):
    configure_runtime(
        monkeypatch,
        tmp_path / "endpoint-authentication.db",
    )

    application = create_runtime_app()

    with TestClient(application) as client:
        unauthenticated = client.get(endpoint)
        authenticated = client.get(
            endpoint,
            headers={"X-API-Key": TEST_API_KEY},
        )

        assert unauthenticated.status_code == 401
        assert authenticated.status_code == 200


def test_runtime_accepts_absolute_database_path(tmp_path):
    from backend.app.runtime import _resolve_database_path

    database_path = tmp_path / "accepted.db"

    assert _resolve_database_path(database_path) == database_path


def test_runtime_rejects_relative_database_path():
    from backend.app.runtime import _resolve_database_path

    with pytest.raises(
        RuntimeError,
        match="must be an absolute path",
    ):
        _resolve_database_path("data/runtime.db")


def test_runtime_rejects_in_memory_database_path():
    from backend.app.runtime import _resolve_database_path

    with pytest.raises(
        RuntimeError,
        match="requires persistent SQLite storage",
    ):
        _resolve_database_path(":memory:")


@pytest.mark.parametrize("database_path", ["", "   ", None])
def test_runtime_rejects_empty_database_path(
    database_path,
    monkeypatch,
):
    from backend.app.runtime import _resolve_database_path

    monkeypatch.delenv(
        "VYURAX_EVENT_STORE_PATH",
        raising=False,
    )

    with pytest.raises(
        RuntimeError,
        match="must specify a persistent database path",
    ):
        _resolve_database_path(database_path)


def test_runtime_accepts_valid_event_shared_secret():
    from backend.app.runtime import _resolve_event_secret

    assert _resolve_event_secret(TEST_EVENT_SECRET) == TEST_EVENT_SECRET


def test_runtime_rejects_short_event_shared_secret():
    from backend.app.runtime import _resolve_event_secret

    with pytest.raises(
        RuntimeError,
        match="at least 32 bytes",
    ):
        _resolve_event_secret(b"short")


def test_runtime_rejects_malformed_hex_event_secret(monkeypatch):
    from backend.app.runtime import _resolve_event_secret

    monkeypatch.setenv(
        "VYURAX_EVENT_SHARED_SECRET",
        "not-valid-hex",
    )

    with pytest.raises(
        RuntimeError,
        match="must be a hexadecimal secret",
    ):
        _resolve_event_secret(None)


def test_runtime_rejects_missing_event_shared_secret(monkeypatch):
    from backend.app.runtime import _resolve_event_secret

    monkeypatch.delenv(
        "VYURAX_EVENT_SHARED_SECRET",
        raising=False,
    )

    with pytest.raises(
        RuntimeError,
        match="at least 32 bytes",
    ):
        _resolve_event_secret(None)


def test_runtime_accepts_monitoring_api_key_without_modifying_it():
    from backend.app.runtime import _resolve_monitoring_api_key

    key = "  runtime-key-with-intentional-spaces  "

    assert _resolve_monitoring_api_key(key) == key


def test_runtime_rejects_missing_monitoring_api_key(monkeypatch):
    from backend.app.runtime import _resolve_monitoring_api_key

    monkeypatch.delenv(
        "VYURAX_MONITORING_API_KEY",
        raising=False,
    )

    with pytest.raises(
        RuntimeError,
        match="must be configured",
    ):
        _resolve_monitoring_api_key(None)


@pytest.mark.parametrize("key", ["", "   "])
def test_runtime_rejects_empty_monitoring_api_key(key):
    from backend.app.runtime import _resolve_monitoring_api_key

    with pytest.raises(
        RuntimeError,
        match="must be configured",
    ):
        _resolve_monitoring_api_key(key)
