
import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.api.monitoring import router
from backend.app.core.monitoring_service import MonitoringService

from tests.test_monitoring_service import (
    FakeComponentManager,
    FakeASLFREngine,
    FakeRotationCoordinator,
    FakeCADREngine,
    FakeIntegrationEngine,
    FakeFirewallAuditStore,
)


@pytest.fixture
def api_app():
    app = FastAPI()
    app.include_router(router)

    app.state.monitoring_service = MonitoringService(
        component_manager=FakeComponentManager(),
        aslfr_engine=FakeASLFREngine(),
        rotation_coordinator=FakeRotationCoordinator(),
        cadr_engine=FakeCADREngine(),
        integration_engine=FakeIntegrationEngine(),
        firewall_audit_store=FakeFirewallAuditStore(),
    )

    return app


@pytest.fixture
def client(api_app):
    return TestClient(api_app)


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
def test_monitoring_get_endpoints_return_success(
    client,
    endpoint,
):
    response = client.get(endpoint)

    assert response.status_code == 200
    assert isinstance(response.json(), dict)


def test_monitoring_health_endpoint(client):
    response = client.get("/api/v1/monitoring/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_monitoring_overview_endpoint(client):
    response = client.get("/api/v1/monitoring/overview")

    assert response.status_code == 200

    result = response.json()

    assert result["components"]["live"]["available"] is True
    assert result["formations"]["available"] is True
    assert result["aslfr"]["available"] is True
    assert result["cadr"]["available"] is True
    assert result["events"]["available"] is True
    assert result["firewall_audit"]["available"] is True


def test_monitoring_components_endpoint(client):
    response = client.get("/api/v1/monitoring/components")

    assert response.status_code == 200

    result = response.json()

    assert result["live"]["data"]["total"] == 1
    assert (
        result["live"]["data"]["components"][0]["component_id"]
        == "primary-firewall"
    )


def test_monitoring_aslfr_endpoint(client):
    response = client.get("/api/v1/monitoring/aslfr")

    assert response.status_code == 200
    assert response.json()["data"]["unresolved_records"] == 2


def test_monitoring_events_endpoint(client):
    response = client.get("/api/v1/monitoring/events")

    assert response.status_code == 200
    assert response.json()["data"]["pending"] == 2
    assert response.json()["data"]["delivered"] == 5


def test_monitoring_audit_endpoint(client):
    response = client.get("/api/v1/monitoring/audit")

    assert response.status_code == 200
    assert response.json()["data"]["total_records"] == 3


def test_monitoring_service_unconfigured_returns_503():
    app = FastAPI()
    app.include_router(router)

    client = TestClient(app)

    response = client.get("/api/v1/monitoring/health")

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Monitoring service is not configured."
    )


def test_monitoring_api_rejects_write_methods(client):
    base = "/api/v1/monitoring"

    for method in ("post", "put", "patch", "delete"):
        response = getattr(client, method)(f"{base}/health")

        assert response.status_code == 405
