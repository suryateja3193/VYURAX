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


TEST_API_KEY = "test-vyurax-monitoring-key"

MONITORING_ENDPOINTS = [
    "/api/v1/monitoring/health",
    "/api/v1/monitoring/overview",
    "/api/v1/monitoring/components",
    "/api/v1/monitoring/formations",
    "/api/v1/monitoring/aslfr",
    "/api/v1/monitoring/cadr",
    "/api/v1/monitoring/events",
    "/api/v1/monitoring/audit",
]


@pytest.fixture
def api_app():
    app = FastAPI()
    app.include_router(router)

    app.state.monitoring_api_key = TEST_API_KEY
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
    return TestClient(
        api_app,
        headers={"X-API-Key": TEST_API_KEY},
    )


@pytest.mark.parametrize("endpoint", MONITORING_ENDPOINTS)
def test_monitoring_get_endpoints_return_success(client, endpoint):
    response = client.get(endpoint)

    assert response.status_code == 200
    assert isinstance(response.json(), dict)


@pytest.mark.parametrize("endpoint", MONITORING_ENDPOINTS)
def test_monitoring_endpoints_reject_missing_api_key(api_app, endpoint):
    unauthenticated_client = TestClient(api_app)

    response = unauthenticated_client.get(endpoint)

    assert response.status_code == 401
    assert response.json()["detail"] == (
        "Invalid or missing monitoring API key."
    )


@pytest.mark.parametrize("endpoint", MONITORING_ENDPOINTS)
def test_monitoring_endpoints_reject_invalid_api_key(api_app, endpoint):
    invalid_client = TestClient(
        api_app,
        headers={"X-API-Key": "incorrect-test-key"},
    )

    response = invalid_client.get(endpoint)

    assert response.status_code == 401
    assert response.json()["detail"] == (
        "Invalid or missing monitoring API key."
    )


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
    app.state.monitoring_api_key = TEST_API_KEY

    client = TestClient(
        app,
        headers={"X-API-Key": TEST_API_KEY},
    )

    response = client.get("/api/v1/monitoring/health")

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Monitoring service is not configured."
    )


def test_monitoring_authentication_unconfigured_returns_503(api_app):
    api_app.state.monitoring_api_key = None

    client = TestClient(
        api_app,
        headers={"X-API-Key": TEST_API_KEY},
    )

    response = client.get("/api/v1/monitoring/health")

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Monitoring API authentication is not configured."
    )


def test_monitoring_api_rejects_write_methods(client):
    base = "/api/v1/monitoring"

    for method in ("post", "put", "patch", "delete"):
        response = getattr(client, method)(f"{base}/health")

        assert response.status_code == 405

def test_monitoring_health_api_reports_degraded_source(
    client,
    api_app,
):
    service = api_app.state.monitoring_service

    def fail_cadr():
        raise RuntimeError("Injected CADR API failure")

    service._collect_cadr = fail_cadr

    response = client.get("/api/v1/monitoring/health")

    assert response.status_code == 200

    result = response.json()

    assert result["status"] == "degraded"
    assert result["available_sources"] == 5
    assert result["total_sources"] == 6
    assert result["sources"]["cadr"]["available"] is False
    assert result["sources"]["cadr"]["error"] == (
        "MONITORING_SOURCE_UNAVAILABLE"
    )
    assert "Injected CADR API failure" not in response.text
