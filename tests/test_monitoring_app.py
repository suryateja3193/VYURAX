import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.main import create_app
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
def monitoring_service():
    return MonitoringService(
        component_manager=FakeComponentManager(),
        aslfr_engine=FakeASLFREngine(),
        rotation_coordinator=FakeRotationCoordinator(),
        cadr_engine=FakeCADREngine(),
        integration_engine=FakeIntegrationEngine(),
        firewall_audit_store=FakeFirewallAuditStore(),
    )


@pytest.fixture
def configured_app(monitoring_service):
    return create_app(
        monitoring_service=monitoring_service,
        monitoring_api_key=TEST_API_KEY,
    )


@pytest.fixture
def configured_client(configured_app):
    return TestClient(
        configured_app,
        headers={"X-API-Key": TEST_API_KEY},
    )


def test_application_is_fastapi_instance():
    application = create_app()

    assert isinstance(application, FastAPI)
    assert application.title == "VYURAX Monitoring API"


def test_dashboard_is_served(configured_client):
    response = configured_client.get("/")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "VYURAX" in response.text
    assert "Refresh Monitoring" in response.text


def test_unconfigured_application_returns_503():
    application = create_app()
    client = TestClient(application)

    response = client.get("/api/v1/monitoring/health")

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Monitoring API authentication is not configured."
    )


@pytest.mark.parametrize("endpoint", MONITORING_ENDPOINTS)
def test_configured_monitoring_endpoints(
    configured_client,
    endpoint,
):
    response = configured_client.get(endpoint)

    assert response.status_code == 200
    assert isinstance(response.json(), dict)


def test_configured_application_health(configured_client):
    response = configured_client.get(
        "/api/v1/monitoring/health"
    )

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_application_rejects_invalid_monitoring_service():
    with pytest.raises(
        TypeError,
        match="monitoring_service must be a MonitoringService instance",
    ):
        create_app(object())


def test_application_rejects_empty_monitoring_api_key():
    with pytest.raises(
        ValueError,
        match="monitoring_api_key must be a non-empty string",
    ):
        create_app(monitoring_api_key="")


def test_application_factory_does_not_create_runtime_engines(monkeypatch):
    monkeypatch.delenv("VYURAX_MONITORING_API_KEY", raising=False)

    application = create_app()

    assert application.state.monitoring_service is None
    assert application.state.monitoring_api_key is None


def test_environment_api_key_configuration(monkeypatch, monitoring_service):
    monkeypatch.setenv("VYURAX_MONITORING_API_KEY", TEST_API_KEY)

    application = create_app(monitoring_service=monitoring_service)
    client = TestClient(
        application,
        headers={"X-API-Key": TEST_API_KEY},
    )

    response = client.get("/api/v1/monitoring/health")

    assert response.status_code == 200


def test_explicit_api_key_overrides_environment(
    monkeypatch,
    monitoring_service,
):
    monkeypatch.setenv(
        "VYURAX_MONITORING_API_KEY",
        "environment-key",
    )

    application = create_app(
        monitoring_service=monitoring_service,
        monitoring_api_key=TEST_API_KEY,
    )

    client = TestClient(
        application,
        headers={"X-API-Key": TEST_API_KEY},
    )

    response = client.get("/api/v1/monitoring/health")

    assert response.status_code == 200
