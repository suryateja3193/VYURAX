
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
    return create_app(monitoring_service)


@pytest.fixture
def configured_client(configured_app):
    return TestClient(configured_app)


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
        "Monitoring service is not configured."
    )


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


def test_application_factory_does_not_create_runtime_engines():
    application = create_app()

    assert application.state.monitoring_service is None
