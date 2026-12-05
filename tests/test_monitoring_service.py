
import pytest

from types import SimpleNamespace

from backend.app.core.monitoring_service import MonitoringService


class FakeComponentManager:
    def __init__(self):
        self.components = {
            "primary-firewall": SimpleNamespace(
                layer_id=1,
                formation="primary",
                function="external_perimeter_defense",
                role="active",
                status="healthy",
                standby_for=None,
                config_verified=True,
            )
        }
        self.event_store = None

    def get_component(self, component_id):
        return self.components[component_id]


class FakeRecoveryStore:
    def get_recovery_records(self):
        return [
            {"recovery_id": "recovery-001", "state": "COMPLETED"},
            {"recovery_id": "recovery-002", "state": "PREPARED"},
            {
                "recovery_id": "recovery-003",
                "state": "REQUIRES_RECONCILIATION",
            },
        ]


class FakeOutboxStore:
    def get_outbox_status(self):
        return {
            "pending": 2,
            "delivered": 5,
        }


class FakeFirewallAuditStore:
    def get_firewall_action_records(self):
        return [
            {"action_id": "action-001", "state": "PROPOSED"},
            {"action_id": "action-002", "state": "DENIED"},
            {"action_id": "action-003", "state": "APPLIED"},
        ]


class FakeASLFREngine:
    def __init__(self):
        self.recovery_store = FakeRecoveryStore()

    def failover(self):
        raise AssertionError("Monitoring must not trigger failover.")


class FakeRotationCoordinator:
    def get_all_states(self):
        return {
            "primary": {
                "formation": "primary",
                "direction": "clockwise",
                "current_layer": 1,
                "layer_sequence": list(range(1, 9)),
                "cycle_count": 0,
            },
            "secondary": {
                "formation": "secondary",
                "direction": "anticlockwise",
                "current_layer": 8,
                "layer_sequence": list(range(8, 0, -1)),
                "cycle_count": 0,
            },
        }


class FakeCADREngine:
    def get_monitoring_snapshot(self):
        return {
            "strategies": [],
            "active_assignments": [],
            "rotation_history": [],
            "rotation_history_total": 0,
            "rotation_history_truncated": False,
        }


class FakeIntegrationEngine:
    def __init__(self):
        self.outbox_store = FakeOutboxStore()

    def propagate_pending_events(self):
        raise AssertionError(
            "Monitoring must not propagate events."
        )


@pytest.fixture
def monitoring_dependencies():
    return {
        "component_manager": FakeComponentManager(),
        "aslfr_engine": FakeASLFREngine(),
        "rotation_coordinator": FakeRotationCoordinator(),
        "cadr_engine": FakeCADREngine(),
        "integration_engine": FakeIntegrationEngine(),
    }


@pytest.fixture
def monitoring_service(monitoring_dependencies):
    return MonitoringService(**monitoring_dependencies)


def test_monitoring_service_initializes(monitoring_service):
    assert isinstance(monitoring_service, MonitoringService)


def test_monitoring_rejects_missing_dependencies(
    monitoring_dependencies,
):
    monitoring_dependencies["cadr_engine"] = None

    with pytest.raises(
        ValueError,
        match="cadr_engine",
    ):
        MonitoringService(**monitoring_dependencies)


def test_monitoring_rejects_invalid_dependency_methods(
    monitoring_dependencies,
):
    monitoring_dependencies["rotation_coordinator"] = object()

    with pytest.raises(
        ValueError,
        match="rotation_coordinator",
    ):
        MonitoringService(**monitoring_dependencies)


def test_live_component_snapshot_is_labeled_best_effort(
    monitoring_service,
):
    result = monitoring_service.get_components()

    assert result["live"]["available"] is True

    live_data = result["live"]["data"]

    assert live_data["snapshot_type"] == "best_effort_live"
    assert live_data["atomic"] is False
    assert live_data["total"] == 1

    component = live_data["components"][0]

    assert component["component_id"] == "primary-firewall"
    assert component["layer_id"] == 1
    assert component["status"] == "healthy"


def test_formation_snapshot_reports_both_formations(
    monitoring_service,
):
    result = monitoring_service.get_formations()

    assert result["available"] is True

    formations = result["data"]

    assert formations["primary"]["current_layer"] == 1
    assert formations["secondary"]["current_layer"] == 8


def test_aslfr_snapshot_identifies_unresolved_recoveries(
    monitoring_service,
):
    result = monitoring_service.get_aslfr()

    assert result["available"] is True

    recovery = result["data"]

    assert recovery["total_records"] == 3
    assert recovery["unresolved_records"] == 2
    assert recovery["state_counts"]["COMPLETED"] == 1
    assert recovery["state_counts"]["PREPARED"] == 1
    assert (
        recovery["state_counts"]["REQUIRES_RECONCILIATION"] == 1
    )


def test_cadr_snapshot_uses_monitoring_interface(
    monitoring_service,
):
    result = monitoring_service.get_cadr()

    assert result["available"] is True
    assert result["data"]["strategies"] == []
    assert result["data"]["rotation_history_total"] == 0


def test_event_snapshot_reports_durable_outbox(
    monitoring_service,
):
    result = monitoring_service.get_events()

    assert result["available"] is True
    assert result["data"]["pending"] == 2
    assert result["data"]["delivered"] == 5


def test_firewall_audit_is_read_only(
    monitoring_dependencies,
):
    audit_store = FakeFirewallAuditStore()

    service = MonitoringService(
        **monitoring_dependencies,
        firewall_audit_store=audit_store,
    )

    result = service.get_audit()

    assert result["available"] is True
    assert result["data"]["total_records"] == 3
    assert result["data"]["state_counts"]["PROPOSED"] == 1
    assert result["data"]["state_counts"]["DENIED"] == 1
    assert result["data"]["state_counts"]["APPLIED"] == 1


def test_missing_firewall_audit_store_is_reported_unavailable(
    monitoring_service,
):
    result = monitoring_service.get_audit()

    assert result["available"] is False
    assert result["data"] is None
    assert result["error"] == "MONITORING_SOURCE_UNAVAILABLE"


def test_health_reports_available_and_unavailable_sources(
    monitoring_service,
):
    result = monitoring_service.get_health()

    assert result["status"] == "degraded"
    assert result["total_sources"] == 6
    assert result["available_sources"] == 5
    assert result["sources"]["firewall_audit"]["available"] is False


def test_overview_collects_monitoring_sections(
    monitoring_dependencies,
):
    service = MonitoringService(
        **monitoring_dependencies,
        firewall_audit_store=FakeFirewallAuditStore(),
    )

    result = service.get_overview()

    assert result["components"]["live"]["available"] is True
    assert result["formations"]["available"] is True
    assert result["aslfr"]["available"] is True
    assert result["cadr"]["available"] is True
    assert result["events"]["available"] is True
    assert result["firewall_audit"]["available"] is True


def test_monitoring_does_not_trigger_security_operations(
    monitoring_dependencies,
):
    service = MonitoringService(
        **monitoring_dependencies,
        firewall_audit_store=FakeFirewallAuditStore(),
    )

    service.get_overview()
    service.get_health()

    # The fake operational methods deliberately raise if invoked.
    assert True


@pytest.mark.parametrize(
    ("collector", "source"),
    [
        ("_collect_live_components", "components"),
        ("_collect_formations", "formations"),
        ("_collect_cadr", "cadr"),
        ("_collect_recovery_records", "aslfr"),
        ("_collect_outbox_status", "events"),
        ("_collect_firewall_audit", "firewall_audit"),
    ],
)
def test_health_isolates_individual_source_failures(
    monitoring_dependencies,
    monkeypatch,
    collector,
    source,
):
    service = MonitoringService(
        **monitoring_dependencies,
        firewall_audit_store=FakeFirewallAuditStore(),
    )

    def fail_collection():
        raise RuntimeError(f"Injected {source} failure")

    monkeypatch.setattr(service, collector, fail_collection)

    result = service.get_health()

    failed_source = result["sources"][source]

    assert failed_source["available"] is False
    assert failed_source["data"] is None
    assert failed_source["error"] == "MONITORING_SOURCE_UNAVAILABLE"
    assert f"Injected {source} failure" not in str(failed_source)

    for name, source_result in result["sources"].items():
        if name != source:
            assert source_result["available"] is True

    assert result["status"] == "degraded"
    assert result["available_sources"] == 5
    assert result["total_sources"] == 6


def test_overview_preserves_other_sections_when_one_source_fails(
    monitoring_dependencies,
    monkeypatch,
):
    service = MonitoringService(
        **monitoring_dependencies,
        firewall_audit_store=FakeFirewallAuditStore(),
    )

    def fail_formations():
        raise RuntimeError("Injected formation collection failure")

    monkeypatch.setattr(
        service,
        "_collect_formations",
        fail_formations,
    )

    result = service.get_overview()

    assert result["formations"]["available"] is False
    assert result["formations"]["error"] == (
        "MONITORING_SOURCE_UNAVAILABLE"
    )
    assert "Injected formation collection failure" not in str(result)

    assert result["components"]["live"]["available"] is True
    assert result["aslfr"]["available"] is True
    assert result["cadr"]["available"] is True
    assert result["events"]["available"] is True
    assert result["firewall_audit"]["available"] is True
