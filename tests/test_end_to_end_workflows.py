import json
from datetime import datetime, timezone

from backend.app.core.aslfr_engine import ASLFREngine
from backend.app.core.cadr_engine import CADREngine, DefensiveStrategy
from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
)
from backend.app.core.deployment_manager import DeploymentManager
from backend.app.core.event_exchange import EventExchange
from backend.app.core.event_manager import EventManager
from backend.app.core.event_store import EventStore
from backend.app.core.integration_engine import IntegrationEngine
from backend.app.core.monitoring_service import MonitoringService
from backend.app.core.policy_validator import PolicyRule, PolicyValidator
from backend.app.core.rotation_coordinator import RotationCoordinator
from backend.app.core.suricata_adapter import SuricataTelemetryAdapter


def test_complete_vyurax_end_to_end_workflow(tmp_path):
    # ---------------------------------------------------------
    # 1. Shared durable persistence and 32-component deployment
    # ---------------------------------------------------------
    store = EventStore(tmp_path / "vyurax-e2e.db")
    component_manager = ComponentManager(event_store=store)

    deployment_manager = DeploymentManager(component_manager)
    deployed_components = deployment_manager.deploy()

    assert len(deployed_components) == 32
    for formation in (Formation.PRIMARY, Formation.SECONDARY):
        for layer_id in range(1, 9):
            pair = [
                component for component in deployed_components
                if component.layer_id == layer_id
                and component.formation == formation
            ]
            assert len(pair) == 2
            active = next(c for c in pair if c.role == ComponentRole.ACTIVE)
            standby = next(c for c in pair if c.role == ComponentRole.STANDBY)
            assert active.status == ComponentStatus.HEALTHY
            assert standby.status == ComponentStatus.HEALTHY
            assert standby.standby_for == active.component_id

    assert len(component_manager.components) == 32
    assert len(store.get_components()) == 32

    primary_active = component_manager.get_component(
        "L1-PRIMARY-ACTIVE"
    )
    primary_standby = component_manager.get_component(
        "L1-PRIMARY-STANDBY"
    )

    assert primary_active.status == ComponentStatus.HEALTHY
    assert primary_standby.status == ComponentStatus.HEALTHY
    assert primary_standby.standby_for == primary_active.component_id

    # ---------------------------------------------------------
    # 2. Configure shared event, recovery and outbox dependencies
    # ---------------------------------------------------------
    secret = b"x" * 32

    event_manager = EventManager(
        local_formation="primary",
        shared_secret=secret,
    )
    secondary_event_manager = EventManager(
        local_formation="secondary",
        shared_secret=secret,
    )

    event_exchange = EventExchange(
        primary_event_manager=event_manager,
        secondary_event_manager=secondary_event_manager,
    )

    policy_validator = PolicyValidator([
        PolicyRule(
            formation="primary",
            layer_id=1,
            allowed_enforcement_methods={"SECURE_GATEWAY"},
            required_parameters={"session_validation"},
            forbidden_parameters=set(),
        ),
    ])

    cadr_engine = CADREngine(policy_validator)
    rotation_coordinator = RotationCoordinator()

    aslfr_engine = ASLFREngine(
        component_manager,
        event_manager,
        recovery_store=store,
    )

    engine = IntegrationEngine(
        component_manager=component_manager,
        aslfr_engine=aslfr_engine,
        rotation_coordinator=rotation_coordinator,
        event_manager=event_manager,
        secondary_event_manager=secondary_event_manager,
        event_exchange=event_exchange,
        cadr_engine=cadr_engine,
        policy_validator=policy_validator,
        outbox_store=store,
    )

    assert engine.outbox_store is store
    assert aslfr_engine.recovery_store is store
    assert aslfr_engine.outbox_store is store

    # ---------------------------------------------------------
    # 3. Ingest and propagate a Layer 1 Suricata alert
    # ---------------------------------------------------------
    adapter = SuricataTelemetryAdapter(
        event_manager=event_manager,
        event_store=store,
        component_manager=component_manager,
        sensor_id="suricata-primary-e2e",
        component_id="L1-PRIMARY-ACTIVE",
    )

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "alert",
        "src_ip": "192.0.2.10",
        "src_port": 45000,
        "dest_ip": "198.51.100.20",
        "dest_port": 443,
        "proto": "TCP",
        "flow_id": 123456789,
        "alert": {
            "signature_id": 100001,
            "signature": "VYURAX end-to-end test alert",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
    }

    eve_file = tmp_path / "eve.json"
    eve_file.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )

    ingestion = adapter.ingest_file(eve_file)

    assert ingestion["events_created"] == 1

    pending_before_delivery = store.get_pending_events()
    assert len(pending_before_delivery) == 1

    telemetry_event_id = pending_before_delivery[0].event_id

    telemetry_delivery = engine.propagate_pending_events()

    assert telemetry_event_id in telemetry_delivery["delivered"]
    assert telemetry_delivery["failed"] == []
    assert telemetry_event_id in secondary_event_manager.received_events
    assert store.get_pending_events() == []

    # ---------------------------------------------------------
    # 4. Inject a controlled Layer 1 failure and perform ASLFR
    # ---------------------------------------------------------
    primary_active.status = ComponentStatus.UNAVAILABLE

    assert store.store_component(primary_active) is True

    replacement = engine.request_failover(
        primary_active.component_id,
        health_check=lambda component: (
            component.status == ComponentStatus.HEALTHY
            and component.config_verified is True
        ),
    )

    assert replacement.component_id == primary_standby.component_id
    assert replacement.role == ComponentRole.ACTIVE
    assert replacement.status == ComponentStatus.HEALTHY

    assert primary_active.role == ComponentRole.STANDBY
    assert primary_active.status == ComponentStatus.UNAVAILABLE

    completed_recoveries = store.get_recovery_records(
        state="COMPLETED"
    )

    assert len(completed_recoveries) == 1
    assert completed_recoveries[0]["state"] == "COMPLETED"

    persisted_active = {
        record["component_id"]: record
        for record in store.get_components()
    }

    assert persisted_active["L1-PRIMARY-ACTIVE"]["status"] == "unavailable"
    assert persisted_active["L1-PRIMARY-STANDBY"]["role"] == "active"

    # Deliver the authenticated ASLFR event to the secondary formation.
    failover_delivery = engine.propagate_pending_events()

    assert failover_delivery["failed"] == []
    assert len(failover_delivery["delivered"]) >= 1

    # ---------------------------------------------------------
    # 5. Execute a policy-approved CADR strategy rotation
    # ---------------------------------------------------------
    first_strategy = DefensiveStrategy(
        strategy_id="e2e-primary-layer1-strategy-a",
        layer_id=1,
        formation="primary",
        enforcement_method="SECURE_GATEWAY",
        parameters={"session_validation": True},
        verified=True,
    )

    second_strategy = DefensiveStrategy(
        strategy_id="e2e-primary-layer1-strategy-b",
        layer_id=1,
        formation="primary",
        enforcement_method="SECURE_GATEWAY",
        parameters={"session_validation": True},
        verified=True,
    )

    cadr_engine.register_strategy(first_strategy)
    cadr_engine.register_strategy(second_strategy)

    cadr_engine.activate_initial_strategy(first_strategy.strategy_id)

    rotated_strategy = engine.rotate_strategy(
        first_strategy.strategy_id,
        second_strategy.strategy_id,
        health_check=lambda strategy: strategy.verified is True,
    )

    assert rotated_strategy.strategy_id == second_strategy.strategy_id

    cadr_snapshot = cadr_engine.get_monitoring_snapshot()

    assert len(cadr_snapshot["rotation_history"]) >= 1
    assert cadr_snapshot["rotation_history"][-1]["success"] is True

    # ---------------------------------------------------------
    # 6. Advance both logical formations independently
    # ---------------------------------------------------------
    assert engine.advance_formation("primary") == 2
    assert engine.advance_formation("secondary") == 7

    formation_states = rotation_coordinator.get_all_states()

    assert formation_states["primary"]["current_layer"] == 2
    assert formation_states["secondary"]["current_layer"] == 7
    assert formation_states["primary"]["direction"] == "clockwise"
    assert formation_states["secondary"]["direction"] == "anticlockwise"

    # ---------------------------------------------------------
    # 7. Verify all monitoring sources after the workflow
    # ---------------------------------------------------------
    monitoring = MonitoringService(
        component_manager=component_manager,
        aslfr_engine=aslfr_engine,
        rotation_coordinator=rotation_coordinator,
        cadr_engine=cadr_engine,
        integration_engine=engine,
        firewall_audit_store=store,
    )

    health = monitoring.get_health()

    assert health["status"] == "healthy"
    assert health["available_sources"] == health["total_sources"] == 6

    assert all(
        source["available"]
        for source in health["sources"].values()
    )

    recovery_monitoring = monitoring.get_aslfr()
    assert recovery_monitoring["available"] is True
    assert recovery_monitoring["data"]["state_counts"]["COMPLETED"] == 1
    assert recovery_monitoring["data"]["unresolved_records"] == 0

    event_monitoring = monitoring.get_events()
    assert event_monitoring["available"] is True
    assert event_monitoring["data"]["pending"] == 0
    assert event_monitoring["data"]["delivered"] >= 2

    cadr_monitoring = monitoring.get_cadr()
    assert cadr_monitoring["available"] is True

    formation_monitoring = monitoring.get_formations()
    assert formation_monitoring["available"] is True
    assert formation_monitoring["data"]["primary"]["current_layer"] == 2
    assert formation_monitoring["data"]["secondary"]["current_layer"] == 7

    overview = monitoring.get_overview()

    assert overview["components"]["live"]["available"] is True
    assert overview["components"]["persisted"]["available"] is True

    # ---------------------------------------------------------
    # 8. Restore all components from durable persistence
    # ---------------------------------------------------------
    restored_manager = ComponentManager(event_store=store)

    restored_count = restored_manager.load_persisted_components()

    assert restored_count == 32
    assert len(restored_manager.components) == 32

    restored_active = restored_manager.get_component(
        "L1-PRIMARY-ACTIVE"
    )
    restored_replacement = restored_manager.get_component(
        "L1-PRIMARY-STANDBY"
    )

    assert restored_active.status == ComponentStatus.UNAVAILABLE
    assert restored_active.role == ComponentRole.STANDBY

    assert restored_replacement.status == ComponentStatus.HEALTHY
    assert restored_replacement.role == ComponentRole.ACTIVE

    assert restored_replacement.formation == Formation.PRIMARY
