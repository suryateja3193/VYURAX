
import pytest

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)
from backend.app.core.aslfr_engine import ASLFREngine


def create_test_engine(
    active_status=ComponentStatus.UNAVAILABLE,
    standby_verified=True,
):
    manager = ComponentManager()

    active = SecurityComponent(
        component_id="primary_firewall",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.ACTIVE,
        status=active_status,
        config_verified=True,
    )

    standby = SecurityComponent(
        component_id="primary_firewall_standby",
        layer_id=1,
        formation=Formation.PRIMARY,
        function="firewall",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="primary_firewall",
        config_verified=standby_verified,
    )

    manager.register(active)
    manager.register(standby)

    return manager, ASLFREngine(manager)


def test_successful_failover():
    manager, engine = create_test_engine()

    replacement = engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    assert replacement.role == ComponentRole.ACTIVE

    old_component = manager.get_component("primary_firewall")

    assert old_component.role == ComponentRole.STANDBY
    assert old_component.standby_for == replacement.component_id

    assert engine.recovery_log[-1]["outcome"] == "SUCCESS"


def test_compromised_component_is_fenced():
    manager, engine = create_test_engine(
        active_status=ComponentStatus.COMPROMISED
    )

    engine.failover(
        "primary_firewall",
        health_check=lambda component: True,
    )

    old_component = manager.get_component("primary_firewall")

    assert old_component.status == ComponentStatus.FENCED


def test_unverified_standby_is_rejected():
    _, engine = create_test_engine(
        standby_verified=False
    )

    with pytest.raises(RuntimeError):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: True,
        )


def test_failed_health_check_rolls_back_promotion():
    manager, engine = create_test_engine()

    with pytest.raises(RuntimeError):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: False,
        )

    standby = manager.get_component("primary_firewall_standby")

    assert standby.role == ComponentRole.STANDBY
    assert standby.standby_for == "primary_firewall"

    assert engine.recovery_log[-1]["outcome"] == "FAILED"


def test_degraded_component_does_not_trigger_failover():
    _, engine = create_test_engine(
        active_status=ComponentStatus.DEGRADED
    )

    with pytest.raises(ValueError):
        engine.failover(
            "primary_firewall",
            health_check=lambda component: True,
        )

