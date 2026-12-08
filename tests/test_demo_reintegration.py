"""Complete synthetic recovery and security boundary tests."""

import pytest

from backend.app.demo_runtime import (
    create_demonstration_runtime,
)

from backend.app.core.demo_service import (
    DemonstrationService,
)

from backend.app.core.demo_reintegration import (
    execute_complete_laboratory_recovery,
    SimulatedReintegrationAdapter,
)

from backend.app.core.component_manager import (
    ComponentStatus,
    ComponentRole,
)

from backend.app.core.event_store import EventStore

from backend.app.models.acrr_models import (
    RemediationState,
)


@pytest.fixture
def demo(tmp_path, monkeypatch):
    home = tmp_path / "private-home"
    home.mkdir(mode=0o700)

    monkeypatch.setenv("HOME", str(home))

    monkeypatch.delenv(
        "VYURAX_EVENT_STORE_PATH",
        raising=False,
    )

    return create_demonstration_runtime()


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_complete_laboratory_recovery(demo, formation):
    result = DemonstrationService(
        demo
    ).run_complete_recovery(formation)

    assert result.laboratory_state == (
        "LABORATORY_RECOVERY_COMPLETED"
    )

    assert result.classification == "SYNTHETIC_LABORATORY"
    assert result.formation == formation
    assert result.passed_categories == 6
    assert result.total_categories == 6

    assert result.laboratory_reintegration_validated is True
    assert result.laboratory_resource_status == "healthy"
    assert result.laboratory_resource_role == "standby"

    assert result.approval_operator_id == (
        "demo-approval-operator"
    )

    assert len(result.reintegration_plan_id) == 64
    assert len(result.authorization_id) == 64
    assert len(result.reintegration_receipt_id) == 64

    assert result.duration_ns > 0

    assert result.durable_component_status == "fenced"
    assert result.durable_remediation_state == "PREPARED"
    assert result.operational_authorization is False
    assert result.operational_trust_restored is False


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_failed_assessment_prevents_reintegration(
    demo,
    formation,
    monkeypatch,
):
    def forbidden(*args, **kwargs):
        pytest.fail(
            "Reintegration adapter executed after failed assessment."
        )

    monkeypatch.setattr(
        SimulatedReintegrationAdapter,
        "execute",
        forbidden,
    )

    result = DemonstrationService(
        demo
    ).run_complete_recovery(
        formation,
        simulate_verification_failure=True,
    )

    assert result.laboratory_state == "ASSESSMENT_FAILED"
    assert result.passed_categories == 5
    assert result.total_categories == 6

    assert result.laboratory_resource_status == "fenced"
    assert result.laboratory_reintegration_validated is False

    assert result.approval_operator_id is None
    assert result.reintegration_plan_id is None
    assert result.authorization_id is None
    assert result.reintegration_receipt_id is None

    assert result.operational_trust_restored is False


@pytest.mark.parametrize(
    "failed",
    [False, True],
)
def test_durable_security_boundary(demo, failed):
    result = DemonstrationService(
        demo
    ).run_complete_recovery(
        "primary",
        simulate_verification_failure=failed,
    )

    manager = demo.runtime.component_manager

    target = manager.get_component_snapshot(
        result.component_id
    )

    active = manager.get_component_snapshot(
        result.active_component_id
    )

    assert target.status is ComponentStatus.FENCED
    assert target.role is ComponentRole.STANDBY
    assert target.config_verified is False

    assert active.status is ComponentStatus.HEALTHY
    assert active.role is ComponentRole.ACTIVE

    store = EventStore(demo.database_path)

    record = store.get_remediation_record(
        result.remediation_id
    )

    assert record.state is RemediationState.PREPARED

    assert store.get_operation_restrictions(
        result.component_id
    ) == {result.component_id}

    assert len(
        store.get_remediation_history(
            result.remediation_id
        )
    ) == 1


def test_duplicate_complete_recovery_rejected(demo):
    service = DemonstrationService(demo)

    service.run_complete_recovery("primary")

    with pytest.raises(RuntimeError):
        service.run_complete_recovery("secondary")


def test_invalid_verification_option_rejected(demo):
    with pytest.raises(ValueError):
        DemonstrationService(
            demo
        ).run_complete_recovery(
            "primary",
            simulate_verification_failure="true",
        )

    assert all(
        item.status is ComponentStatus.HEALTHY
        for item in
        demo.runtime.component_manager.components.values()
    )


def test_foreign_recovery_rejected(demo):
    recovery = DemonstrationService(
        demo
    ).run_recovery("primary")

    other = create_demonstration_runtime()

    with pytest.raises(PermissionError):
        execute_complete_laboratory_recovery(
            other,
            recovery,
        )


def test_operational_trust_override_rejected(demo):
    result = DemonstrationService(
        demo
    ).run_complete_recovery("primary")

    manager = demo.runtime.component_manager

    before = manager.get_component_snapshot(
        result.component_id
    )

    with pytest.raises((ValueError, PermissionError)):
        manager.update_component_status(
            result.component_id,
            ComponentStatus.HEALTHY,
            expected_generation=before.component_generation,
        )

    assert manager.get_component_snapshot(
        result.component_id
    ) == before
