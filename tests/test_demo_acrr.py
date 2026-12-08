"""Simulation-only ACRR containment regression."""

from dataclasses import replace

import pytest

from backend.app.demo_runtime import (
    create_demonstration_runtime,
)

from backend.app.core.demo_service import (
    DemonstrationService,
)

from backend.app.core.demo_acrr import (
    execute_laboratory_quarantine,
)

from backend.app.core.component_manager import (
    ComponentStatus,
    ComponentRole,
)

from backend.app.models.acrr_models import (
    RemediationState,
)

from backend.app.core.event_store import EventStore

from backend.app.core.quarantine_policy import (
    REQUIRED_RESTRICTIONS,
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
def test_single_trigger_containment(demo, formation):
    service = DemonstrationService(demo)

    result = service.run_containment(formation)

    assert result.laboratory_state == "CONTAINMENT_VALIDATED"
    assert result.classification == "SYNTHETIC_LABORATORY"
    assert result.operational_authorization is False
    assert result.trust_restored is False
    assert result.formation == formation
    assert result.component_status == "fenced"
    assert result.durable_remediation_state == "PREPARED"

    assert set(result.restrictions) == {
        item.value for item in REQUIRED_RESTRICTIONS
    }

    assert len(result.receipt_id) == 64
    assert len(result.observation_id) == 64

    runtime = demo.runtime

    component = runtime.component_manager.get_component_snapshot(
        result.component_id
    )

    assert component.status is ComponentStatus.FENCED
    assert component.role is ComponentRole.STANDBY
    assert component.config_verified is False

    record = runtime.event_store.get_remediation_record(
        result.remediation_id
    )

    assert record.state is RemediationState.PREPARED

    assert runtime.event_store.get_operation_restrictions(
        result.component_id
    ) == {result.component_id}


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_containment_durable_readback(demo, formation):
    result = DemonstrationService(
        demo
    ).run_containment(formation)

    store = EventStore(demo.database_path)

    record = store.get_remediation_record(
        result.remediation_id
    )

    assert record.state is RemediationState.PREPARED
    assert record.recovery_id == result.recovery_id

    assert store.get_operation_restrictions(
        result.component_id
    ) == {result.component_id}

    history = store.get_remediation_history(
        result.remediation_id
    )

    assert len(history) == 1
    assert history[0]["new_state"] == "PREPARED"


def test_duplicate_containment_rejected(demo):
    recovery = DemonstrationService(
        demo
    ).run_recovery("primary")

    execute_laboratory_quarantine(
        demo,
        recovery,
    )

    with pytest.raises(PermissionError):
        execute_laboratory_quarantine(
            demo,
            recovery,
        )


def test_wrong_recovery_identity_rejected(demo):
    recovery = DemonstrationService(
        demo
    ).run_recovery("primary")

    invalid = replace(
        recovery,
        recovery_id="unknown-recovery",
    )

    with pytest.raises(PermissionError):
        execute_laboratory_quarantine(
            demo,
            invalid,
        )


def test_operational_authority_claim_rejected(demo):
    recovery = DemonstrationService(
        demo
    ).run_recovery("primary")

    invalid = replace(
        recovery,
        operational_authorization=True,
    )

    with pytest.raises(PermissionError):
        execute_laboratory_quarantine(
            demo,
            invalid,
        )


def test_foreign_runtime_recovery_rejected(demo):
    recovery = DemonstrationService(
        demo
    ).run_recovery("primary")

    other = create_demonstration_runtime()

    with pytest.raises(PermissionError):
        execute_laboratory_quarantine(
            other,
            recovery,
        )


def test_ordinary_trust_restoration_remains_blocked(demo):
    result = DemonstrationService(
        demo
    ).run_containment("primary")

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
