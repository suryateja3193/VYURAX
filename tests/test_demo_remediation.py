"""Laboratory evidence and remediation regression."""

from dataclasses import replace

import pytest

from backend.app.demo_runtime import (
    create_demonstration_runtime,
)

from backend.app.core.demo_service import (
    DemonstrationService,
)

from backend.app.core.demo_remediation import (
    execute_laboratory_remediation,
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
def test_complete_simulated_remediation(demo, formation):
    result = DemonstrationService(
        demo
    ).run_remediation(formation)

    assert result.laboratory_state == "REMEDIATION_VALIDATED"
    assert result.classification == "SYNTHETIC_LABORATORY"
    assert result.operational_authorization is False
    assert result.trust_restored is False
    assert result.formation == formation
    assert result.component_status == "fenced"
    assert result.durable_remediation_state == "PREPARED"

    assert len(result.evidence_ids) == 2
    assert len(set(result.evidence_ids)) == 2

    assert len(result.evidence_custody_heads) == 2

    assert all(
        len(value) == 64
        for value in result.evidence_ids
        + result.evidence_custody_heads
    )

    assert (
        result.original_configuration_digest
        != result.restored_configuration_digest
    )

    assert len(result.remediation_plan_id) == 64
    assert len(result.remediation_receipt_id) == 64
    assert len(result.remediation_observation_id) == 64


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_remediation_durable_boundary(demo, formation):
    result = DemonstrationService(
        demo
    ).run_remediation(formation)

    store = EventStore(demo.database_path)

    record = store.get_remediation_record(
        result.remediation_id
    )

    assert record.state is RemediationState.PREPARED

    assert store.get_operation_restrictions(
        result.component_id
    ) == {result.component_id}

    history = store.get_remediation_history(
        result.remediation_id
    )

    assert len(history) == 1
    assert history[0]["new_state"] == "PREPARED"

    manager = demo.runtime.component_manager

    target = manager.get_component_snapshot(
        result.component_id
    )

    partner = manager.get_component_snapshot(
        record.active_component_id
    )

    assert target.status is ComponentStatus.FENCED
    assert target.config_verified is False
    assert target.role is ComponentRole.STANDBY

    assert partner.status is ComponentStatus.HEALTHY
    assert partner.role is ComponentRole.ACTIVE


def test_private_evidence_repository(demo):
    result = DemonstrationService(
        demo
    ).run_remediation("primary")

    directory = (
        demo.session_root / "laboratory-evidence"
    )

    assert directory.is_dir()
    assert directory.stat().st_mode & 0o077 == 0

    database = (
        directory
        / "laboratory-forensic-evidence.sqlite3"
    )

    assert database.is_file()
    assert not database.is_symlink()

    assert database.stat().st_mode & 0o077 == 0
    assert len(result.evidence_ids) == 2


def test_duplicate_remediation_rejected(demo):
    service = DemonstrationService(demo)

    service.run_remediation("primary")

    with pytest.raises(RuntimeError):
        service.run_remediation("secondary")


def test_foreign_recovery_rejected(demo):
    recovery = DemonstrationService(
        demo
    ).run_recovery("primary")

    other = create_demonstration_runtime()

    with pytest.raises(PermissionError):
        execute_laboratory_remediation(
            other,
            recovery,
        )


def test_operational_claim_rejected(demo):
    recovery = DemonstrationService(
        demo
    ).run_recovery("primary")

    invalid = replace(
        recovery,
        operational_authorization=True,
    )

    with pytest.raises(PermissionError):
        execute_laboratory_remediation(
            demo,
            invalid,
        )


def test_trust_override_remains_blocked(demo):
    result = DemonstrationService(
        demo
    ).run_remediation("primary")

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
