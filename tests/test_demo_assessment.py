"""Authenticated synthetic security assessment regression."""

import pytest

from backend.app.demo_runtime import (
    create_demonstration_runtime,
)

from backend.app.core.demo_service import (
    DemonstrationService,
)

from backend.app.core.demo_assessment import (
    execute_laboratory_assessment,
)

from backend.app.core.component_manager import (
    ComponentStatus,
)

from backend.app.models.acrr_models import (
    RemediationState,
    VerificationOutcome,
    VerificationType,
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
def test_complete_authenticated_assessment(
    demo,
    formation,
):
    result = DemonstrationService(
        demo
    ).run_assessment(formation)

    assert result.laboratory_state == "ASSESSMENT_VALIDATED"
    assert result.classification == "SYNTHETIC_LABORATORY"
    assert result.operational_authorization is False
    assert result.trust_restored is False
    assert result.formation == formation

    assert result.passed_categories == 6
    assert result.total_categories == 6

    assert set(dict(result.category_outcomes)) == {
        item.value for item in VerificationType
    }

    assert set(dict(result.category_outcomes).values()) == {
        VerificationOutcome.PASSED.value
    }

    assert len(result.authenticated_result_ids) == 6
    assert len(set(result.authenticated_result_ids)) == 6

    assert all(
        len(value) == 64
        for value in result.authenticated_result_ids
    )


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_failed_verification_blocks_completion(
    demo,
    formation,
):
    result = DemonstrationService(
        demo
    ).run_assessment(
        formation,
        simulate_verification_failure=True,
    )

    assert result.laboratory_state == "ASSESSMENT_FAILED"
    assert result.passed_categories == 5
    assert result.total_categories == 6
    assert result.operational_authorization is False
    assert result.trust_restored is False

    outcomes = dict(result.category_outcomes)

    assert outcomes[
        VerificationType.CONFIGURATION_INTEGRITY.value
    ] != VerificationOutcome.PASSED.value

    target = demo.runtime.component_manager.get_component_snapshot(
        result.component_id
    )

    assert target.status is ComponentStatus.FENCED
    assert target.config_verified is False


@pytest.mark.parametrize(
    "failed",
    [False, True],
)
def test_assessment_preserves_durable_boundary(
    demo,
    failed,
):
    result = DemonstrationService(
        demo
    ).run_assessment(
        "primary",
        simulate_verification_failure=failed,
    )

    store = demo.runtime.event_store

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

    assert result.component_status == "fenced"


def test_duplicate_assessment_rejected(demo):
    service = DemonstrationService(demo)

    service.run_assessment("primary")

    with pytest.raises(RuntimeError):
        service.run_assessment("secondary")


def test_invalid_failure_option_rejected(demo):
    with pytest.raises(ValueError):
        DemonstrationService(
            demo
        ).run_assessment(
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
        execute_laboratory_assessment(
            other,
            recovery,
        )


def test_operational_trust_override_rejected(demo):
    result = DemonstrationService(
        demo
    ).run_assessment("primary")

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
