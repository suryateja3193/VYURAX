"""Layer 2 ACRR offline architecture regression."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.component_manager import (
    SecurityComponent,
    ComponentRole,
    ComponentStatus,
    Formation as RuntimeFormation,
)

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)

from backend.app.core.layer2_acrr_contracts import (
    MAX_GENERATION,
    RemediationContractState as State,
    remediation_reference_from_snapshots,
    assess_remediation_contract,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

AUTHORITY_FIELDS = (
    "execution_authorized",
    "remediation_authorized",
    "automatic_remediation_authorized",
    "reintegration_authorized",
    "trust_restoration_authorized",
    "quarantine_release_authorized",
    "component_mutation_authorized",
    "strategy_mutation_authorized",
    "configuration_mutation_authorized",
    "network_mutation_authorized",
    "firewall_modification_authorized",
    "communication_authorized",
    "ownership_acquisition_authorized",
    "ownership_release_authorized",
    "durable_journal_write_authorized",
    "durable_ownership_verified",
    "durable_revision_verified",
    "operational_evidence_authenticated",
    "operational_remediation_eligibility_established",
    "operational_remediation_completed",
    "live_quarantine_verified",
    "live_segmentation_verified",
)


def scenario(
    formation=RuntimeFormation.PRIMARY,
    reverse=False,
):
    prefix = "L2-"+formation.value.upper()

    active_id = prefix+("-STANDBY" if reverse else "-ACTIVE")
    target_id = prefix+("-ACTIVE" if reverse else "-STANDBY")

    active = SecurityComponent(
        component_id=active_id,
        layer_id=2,
        formation=formation,
        function="network_segmentation",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
        standby_for=None,
        config_verified=True,
        component_generation=10,
    )

    target = SecurityComponent(
        component_id=target_id,
        layer_id=2,
        formation=formation,
        function="network_segmentation",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.FENCED,
        standby_for=active_id,
        config_verified=False,
        component_generation=9,
    )

    record = RemediationRecord(
        remediation_id="remediation-001",
        recovery_id="recovery-001",
        component_id=target_id,
        active_component_id=active_id,
        formation=formation.value,
        layer_id=2,
        function="network_segmentation",
        state=RemediationState.EVIDENCE_PRESERVED,
        component_generation=9,
        active_component_generation=10,
        strategy_generation=3,
        policy_version="layer2-policy-v1",
        reason="Synthetic remediation reference",
        created_at=NOW-timedelta(seconds=20),
        updated_at=NOW-timedelta(seconds=10),
    )

    reference = remediation_reference_from_snapshots(
        record,
        target,
        active,
        configuration_sha256="a"*64,
        policy_reference_sha256="b"*64,
    )

    return {
        "record": record,
        "target": target,
        "active": active,
        "reference": reference,
        "expected_remediation_id": record.remediation_id,
        "expected_recovery_id": record.recovery_id,
        "expected_strategy_generation": record.strategy_generation,
        "expected_policy_version": record.policy_version,
        "expected_configuration_sha256": "a"*64,
        "expected_policy_reference_sha256": "b"*64,
        "evaluated_at": NOW,
    }


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_valid_remediation_reference(formation, reverse):
    value = scenario(formation, reverse)

    result = assess_remediation_contract(**value)

    assert result.state is State.CURRENT_REFERENCE
    assert result.reference_consistent
    assert result.reference == value["reference"]

    denied(result)
    denied(value["reference"])


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_compromised_target_reference(formation, reverse):
    value = scenario(formation, reverse)

    value["target"] = replace(
        value["target"],
        status=ComponentStatus.COMPROMISED,
    )

    value["reference"] = remediation_reference_from_snapshots(
        value["record"],
        value["target"],
        value["active"],
        configuration_sha256="a"*64,
        policy_reference_sha256="b"*64,
    )

    result = assess_remediation_contract(**value)

    assert result.reference_consistent
    denied(result)


def test_missing_reference():
    value = scenario()
    value["reference"] = None

    result = assess_remediation_contract(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.reference is None
    denied(result)


@pytest.mark.parametrize("participant", ("record", "target", "active"))
@pytest.mark.parametrize("layer", (1, 3, 8))
def test_invalid_layer_scope(participant, layer):
    value = scenario()

    value[participant] = replace(
        value[participant], layer_id=layer
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("participant", ("target", "active"))
def test_cross_formation_rejected(participant):
    value = scenario()

    value[participant] = replace(
        value[participant],
        formation=RuntimeFormation.SECONDARY,
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("participant", ("record", "target", "active"))
def test_function_mismatch(participant):
    value = scenario()

    value[participant] = replace(
        value[participant],
        function="external_perimeter",
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("participant,role", (
    ("target", ComponentRole.ACTIVE),
    ("active", ComponentRole.STANDBY),
))
def test_role_mismatch(participant, role):
    value = scenario()
    value[participant] = replace(value[participant], role=role)

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("assignment", (None, "different-component"))
def test_invalid_standby_assignment(assignment):
    value = scenario()

    value["target"] = replace(
        value["target"], standby_for=assignment
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("status", tuple(
    item for item in ComponentStatus
    if item not in (
        ComponentStatus.FENCED,
        ComponentStatus.COMPROMISED,
    )
))
def test_target_quarantine_required(status):
    value = scenario()

    value["target"] = replace(
        value["target"], status=status
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("status", tuple(
    item for item in ComponentStatus
    if item is not ComponentStatus.HEALTHY
))
def test_active_health_required(status):
    value = scenario()

    value["active"] = replace(
        value["active"], status=status
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("participant,verified", (
    ("target", True),
    ("active", False),
))
def test_configuration_trust_boundary(participant, verified):
    value = scenario()

    value[participant] = replace(
        value[participant], config_verified=verified
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("participant", ("target", "active"))
@pytest.mark.parametrize("generation", (11, 12, 100))
def test_component_generation_mismatch(participant, generation):
    value = scenario()

    value[participant] = replace(
        value[participant],
        component_generation=generation,
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_target_generation_exhaustion():
    value = scenario()

    value["target"] = replace(
        value["target"],
        component_generation=MAX_GENERATION,
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("field,modified", (
    ("expected_remediation_id", "different-remediation"),
    ("expected_recovery_id", "different-recovery"),
    ("expected_strategy_generation", 4),
    ("expected_policy_version", "different-policy"),
    ("expected_configuration_sha256", "c"*64),
    ("expected_policy_reference_sha256", "d"*64),
))
def test_expected_reference_mismatch(field, modified):
    value = scenario()
    value[field] = modified

    result = assess_remediation_contract(**value)

    assert result.state is State.CONFLICTING
    assert result.reference is None
    denied(result)


@pytest.mark.parametrize("state", tuple(
    state for state in RemediationState
    if state is not RemediationState.EVIDENCE_PRESERVED
))
def test_preparation_state_required(state):
    value = scenario()

    updates = {
        "state": state,
        "completed_at": (
            value["record"].updated_at
            if state is RemediationState.COMPLETED else None
        ),
        "failure_reason": (
            "Synthetic failure"
            if state in (
                RemediationState.FAILED,
                RemediationState.REQUIRES_RECONCILIATION,
            )
            else None
        ),
    }

    value["record"] = replace(value["record"], **updates)

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_future_record_rejected():
    value = scenario()

    value["record"] = replace(
        value["record"],
        updated_at=NOW+timedelta(seconds=1),
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_record_fingerprint_reassessed():
    value = scenario()

    value["record"] = replace(
        value["record"], reason="Modified reference"
    )

    result = assess_remediation_contract(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_reference_component_identity_collision():
    reference = scenario()["reference"]

    with pytest.raises(ValueError):
        replace(reference, target=reference.active)


def test_reference_cross_formation_rejected():
    reference = scenario()["reference"]

    secondary = scenario(
        RuntimeFormation.SECONDARY
    )["reference"]

    with pytest.raises(ValueError):
        replace(reference, target=secondary.target)


@pytest.mark.parametrize("field", (
    "configuration_sha256",
    "policy_reference_sha256",
    "remediation_record_sha256",
))
@pytest.mark.parametrize("invalid", (
    "", "a"*63, "A"*64, "g"*64, True, None,
))
def test_invalid_digest(field, invalid):
    reference = scenario()["reference"]

    with pytest.raises(ValueError):
        replace(reference, **{field: invalid})


@pytest.mark.parametrize("invalid", (
    0, -1, MAX_GENERATION+1, True, None, "3",
))
def test_invalid_strategy_generation(invalid):
    reference = scenario()["reference"]

    with pytest.raises(ValueError):
        replace(reference, strategy_generation=invalid)


@pytest.mark.parametrize("field", (
    "remediation_id", "recovery_id", "policy_version",
))
@pytest.mark.parametrize("invalid", (
    "", " ", "invalid\nidentity", "a"*257, True, None,
))
def test_invalid_identity(field, invalid):
    reference = scenario()["reference"]

    with pytest.raises(ValueError):
        replace(reference, **{field: invalid})


@pytest.mark.parametrize("name", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", ("reference", "assessment"))
def test_authority_immutable(name, kind):
    value = scenario()

    item = (
        value["reference"]
        if kind == "reference"
        else assess_remediation_contract(**value)
    )

    with pytest.raises((AttributeError, TypeError)):
        setattr(item, name, True)

    assert getattr(item, name) is False
