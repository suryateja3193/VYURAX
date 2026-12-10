"""Offline Layer 2 ACRR ownership regression."""

from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
    ComponentStatus,
)

from backend.app.core.layer2_aslfr_ownership import (
    OperationKind,
    OperationClaimReference,
    OwnershipInventoryReference,
)

from backend.app.core.layer2_acrr_ownership import (
    RemediationOwnershipState as State,
    RemediationCoordinationReference,
    COORDINATION_ASSERTIONS,
    assess_remediation_ownership,
)

from test_layer2_acrr_health import (
    scenario as eligibility_scenario,
    denied as eligibility_denied,
    NOW,
    AGE,
)


AUTHORITY_FIELDS = (
    "operational_coordination_established",
    "operational_ownership_established",
    "ownership_conflict_resolution_authorized",
    "competing_operation_cancellation_authorized",
    "durable_ownership_acquired",
    "durable_ownership_released",
    "operational_fencing_verified",
)


def scenario(formation=RuntimeFormation.PRIMARY, reverse=False):
    value = eligibility_scenario(formation, reverse)

    ownership = OwnershipInventoryReference(
        observer_id="ownership-observer",
        observed_at=NOW,
        evidence_sha256="6"*64,
        claims=(),
    )

    operation_id = value["expected_remediation_id"]

    coordination = RemediationCoordinationReference(
        remediation=value["reference"],
        operation_id=operation_id,
        observer_id="coordination-observer",
        observed_at=NOW,
        evidence_sha256="7"*64,
        ownership_evidence_sha256=ownership.evidence_sha256,
        readiness_evidence_sha256=value["readiness"].evidence_sha256,
        **{name: True for name in COORDINATION_ASSERTIONS},
    )

    value.update({
        "operation_id": operation_id,
        "ownership": ownership,
        "expected_ownership": ownership,
        "coordination": coordination,
        "expected_coordination": coordination,
        "expected_ownership_observer": "ownership-observer",
        "expected_coordination_observer": "coordination-observer",
    })

    return value


def denied(result):
    eligibility_denied(result)

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


def change(value, name, **updates):
    item = replace(value[name], **updates)
    value[name] = item
    value["expected_"+name] = item


def competing_claim(value, participant, kind, old=False):
    component = getattr(value["reference"], participant)

    if old:
        component = replace(
            component,
            generation=component.generation-1,
        )

    return OperationClaimReference(
        operation_id="competing-operation",
        operation_kind=kind,
        components=(component,),
    )


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_remediation_ownership(formation, reverse):
    value = scenario(formation, reverse)

    result = assess_remediation_ownership(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.reference == value["reference"]
    assert result.operation_id == value["operation_id"]

    denied(result)
    denied(value["coordination"])


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("participant", ("target", "active"))
@pytest.mark.parametrize("kind", tuple(OperationKind))
@pytest.mark.parametrize("old", (False, True))
def test_cross_mechanism_ownership_conflicts(
    formation, participant, kind, old,
):
    value = scenario(formation)

    change(
        value,
        "ownership",
        claims=(
            competing_claim(value, participant, kind, old),
        ),
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.CONFLICTING
    assert result.reference is None
    assert any(
        "COMPETING_"+kind.value+"_CLAIM" in reason
        for reason in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_disjoint_formation_claim(formation, kind):
    value = scenario(formation)

    opposite = (
        RuntimeFormation.SECONDARY
        if formation is RuntimeFormation.PRIMARY
        else RuntimeFormation.PRIMARY
    )

    other = scenario(opposite)

    change(
        value,
        "ownership",
        claims=(
            OperationClaimReference(
                operation_id="unrelated-operation",
                operation_kind=kind,
                components=(other["reference"].active,),
            ),
        ),
    )

    result = assess_remediation_ownership(**value)

    assert result.reviewable
    denied(result)


@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_operation_identity_reuse(kind):
    value = scenario()
    other = scenario(RuntimeFormation.SECONDARY)

    change(
        value,
        "ownership",
        claims=(
            OperationClaimReference(
                operation_id=value["operation_id"],
                operation_kind=kind,
                components=(other["reference"].active,),
            ),
        ),
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", (
    "ownership", "coordination", "readiness",
    "target_health", "active_health",
))
def test_missing_reference(name):
    value = scenario()
    value[name] = None

    result = assess_remediation_ownership(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("name", COORDINATION_ASSERTIONS)
@pytest.mark.parametrize("assertion", (False, None))
def test_coordination_assertions(name, assertion):
    value = scenario()

    change(value, "coordination", **{name: assertion})

    result = assess_remediation_ownership(**value)

    assert result.state is (
        State.REJECTED if assertion is False
        else State.INSUFFICIENT_EVIDENCE
    )

    denied(result)


@pytest.mark.parametrize("name", COORDINATION_ASSERTIONS)
@pytest.mark.parametrize("invalid", (0, 1, "true"))
def test_invalid_coordination_assertion(name, invalid):
    with pytest.raises(TypeError):
        replace(
            scenario()["coordination"],
            **{name: invalid},
        )


@pytest.mark.parametrize("name", (
    "ownership_evidence_sha256",
    "readiness_evidence_sha256",
))
def test_evidence_binding_conflict(name):
    value = scenario()

    change(value, "coordination", **{name: "f"*64})

    result = assess_remediation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", ("ownership", "coordination"))
def test_expected_reference_mismatch(name):
    value = scenario()

    value[name] = replace(
        value[name], evidence_sha256="f"*64
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", ("ownership", "coordination"))
def test_future_reference(name):
    value = scenario()

    change(
        value, name,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_stale_complete_reference():
    value = scenario()
    value["evaluated_at"] = NOW+AGE

    result = assess_remediation_ownership(**value)

    assert result.state is State.STALE
    denied(result)


def test_inventory_predates_readiness():
    value = scenario()

    change(
        value, "ownership",
        observed_at=NOW-timedelta(seconds=2),
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_coordination_predates_inventory():
    value = scenario()

    change(
        value, "coordination",
        observed_at=NOW-timedelta(microseconds=1),
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("name", ("ownership", "coordination"))
def test_observer_mismatch(name):
    value = scenario()

    change(value, name, observer_id="unexpected-observer")

    result = assess_remediation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", ("ownership", "coordination"))
@pytest.mark.parametrize("observer", (
    "target-health-observer",
    "active-health-observer",
    "readiness-observer",
))
def test_observer_collision(name, observer):
    value = scenario()

    value["expected_"+name+"_observer"] = observer
    change(value, name, observer_id=observer)

    result = assess_remediation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_shared_observer_collision():
    value = scenario()

    value["expected_coordination_observer"] = (
        value["expected_ownership_observer"]
    )

    change(
        value, "coordination",
        observer_id=value["expected_ownership_observer"],
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_operation_remediation_binding():
    value = scenario()
    value["operation_id"] = "different-operation"

    result = assess_remediation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_coordination_reference_identity():
    value = scenario()

    change(
        value, "coordination",
        operation_id="different-operation",
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_quarantine_reassessment():
    value = scenario()

    value["target"] = replace(
        value["target"],
        status=ComponentStatus.HEALTHY,
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_active_component_reassessment():
    value = scenario()

    value["active"] = replace(
        value["active"],
        status=ComponentStatus.UNAVAILABLE,
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("name", ("target", "active"))
def test_generation_reassessment(name):
    value = scenario()

    value[name] = replace(
        value[name],
        component_generation=value[name].component_generation+1,
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_readiness_reassessment():
    value = scenario()

    change(value, "readiness", quarantine_retained=False)

    result = assess_remediation_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_record_fingerprint_reassessment():
    value = scenario()

    value["record"] = replace(
        value["record"],
        reason="Modified remediation reference",
    )

    result = assess_remediation_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", (
    "evidence_sha256",
    "ownership_evidence_sha256",
    "readiness_evidence_sha256",
))
@pytest.mark.parametrize("invalid", (
    "", "a"*63, "A"*64, "g"*64, True, None,
))
def test_invalid_fingerprint(field, invalid):
    with pytest.raises(ValueError):
        replace(
            scenario()["coordination"],
            **{field: invalid},
        )


@pytest.mark.parametrize("name", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", ("assessment", "coordination"))
def test_authority_immutable(name, kind):
    value = scenario()

    item = (
        assess_remediation_ownership(**value)
        if kind == "assessment"
        else value["coordination"]
    )

    with pytest.raises((AttributeError, TypeError)):
        setattr(item, name, True)

    assert getattr(item, name) is False
