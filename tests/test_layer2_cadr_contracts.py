"""Layer 2 CADR architecture reference tests."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.cadr_engine import (
    DefensiveStrategy,
    RotationStatus,
)

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
    ComponentRole,
    ComponentStatus,
)

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_contracts import (
    reference_from_snapshot,
)

from backend.app.core.layer2_cadr_contracts import (
    MAX_GENERATION,
    RotationContractState as State,
    Layer2StrategyReference,
    Layer2StrategyRevision,
    Layer2RotationReference,
    reference_from_strategy,
    assess_rotation_contract,
)

from test_layer2_aslfr_contracts import fixture


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

AUTHORITY_FIELDS = (
    "execution_authorized",
    "rotation_authorized",
    "automatic_rotation_authorized",
    "strategy_mutation_authorized",
    "configuration_mutation_authorized",
    "component_mutation_authorized",
    "network_mutation_authorized",
    "firewall_modification_authorized",
    "ownership_acquisition_authorized",
    "ownership_release_authorized",
    "durable_revision_verified",
    "durable_ownership_verified",
    "operational_evidence_authenticated",
    "operational_eligibility_established",
    "operational_rotation_completed",
    "live_configuration_verified",
    "live_segmentation_verified",
)


def scenario(
    formation=RuntimeFormation.PRIMARY,
    reverse=False,
):
    component, _, _ = fixture(formation, reverse)

    component = replace(
        component,
        status=ComponentStatus.HEALTHY,
        config_verified=True,
    )

    current = DefensiveStrategy(
        strategy_id="segmentation-current",
        layer_id=2,
        formation=formation.value.lower(),
        enforcement_method="segmentation-reference",
        parameters={"revision": 1},
        status=RotationStatus.ACTIVE,
        verified=True,
    )

    target = DefensiveStrategy(
        strategy_id="segmentation-target",
        layer_id=2,
        formation=formation.value.lower(),
        enforcement_method="segmentation-reference",
        parameters={"revision": 2},
        status=RotationStatus.INACTIVE,
        verified=True,
    )

    current_ref = reference_from_strategy(current)
    target_ref = reference_from_strategy(target)

    revision = Layer2StrategyRevision(
        formation=current_ref.formation,
        strategy_generation=7,
        active_strategy=current_ref,
        configuration_sha256="a"*64,
        updated_at=NOW-timedelta(seconds=1),
    )

    reference = Layer2RotationReference(
        operation_id="rotation-001",
        revision=revision,
        current=current_ref,
        target=target_ref,
        component=reference_from_snapshot(component),
        target_configuration_sha256="b"*64,
    )

    return {
        "current": current,
        "target": target,
        "component": component,
        "operation_id": "rotation-001",
        "reference": reference,
        "expected_revision": revision,
        "expected_target_configuration_sha256": "b"*64,
        "evaluated_at": NOW,
    }


def denied(value):
    assert value.reference_decision is ReferenceDecision.DENY
    assert value.human_review_required is True

    for field in AUTHORITY_FIELDS:
        assert getattr(value, field) is False


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_current_compatibility(formation, reverse):
    value = scenario(formation, reverse)

    result = assess_rotation_contract(**value)

    assert result.state is State.CURRENT_REFERENCE
    assert result.reference_consistent
    assert result.reference == value["reference"]

    denied(result)
    denied(value["reference"])
    denied(value["expected_revision"])


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
def test_missing_reference(formation):
    value = scenario(formation)
    value["reference"] = None

    result = assess_rotation_contract(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reference_consistent
    denied(result)


@pytest.mark.parametrize("name", ("current", "target"))
@pytest.mark.parametrize("layer", (1, 3, 4, 5, 6, 7, 8, True))
def test_cross_layer_strategy(name, layer):
    value = scenario()

    value[name] = replace(
        value[name], layer_id=layer
    )

    result = assess_rotation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("name", ("current", "target"))
def test_cross_formation_strategy(name):
    value = scenario()

    value[name] = replace(
        value[name], formation="secondary"
    )

    result = assess_rotation_contract(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_same_strategy():
    value = scenario()

    value["target"] = replace(
        value["target"],
        strategy_id=value["current"].strategy_id,
    )

    assert assess_rotation_contract(
        **value
    ).state is State.REJECTED


@pytest.mark.parametrize(
    "name,status",
    (
        ("current", RotationStatus.INACTIVE),
        ("target", RotationStatus.ACTIVE),
    ),
)
def test_invalid_strategy_status(name, status):
    value = scenario()

    value[name] = replace(
        value[name], status=status
    )

    assert assess_rotation_contract(
        **value
    ).state is State.REJECTED


@pytest.mark.parametrize("name", ("current", "target"))
def test_unverified_strategy(name):
    value = scenario()

    value[name] = replace(
        value[name], verified=False
    )

    assert assess_rotation_contract(
        **value
    ).state is State.REJECTED


@pytest.mark.parametrize("name", ("current", "target"))
def test_parameter_fingerprint_change(name):
    value = scenario()

    value[name].parameters["revision"] = 99

    result = assess_rotation_contract(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", ("current", "target"))
def test_enforcement_method_change(name):
    value = scenario()

    value[name] = replace(
        value[name],
        enforcement_method="different-reference",
    )

    assert assess_rotation_contract(
        **value
    ).state is State.CONFLICTING


def test_component_generation_change():
    value = scenario()

    value["component"] = replace(
        value["component"],
        component_generation=11,
    )

    assert assess_rotation_contract(
        **value
    ).state is State.CONFLICTING


def test_component_generation_exhausted():
    value = scenario()

    value["component"] = replace(
        value["component"],
        component_generation=MAX_GENERATION,
    )

    assert assess_rotation_contract(
        **value
    ).state is State.REJECTED


def test_standby_component_rejected():
    value = scenario()

    value["component"] = replace(
        value["component"],
        role=ComponentRole.STANDBY,
    )

    assert assess_rotation_contract(
        **value
    ).state is State.REJECTED


def test_component_function_mismatch():
    value = scenario()

    value["component"] = replace(
        value["component"],
        function="different-function",
    )

    assert assess_rotation_contract(
        **value
    ).state is State.REJECTED


def test_component_scope_mismatch():
    value = scenario()

    value["component"] = replace(
        value["component"],
        layer_id=3,
    )

    assert assess_rotation_contract(
        **value
    ).state is State.REJECTED


def test_component_formation_mismatch():
    value = scenario()

    other = scenario(RuntimeFormation.SECONDARY)
    value["component"] = other["component"]

    assert assess_rotation_contract(
        **value
    ).state is State.REJECTED


def test_operation_identity_mismatch():
    value = scenario()
    value["operation_id"] = "rotation-002"

    assert assess_rotation_contract(
        **value
    ).state is State.CONFLICTING


def test_expected_configuration_conflict():
    value = scenario()
    value["expected_target_configuration_sha256"] = "f"*64

    assert assess_rotation_contract(
        **value
    ).state is State.CONFLICTING


def test_revision_generation_conflict():
    value = scenario()

    value["expected_revision"] = replace(
        value["expected_revision"],
        strategy_generation=8,
    )

    assert assess_rotation_contract(
        **value
    ).state is State.CONFLICTING


@pytest.mark.parametrize("generation", (
    MAX_GENERATION-1,
    MAX_GENERATION,
))
def test_revision_generation_exhaustion(generation):
    value = scenario()

    revision = replace(
        value["expected_revision"],
        strategy_generation=generation,
    )

    value["expected_revision"] = revision

    assert assess_rotation_contract(
        **value
    ).state is State.REJECTED

    with pytest.raises(ValueError):
        replace(
            value["reference"],
            revision=revision,
        )


def test_future_revision():
    value = scenario()

    revision = replace(
        value["expected_revision"],
        updated_at=NOW+timedelta(seconds=1),
    )

    value["expected_revision"] = revision
    value["reference"] = replace(
        value["reference"],
        revision=revision,
    )

    assert assess_rotation_contract(
        **value
    ).state is State.REJECTED


@pytest.mark.parametrize("invalid", (
    0, -1, True, None, "1", MAX_GENERATION+1,
))
def test_invalid_generation(invalid):
    revision = scenario()["expected_revision"]

    with pytest.raises(ValueError):
        replace(
            revision,
            strategy_generation=invalid,
        )


@pytest.mark.parametrize("invalid", (
    "", " ", "a"*257, "strategy\n", True, None,
))
def test_invalid_strategy_identity(invalid):
    reference = scenario()["reference"].current

    with pytest.raises(ValueError):
        replace(reference, strategy_id=invalid)


@pytest.mark.parametrize("invalid", (
    "", "a"*63, "a"*65, "A"*64, "g"*64, True, None,
))
def test_invalid_fingerprint(invalid):
    reference = scenario()["reference"].current

    with pytest.raises(ValueError):
        replace(reference, snapshot_sha256=invalid)


@pytest.mark.parametrize("invalid", (
    "", "a"*63, "a"*65, "A"*64, "g"*64, True, None,
))
def test_invalid_configuration_digest(invalid):
    reference = scenario()["reference"]

    with pytest.raises(ValueError):
        replace(
            reference,
            target_configuration_sha256=invalid,
        )


def test_naive_revision_timestamp():
    revision = scenario()["expected_revision"]

    with pytest.raises(ValueError):
        replace(
            revision,
            updated_at=NOW.replace(tzinfo=None),
        )


def test_naive_evaluation_timestamp():
    value = scenario()
    value["evaluated_at"] = NOW.replace(tzinfo=None)

    with pytest.raises(ValueError):
        assess_rotation_contract(**value)


@pytest.mark.parametrize("name", (
    "current",
    "target",
    "component",
    "expected_revision",
))
def test_invalid_snapshot_type(name):
    value = scenario()
    value[name] = None

    with pytest.raises(TypeError):
        assess_rotation_contract(**value)


def test_detached_strategy_snapshot():
    value = scenario()
    target = value["target"]
    original = reference_from_strategy(target)

    target.parameters["revision"] = 99

    assert original == value["reference"].target
    assert original != reference_from_strategy(target)


def test_assessment_does_not_mutate_inputs():
    value = scenario()

    current_before = reference_from_strategy(
        value["current"]
    )

    target_before = reference_from_strategy(
        value["target"]
    )

    component_before = reference_from_snapshot(
        value["component"]
    )

    assess_rotation_contract(**value)

    assert current_before == reference_from_strategy(
        value["current"]
    )

    assert target_before == reference_from_strategy(
        value["target"]
    )

    assert component_before == reference_from_snapshot(
        value["component"]
    )


def test_same_strategy_reference_rejected():
    reference = scenario()["reference"]

    with pytest.raises(ValueError):
        replace(reference, target=reference.current)


def test_cross_formation_reference_rejected():
    reference = scenario()["reference"]

    other = scenario(RuntimeFormation.SECONDARY)

    with pytest.raises(ValueError):
        replace(
            reference,
            target=other["reference"].target,
        )


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", (
    "assessment",
    "reference",
    "revision",
    "strategy",
))
def test_authority_immutable(field, kind):
    value = scenario()

    item = {
        "assessment": assess_rotation_contract(**value),
        "reference": value["reference"],
        "revision": value["expected_revision"],
        "strategy": value["reference"].current,
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(item, field, True)

    assert getattr(item, field) is False
