"""Layer 2 ASLFR architecture compatibility regression."""

from dataclasses import replace

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
    ComponentRole,
    ComponentStatus,
    SecurityComponent,
)

from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
)

from backend.app.core.layer2_aslfr_contracts import (
    MAX_GENERATION,
    RecoveryComponentReference,
    RecoveryPairReference,
    PairAssessmentState as State,
    reference_from_snapshot,
    assess_recovery_pair,
)


AUTHORITY = (
    "execution_authorized",
    "recovery_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "standby_promotion_authorized",
    "fencing_authorized",
    "component_mutation_authorized",
    "operational_evidence_authenticated",
    "durable_ownership_verified",
    "operational_eligibility_established",
    "live_segmentation_verified",
)


def fixture(
    formation=RuntimeFormation.PRIMARY,
    reversed_roles=False,
    generation=10,
):
    prefix = f"L2-{formation.value.upper()}"

    first = "STANDBY" if reversed_roles else "ACTIVE"
    second = "ACTIVE" if reversed_roles else "STANDBY"

    active = SecurityComponent(
        component_id=f"{prefix}-{first}",
        layer_id=2,
        formation=formation,
        function="network_segmentation",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.UNAVAILABLE,
        standby_for=None,
        config_verified=False,
        component_generation=generation,
    )

    standby = SecurityComponent(
        component_id=f"{prefix}-{second}",
        layer_id=2,
        formation=formation,
        function="network_segmentation",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for=active.component_id,
        config_verified=True,
        component_generation=generation,
    )

    return active, standby, RecoveryPairReference(
        reference_from_snapshot(active),
        reference_from_snapshot(standby),
    )


def denied(value):
    assert value.reference_decision is ReferenceDecision.DENY
    assert value.human_review_required is True

    for name in AUTHORITY:
        assert getattr(value, name) is False


@pytest.mark.parametrize("formation", (
    RuntimeFormation.PRIMARY,
    RuntimeFormation.SECONDARY,
))
@pytest.mark.parametrize("reversed_roles", (False, True))
@pytest.mark.parametrize("generation", (
    0, 1, 2, 10, 100, MAX_GENERATION-1,
))
def test_recovery_pair_matrix(
    formation, reversed_roles, generation,
):
    active, standby, reference = fixture(
        formation, reversed_roles, generation
    )

    result = assess_recovery_pair(
        active, standby, reference=reference
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.pair == reference
    assert result.reference_consistent

    assert reference.active.snapshot_sha256 == (
        component_snapshot_fingerprint(active)
    )

    assert reference.standby.snapshot_sha256 == (
        component_snapshot_fingerprint(standby)
    )

    for value in (
        result, reference,
        reference.active, reference.standby,
    ):
        denied(value)


@pytest.mark.parametrize("generation", (
    -1, MAX_GENERATION+1, True, None, "10", 1.5,
))
def test_invalid_generation(generation):
    _, _, reference = fixture()

    with pytest.raises(ValueError):
        replace(reference.active, generation=generation)


@pytest.mark.parametrize("fingerprint", (
    "", "a"*63, "a"*65, "A"*64, "g"*64, None, True,
))
def test_invalid_snapshot_fingerprint(fingerprint):
    _, _, reference = fixture()

    with pytest.raises(ValueError):
        replace(
            reference.active,
            snapshot_sha256=fingerprint,
        )


@pytest.mark.parametrize("identity", (
    "L1-PRIMARY-ACTIVE",
    "L3-PRIMARY-ACTIVE",
    "L2-SECONDARY-ACTIVE",
    "L2-PRIMARY-UNKNOWN",
    "", None, True,
))
def test_invalid_component_identity(identity):
    _, _, reference = fixture()

    with pytest.raises(ValueError):
        replace(reference.active, component_id=identity)


@pytest.mark.parametrize("formation", (
    "PRIMARY", "primary", None, True,
    RuntimeFormation.PRIMARY,
))
def test_strict_formation_reference_type(formation):
    _, _, reference = fixture()

    with pytest.raises(ValueError):
        replace(reference.active, formation=formation)


def test_cross_formation_reference_rejected():
    _, _, primary = fixture()
    _, _, secondary = fixture(
        RuntimeFormation.SECONDARY
    )

    with pytest.raises(ValueError):
        RecoveryPairReference(
            primary.active, secondary.standby,
        )


def test_identical_reference_rejected():
    _, _, reference = fixture()

    with pytest.raises(ValueError):
        RecoveryPairReference(
            reference.active, reference.active,
        )


@pytest.mark.parametrize("missing", ("active", "standby", "both"))
def test_missing_snapshots(missing):
    active, standby, reference = fixture()

    if missing in ("active", "both"):
        active = None

    if missing in ("standby", "both"):
        standby = None

    result = assess_recovery_pair(
        active, standby, reference=reference
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.pair is None
    denied(result)


@pytest.mark.parametrize("generation", (0, 1, 9, 11, 100))
@pytest.mark.parametrize("target", ("active", "standby"))
def test_generation_reference_conflict(generation, target):
    active, standby, reference = fixture()

    if target == "active":
        active = replace(
            active, component_generation=generation
        )
    else:
        standby = replace(
            standby, component_generation=generation
        )

    result = assess_recovery_pair(
        active, standby, reference=reference
    )

    assert result.state is State.CONFLICTING
    assert result.pair is None
    denied(result)


@pytest.mark.parametrize("layer", (1, 3, 4, 5, 6, 7, 8))
def test_non_layer2_rejected(layer):
    active, standby, reference = fixture()

    result = assess_recovery_pair(
        replace(active, layer_id=layer),
        standby,
        reference=reference,
    )

    assert result.state is State.REJECTED
    assert result.pair is None
    denied(result)


def test_generation_exhaustion():
    active, standby, reference = fixture(
        generation=MAX_GENERATION
    )

    result = assess_recovery_pair(
        active, standby, reference=reference
    )

    assert result.state is State.REJECTED
    assert "GENERATION_EXHAUSTED" in result.reason_codes


def test_function_mismatch():
    active, standby, reference = fixture()

    result = assess_recovery_pair(
        active,
        replace(standby, function="different_function"),
        reference=reference,
    )

    assert result.state is State.REJECTED
    denied(result)


def test_reversed_pair_without_role_transition():
    active, standby, reference = fixture()

    result = assess_recovery_pair(
        standby, active, reference=reference
    )

    assert result.state is State.REJECTED
    denied(result)


def test_cross_formation_snapshot_rejected():
    active, _, reference = fixture()

    _, standby, _ = fixture(
        RuntimeFormation.SECONDARY
    )

    result = assess_recovery_pair(
        active, standby, reference=reference
    )

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("authority", AUTHORITY)
@pytest.mark.parametrize("kind", (
    "active", "standby", "pair", "assessment",
))
def test_authority_immutable(authority, kind):
    active, standby, reference = fixture()

    assessment = assess_recovery_pair(
        active, standby, reference=reference
    )

    value = {
        "active": reference.active,
        "standby": reference.standby,
        "pair": reference,
        "assessment": assessment,
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(value, authority, True)

    assert getattr(value, authority) is False


def test_snapshot_not_mutated():
    active, standby, reference = fixture()

    before = (
        component_snapshot_fingerprint(active),
        component_snapshot_fingerprint(standby),
    )

    assess_recovery_pair(
        active, standby, reference=reference
    )

    assert before == (
        component_snapshot_fingerprint(active),
        component_snapshot_fingerprint(standby),
    )


def test_snapshot_detachment():
    active, standby, reference = fixture()

    altered = replace(
        active, component_generation=11
    )

    assert reference_from_snapshot(altered) != reference.active
    assert reference.active.generation == 10
