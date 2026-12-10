"""Offline Layer 2 ASLFR ownership safeguard regression."""

from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
)

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_health import (
    Layer2HealthDomain,
)

from backend.app.core.layer2_aslfr_ownership import (
    OperationKind,
    OwnershipState as State,
    OperationClaimReference,
    OwnershipInventoryReference,
    FencingEvidenceReference,
    assess_replacement_ownership,
)

from test_layer2_aslfr_health import (
    scenario, NOW, AGE, change_health,
)


FIELDS = (
    "active_participation_excluded",
    "generation_fence_consistent",
    "standby_assignment_consistent",
    "replacement_configuration_consistent",
)


def case(formation=RuntimeFormation.PRIMARY, reverse=False):
    value = scenario(formation, reverse)

    ownership = OwnershipInventoryReference(
        "ownership-observer",
        NOW-timedelta(seconds=1),
        "a"*64,
        (),
    )

    fencing = FencingEvidenceReference(
        "recovery-001",
        value["pair_reference"],
        "fencing-observer",
        NOW-timedelta(seconds=1),
        "b"*64,
        True, True, True, True,
    )

    value.update({
        "operation_id": "recovery-001",
        "ownership": ownership,
        "expected_ownership": ownership,
        "fencing": fencing,
        "expected_fencing": fencing,
        "expected_ownership_observer": "ownership-observer",
        "expected_fencing_observer": "fencing-observer",
    })

    return value


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for name in (
        "execution_authorized",
        "recovery_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "ownership_acquisition_authorized",
        "ownership_release_authorized",
        "durable_ownership_verified",
        "operational_fencing_verified",
        "fencing_authorized",
        "component_mutation_authorized",
        "standby_promotion_authorized",
        "operational_evidence_authenticated",
        "operational_eligibility_established",
        "live_segmentation_verified",
    ):
        assert getattr(result, name) is False


def change(value, name, **changes):
    item = replace(value[name], **changes)
    value[name] = item
    value["expected_"+name] = item


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_consistent_reference(formation, reverse):
    value = case(formation, reverse)
    result = assess_replacement_ownership(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.pair == value["pair_reference"]

    denied(result)
    denied(value["ownership"])
    denied(value["fencing"])


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
@pytest.mark.parametrize("kind", tuple(OperationKind))
@pytest.mark.parametrize("role", ("active", "standby"))
def test_overlapping_operation(formation, reverse, kind, role):
    value = case(formation, reverse)
    component = getattr(value["pair_reference"], role)

    claim = OperationClaimReference(
        "other-operation", kind, (component,),
    )

    change(value, "ownership", claims=(claim,))

    result = assess_replacement_ownership(**value)

    assert result.state is State.CONFLICTING
    assert result.pair is None
    assert not result.reviewable

    denied(result)
    denied(claim)


@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_other_formation_nonoverlapping_claim(kind):
    value = case()

    other = case(RuntimeFormation.SECONDARY)

    claim = OperationClaimReference(
        "independent-operation",
        kind,
        (
            other["pair_reference"].active,
            other["pair_reference"].standby,
        ),
    )

    change(value, "ownership", claims=(claim,))

    result = assess_replacement_ownership(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    denied(result)


@pytest.mark.parametrize("kind", tuple(OperationKind))
def test_duplicate_operation_identity(kind):
    value = case()

    other = case(RuntimeFormation.SECONDARY)

    claim = OperationClaimReference(
        value["operation_id"],
        kind,
        (other["pair_reference"].active,),
    )

    change(value, "ownership", claims=(claim,))

    result = assess_replacement_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("assertion", (False, None))
def test_fencing_assertions(field, assertion):
    value = case()

    change(value, "fencing", **{field: assertion})

    result = assess_replacement_ownership(**value)

    assert result.state is (
        State.REJECTED
        if assertion is False
        else State.INSUFFICIENT_EVIDENCE
    )

    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("name", ("ownership", "fencing"))
@pytest.mark.parametrize("age", (60, 61, 120, 300))
def test_stale_evidence(name, age):
    value = case()

    change(
        value, name,
        observed_at=NOW-timedelta(seconds=age),
    )

    result = assess_replacement_ownership(**value)

    assert result.state is State.STALE
    denied(result)


@pytest.mark.parametrize("name", ("ownership", "fencing"))
def test_future_evidence(name):
    value = case()

    change(
        value, name,
        observed_at=NOW+timedelta(microseconds=1),
    )

    result = assess_replacement_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("name", ("ownership", "fencing"))
def test_missing_evidence(name):
    value = case()
    value[name] = None

    result = assess_replacement_ownership(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("name", ("ownership", "fencing"))
def test_reference_mismatch(name):
    value = case()

    value[name] = replace(
        value[name], evidence_sha256="c"*64,
    )

    result = assess_replacement_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("name", ("ownership", "fencing"))
def test_observer_mismatch(name):
    value = case()

    change(value, name, observer_id="unexpected-observer")

    result = assess_replacement_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_observer_collision():
    value = case()

    value["expected_fencing_observer"] = (
        value["expected_ownership_observer"]
    )

    change(
        value, "fencing",
        observer_id=value["expected_ownership_observer"],
    )

    result = assess_replacement_ownership(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_operation_binding():
    value = case()

    change(value, "fencing", operation_id="another-operation")

    result = assess_replacement_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_pair_binding():
    value = case()

    other = case(RuntimeFormation.SECONDARY)

    change(value, "fencing", pair=other["pair_reference"])

    result = assess_replacement_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("role", ("active", "standby"))
def test_generation_change(role):
    value = case()

    value[role] = replace(
        value[role],
        component_generation=(
            value[role].component_generation+1
        ),
    )

    result = assess_replacement_ownership(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("kind", tuple(OperationKind))
@pytest.mark.parametrize("role", ("active", "standby"))
def test_outdated_overlapping_claim(kind, role):
    value = case()

    current = getattr(value["pair_reference"], role)

    old = replace(current, generation=current.generation-1)

    claim = OperationClaimReference(
        "old-operation", kind, (old,),
    )

    change(value, "ownership", claims=(claim,))

    result = assess_replacement_ownership(**value)

    assert result.state is State.CONFLICTING
    assert any(
        "GENERATION_OR_SNAPSHOT_MISMATCH" in reason
        for reason in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("domain", tuple(Layer2HealthDomain))
def test_health_reassessment(domain):
    value = case()

    change_health(
        value,
        "standby",
        domain,
        observed_at=NOW-AGE,
    )

    result = assess_replacement_ownership(**value)

    assert result.state is State.STALE
    denied(result)


@pytest.mark.parametrize("name", ("ownership", "fencing"))
@pytest.mark.parametrize("digest", (
    "", "a"*63, "a"*65, "A"*64, "g"*64, True, None,
))
def test_invalid_digest(name, digest):
    value = case()

    with pytest.raises(ValueError):
        replace(value[name], evidence_sha256=digest)


@pytest.mark.parametrize("name", ("ownership", "fencing"))
@pytest.mark.parametrize("observer", (
    "", " ", "observer\n", "a"*257, True, None,
))
def test_invalid_observer(name, observer):
    value = case()

    with pytest.raises(ValueError):
        replace(value[name], observer_id=observer)


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("invalid", (0, 1, "true", (), []))
def test_invalid_assertion(field, invalid):
    value = case()

    with pytest.raises(TypeError):
        replace(value["fencing"], **{field: invalid})


def test_duplicate_component_inventory():
    value = case()
    item = value["pair_reference"].active

    with pytest.raises(ValueError):
        OperationClaimReference(
            "operation-002",
            OperationKind.ASLFR,
            (item, item),
        )


def test_duplicate_claim_inventory():
    value = case()

    claim = OperationClaimReference(
        "operation-002",
        OperationKind.ASLFR,
        (value["pair_reference"].active,),
    )

    with pytest.raises(ValueError):
        replace(value["ownership"], claims=(claim, claim))


def test_canonical_component_inventory():
    value = case()
    pair = value["pair_reference"]

    claim = OperationClaimReference(
        "operation-002",
        OperationKind.ASLFR,
        (pair.active, pair.standby),
    )

    assert claim == replace(
        claim,
        components=tuple(reversed(claim.components)),
    )


@pytest.mark.parametrize("age", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(seconds=301),
    True, None, 60,
))
def test_invalid_age(age):
    value = case()
    value["maximum_age"] = age

    with pytest.raises(ValueError):
        assess_replacement_ownership(**value)


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "recovery_authorized",
    "automatic_failover_authorized",
    "durable_ownership_verified",
    "operational_fencing_verified",
    "ownership_acquisition_authorized",
    "ownership_release_authorized",
    "standby_promotion_authorized",
))
@pytest.mark.parametrize("kind", (
    "assessment", "claim", "ownership", "fencing",
))
def test_authority_immutable(field, kind):
    value = case()

    claim = OperationClaimReference(
        "operation-002",
        OperationKind.ASLFR,
        (value["pair_reference"].active,),
    )

    result = {
        "assessment": assess_replacement_ownership(**value),
        "claim": claim,
        "ownership": value["ownership"],
        "fencing": value["fencing"],
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False
