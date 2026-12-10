"""Offline Layer 2 ASLFR health eligibility regression."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
    ComponentStatus,
)

from backend.app.models.health_models import HealthState

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_contracts import (
    RecoveryPairReference,
    reference_from_snapshot,
)

from backend.app.core.layer2_aslfr_health import (
    MAX_HEALTH_AGE,
    Layer2HealthDomain as Domain,
    Layer2HealthObservation,
    Layer2HealthReference,
    EligibilityState as State,
    assess_recovery_eligibility,
)

from test_layer2_aslfr_contracts import fixture


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
AGE = timedelta(seconds=60)


def health(component, active=False):
    observations = tuple(
        Layer2HealthObservation(
            component,
            domain,
            (
                HealthState.UNAVAILABLE
                if active and domain is Domain.COMPONENT_AVAILABILITY
                else HealthState.HEALTHY
            ),
            "synthetic-observer",
            NOW-timedelta(seconds=1),
            "a"*64,
        )
        for domain in Domain
    )

    return Layer2HealthReference(component, observations)


def scenario(formation=RuntimeFormation.PRIMARY, reverse=False):
    active, standby, pair = fixture(formation, reverse)

    active_health = health(pair.active, True)
    standby_health = health(pair.standby)

    return {
        "active": active,
        "standby": standby,
        "pair_reference": pair,
        "active_health": active_health,
        "standby_health": standby_health,
        "expected_active_health": active_health,
        "expected_standby_health": standby_health,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for name in (
        "execution_authorized",
        "recovery_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "component_mutation_authorized",
        "standby_promotion_authorized",
        "fencing_authorized",
        "operational_evidence_authenticated",
        "operational_eligibility_established",
        "durable_ownership_verified",
        "compromise_confirmed",
        "live_segmentation_verified",
    ):
        assert getattr(result, name) is False


def change_health(value, label, domain, **changes):
    key = label+"_health"
    current = value[key]

    changed = replace(
        current,
        observations=tuple(
            replace(item, **changes)
            if item.domain is domain else item
            for item in current.observations
        ),
    )

    value[key] = changed
    value["expected_"+key] = changed


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_reviewable_reference(formation, reverse):
    value = scenario(formation, reverse)
    result = assess_recovery_eligibility(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.pair == value["pair_reference"]

    denied(result)
    denied(value["active_health"])
    denied(value["standby_health"])

    for item in value["active_health"].observations:
        denied(item)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
@pytest.mark.parametrize("domain", tuple(Domain))
@pytest.mark.parametrize("state", (
    HealthState.DEGRADED,
    HealthState.UNAVAILABLE,
    HealthState.INDETERMINATE,
))
def test_standby_health_gate(formation, reverse, domain, state):
    value = scenario(formation, reverse)

    change_health(value, "standby", domain, state=state)

    result = assess_recovery_eligibility(**value)

    expected = (
        State.INSUFFICIENT_EVIDENCE
        if state is HealthState.INDETERMINATE
        else State.REJECTED
    )

    assert result.state is expected
    assert result.pair is None
    denied(result)


@pytest.mark.parametrize("label", ("active", "standby"))
@pytest.mark.parametrize("domain", tuple(Domain))
@pytest.mark.parametrize("age", (60, 61, 120, 300))
def test_stale_evidence(label, domain, age):
    value = scenario()

    change_health(
        value, label, domain,
        observed_at=NOW-timedelta(seconds=age),
    )

    result = assess_recovery_eligibility(**value)

    assert result.state is State.STALE
    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("label", ("active", "standby"))
@pytest.mark.parametrize("domain", tuple(Domain))
def test_future_evidence(label, domain):
    value = scenario()

    change_health(
        value, label, domain,
        observed_at=NOW+timedelta(microseconds=1),
    )

    result = assess_recovery_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("label", ("active", "standby"))
@pytest.mark.parametrize("domain", tuple(Domain))
def test_missing_domain(label, domain):
    value = scenario()
    key = label+"_health"

    current = value[key]

    changed = replace(
        current,
        observations=tuple(
            item for item in current.observations
            if item.domain is not domain
        ),
    )

    value[key] = changed
    value["expected_"+key] = changed

    result = assess_recovery_eligibility(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("label", ("active", "standby"))
@pytest.mark.parametrize("domain", tuple(Domain))
def test_independent_reference_conflict(label, domain):
    value = scenario()
    key = label+"_health"

    current = value[key]

    value[key] = replace(
        current,
        observations=tuple(
            replace(item, evidence_sha256="b"*64)
            if item.domain is domain else item
            for item in current.observations
        ),
    )

    result = assess_recovery_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("label", ("active", "standby"))
def test_missing_health(label):
    value = scenario()
    value[label+"_health"] = None

    result = assess_recovery_eligibility(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("age", (
    timedelta(0),
    timedelta(seconds=-1),
    MAX_HEALTH_AGE+timedelta(microseconds=1),
    60, True, None,
))
def test_invalid_age(age):
    value = scenario()
    value["maximum_age"] = age

    with pytest.raises(ValueError):
        assess_recovery_eligibility(**value)


@pytest.mark.parametrize("state", (
    HealthState.HEALTHY,
    HealthState.DEGRADED,
    HealthState.INDETERMINATE,
))
def test_active_failure_evidence(state):
    value = scenario()

    change_health(
        value, "active", Domain.COMPONENT_AVAILABILITY,
        state=state,
    )

    result = assess_recovery_eligibility(**value)

    assert result.state is (
        State.INSUFFICIENT_EVIDENCE
        if state is HealthState.INDETERMINATE
        else State.REJECTED
    )

    denied(result)


@pytest.mark.parametrize("label", ("active", "standby"))
def test_generation_conflict(label):
    value = scenario()

    value[label] = replace(
        value[label],
        component_generation=11,
    )

    result = assess_recovery_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_duplicate_domain():
    value = scenario()
    current = value["active_health"]

    first = current.observations[0]

    with pytest.raises(ValueError):
        replace(current, observations=(first, first))


def test_cross_component_observation():
    value = scenario()

    with pytest.raises(ValueError):
        replace(
            value["active_health"],
            observations=value["standby_health"].observations,
        )


@pytest.mark.parametrize("state", (
    HealthState.STALE, "HEALTHY", True, None,
))
def test_invalid_recorded_health(state):
    value = scenario()
    item = value["active_health"].observations[0]

    with pytest.raises(ValueError):
        replace(item, state=state)


@pytest.mark.parametrize("fingerprint", (
    "", "a"*63, "a"*65, "A"*64, "g"*64, True, None,
))
def test_invalid_evidence_digest(fingerprint):
    value = scenario()
    item = value["active_health"].observations[0]

    with pytest.raises(ValueError):
        replace(item, evidence_sha256=fingerprint)


@pytest.mark.parametrize("observer", (
    "", " ", "observer\n", "a"*257, None, True,
))
def test_invalid_observer(observer):
    value = scenario()
    item = value["active_health"].observations[0]

    with pytest.raises(ValueError):
        replace(item, observer_id=observer)


def test_naive_timestamp_rejected():
    value = scenario()
    item = value["active_health"].observations[0]

    with pytest.raises(ValueError):
        replace(item, observed_at=NOW.replace(tzinfo=None))


def test_observation_order_is_canonical():
    value = scenario()
    current = value["active_health"]

    assert replace(
        current,
        observations=tuple(reversed(current.observations)),
    ) == current


def test_standby_configuration_not_verified():
    value = scenario()

    value["standby"] = replace(
        value["standby"], config_verified=False,
    )

    old_pair = value["pair_reference"]

    new_pair = RecoveryPairReference(
        old_pair.active,
        reference_from_snapshot(value["standby"]),
    )

    value["pair_reference"] = new_pair
    value["standby_health"] = health(new_pair.standby)
    value["expected_standby_health"] = value["standby_health"]

    result = assess_recovery_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_active_status_healthy():
    value = scenario()

    value["active"] = replace(
        value["active"], status=ComponentStatus.HEALTHY,
    )

    old_pair = value["pair_reference"]

    new_pair = RecoveryPairReference(
        reference_from_snapshot(value["active"]),
        old_pair.standby,
    )

    value["pair_reference"] = new_pair
    value["active_health"] = health(new_pair.active, True)
    value["expected_active_health"] = value["active_health"]

    result = assess_recovery_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "recovery_authorized",
    "automatic_failover_authorized",
    "fencing_authorized",
    "operational_evidence_authenticated",
    "operational_eligibility_established",
    "durable_ownership_verified",
    "live_segmentation_verified",
))
@pytest.mark.parametrize("kind", (
    "assessment", "health", "observation",
))
def test_authority_immutable(field, kind):
    value = scenario()

    result = {
        "assessment": assess_recovery_eligibility(**value),
        "health": value["active_health"],
        "observation": value["active_health"].observations[0],
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False
