"""Layer 2 CADR offline rotation eligibility tests."""

from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
    ComponentStatus,
)

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_contracts import (
    reference_from_snapshot,
)

from backend.app.core.layer2_aslfr_health import (
    Layer2HealthReference,
    Layer2HealthObservation,
    Layer2HealthDomain,
    HealthState,
)

from backend.app.core.layer2_cadr_health import (
    RotationEligibilityState as State,
    RotationTimingPolicy,
    RotationAttemptReference,
    RotationTimingReference,
    RotationReadinessReference,
    assess_rotation_eligibility,
)

from test_layer2_cadr_contracts import (
    scenario as contract_scenario,
    NOW,
)


AGE = timedelta(seconds=60)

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
    "durable_ownership_verified",
    "durable_revision_verified",
    "operational_evidence_authenticated",
    "operational_eligibility_established",
    "operational_rate_limit_enforced",
    "operational_rotation_completed",
    "live_configuration_verified",
    "live_segmentation_verified",
)


def scenario(
    formation=RuntimeFormation.PRIMARY,
    reverse=False,
):
    value = contract_scenario(formation, reverse)

    reference = value["reference"]
    component = reference_from_snapshot(value["component"])

    health = Layer2HealthReference(
        component=component,
        observations=tuple(
            Layer2HealthObservation(
                component=component,
                domain=domain,
                state=HealthState.HEALTHY,
                observer_id="health-observer",
                observed_at=NOW-timedelta(seconds=2),
                evidence_sha256="a"*64,
            )
            for domain in Layer2HealthDomain
        ),
    )

    readiness = RotationReadinessReference(
        rotation=reference,
        observer_id="readiness-observer",
        observed_at=NOW-timedelta(seconds=1),
        evidence_sha256="b"*64,
        current_configuration_sha256=
            value["expected_revision"].configuration_sha256,
        target_configuration_sha256=
            value["expected_target_configuration_sha256"],
        current_configuration_verified=True,
        target_configuration_validated=True,
        target_strategy_compatible=True,
        rollback_reference_available=True,
    )

    timing = RotationTimingReference(
        rotation=reference,
        observer_id="timing-observer",
        observed_at=NOW-timedelta(seconds=1),
        evidence_sha256="c"*64,
        policy=RotationTimingPolicy(
            minimum_interval=timedelta(seconds=60),
            attempt_window=timedelta(minutes=10),
            maximum_attempts=3,
        ),
        attempts=(),
        last_completed_rotation_at=None,
        history_complete=True,
    )

    value.update({
        "component_health": health,
        "expected_component_health": health,
        "readiness": readiness,
        "expected_readiness": readiness,
        "timing": timing,
        "expected_timing": timing,
        "expected_readiness_observer": "readiness-observer",
        "expected_timing_observer": "timing-observer",
        "maximum_age": AGE,
    })

    return value


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY
    assert result.human_review_required is True

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


def change(value, name, **updates):
    item = replace(value[name], **updates)
    value[name] = item
    value["expected_"+name] = item


def health_change(value, domain, **updates):
    observations = tuple(
        replace(item, **updates)
        if item.domain is domain else item
        for item in value["component_health"].observations
    )

    change(
        value,
        "component_health",
        observations=observations,
    )


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_rotation_eligibility(formation, reverse):
    value = scenario(formation, reverse)
    result = assess_rotation_eligibility(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.reference == value["reference"]
    denied(result)
    denied(value["readiness"])
    denied(value["timing"])


@pytest.mark.parametrize("field", (
    "component_health", "readiness", "timing",
))
def test_missing_reference(field):
    value = scenario()
    value[field] = None

    result = assess_rotation_eligibility(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("domain", tuple(Layer2HealthDomain))
def test_missing_health_domain(domain):
    value = scenario()

    change(
        value,
        "component_health",
        observations=tuple(
            item
            for item in value["component_health"].observations
            if item.domain is not domain
        ),
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("domain", tuple(Layer2HealthDomain))
def test_unhealthy_domain(domain):
    value = scenario()

    health_change(
        value, domain, state=HealthState.UNAVAILABLE,
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("domain", tuple(Layer2HealthDomain))
@pytest.mark.parametrize("age", (60, 61, 120, 300))
def test_stale_health(domain, age):
    value = scenario()

    health_change(
        value,
        domain,
        observed_at=NOW-timedelta(seconds=age),
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.STALE
    denied(result)


@pytest.mark.parametrize("domain", tuple(Layer2HealthDomain))
def test_future_health(domain):
    value = scenario()

    health_change(
        value,
        domain,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("field", (
    "current_configuration_verified",
    "target_configuration_validated",
    "target_strategy_compatible",
    "rollback_reference_available",
))
@pytest.mark.parametrize("assertion", (False, None))
def test_readiness_assertion(field, assertion):
    value = scenario()

    change(value, "readiness", **{field: assertion})

    result = assess_rotation_eligibility(**value)

    assert result.state is (
        State.REJECTED
        if assertion is False
        else State.INSUFFICIENT_EVIDENCE
    )

    denied(result)


@pytest.mark.parametrize("field", (
    "current_configuration_sha256",
    "target_configuration_sha256",
))
def test_configuration_reference_mismatch(field):
    value = scenario()

    change(value, "readiness", **{field: "f"*64})

    result = assess_rotation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", ("readiness", "timing"))
def test_reference_fingerprint_conflict(field):
    value = scenario()

    value[field] = replace(
        value[field], evidence_sha256="f"*64
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", ("readiness", "timing"))
def test_reference_observer_mismatch(field):
    value = scenario()

    change(value, field, observer_id="different-observer")

    result = assess_rotation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", ("readiness", "timing"))
def test_future_reference(field):
    value = scenario()

    change(
        value,
        field,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("field", ("readiness", "timing"))
@pytest.mark.parametrize("age", (60, 61, 120))
def test_stale_reference(field, age):
    value = scenario()

    change(
        value,
        field,
        observed_at=NOW-timedelta(seconds=age),
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.STALE
    denied(result)


def test_observer_collision():
    value = scenario()

    observer = value["expected_readiness_observer"]

    value["expected_timing_observer"] = observer
    change(value, "timing", observer_id=observer)

    result = assess_rotation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("seconds", (1, 10, 30, 59))
def test_cooldown_active(seconds):
    value = scenario()

    change(
        value,
        "timing",
        last_completed_rotation_at=
            NOW-timedelta(seconds=seconds),
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("seconds", (60, 61, 120))
def test_cooldown_boundary(seconds):
    value = scenario()

    change(
        value,
        "timing",
        last_completed_rotation_at=
            NOW-timedelta(seconds=seconds),
    )

    result = assess_rotation_eligibility(**value)

    assert result.reviewable
    denied(result)


@pytest.mark.parametrize("count", (0, 1, 2, 3, 4, 5))
def test_attempt_limit(count):
    value = scenario()

    attempts = tuple(
        RotationAttemptReference(
            operation_id=f"previous-{index}",
            attempted_at=NOW-timedelta(seconds=10+index),
        )
        for index in range(count)
    )

    change(value, "timing", attempts=attempts)

    result = assess_rotation_eligibility(**value)

    assert result.state is (
        State.REJECTED
        if count >= 3
        else State.REVIEWABLE_REFERENCE
    )

    denied(result)


@pytest.mark.parametrize("age", (599, 600, 601))
def test_attempt_window_boundary(age):
    value = scenario()

    change(
        value,
        "timing",
        attempts=tuple(
            RotationAttemptReference(
                operation_id=f"previous-{index}",
                attempted_at=NOW-timedelta(seconds=age),
            )
            for index in range(3)
        ),
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is (
        State.REJECTED
        if age < 600
        else State.REVIEWABLE_REFERENCE
    )

    denied(result)


@pytest.mark.parametrize("complete", (False, None))
def test_incomplete_rotation_history(complete):
    value = scenario()
    change(value, "timing", history_complete=complete)

    result = assess_rotation_eligibility(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


def test_attempt_operation_replay():
    value = scenario()

    change(
        value,
        "timing",
        attempts=(
            RotationAttemptReference(
                operation_id=value["operation_id"],
                attempted_at=NOW-timedelta(seconds=10),
            ),
        ),
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_future_rotation_attempt():
    value = scenario()

    change(
        value,
        "timing",
        attempts=(
            RotationAttemptReference(
                operation_id="previous",
                attempted_at=NOW+timedelta(seconds=1),
            ),
        ),
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_attempt_postdates_observation():
    value = scenario()

    change(
        value,
        "timing",
        attempts=(
            RotationAttemptReference(
                operation_id="previous",
                attempted_at=NOW,
            ),
        ),
    )

    assert assess_rotation_eligibility(
        **value
    ).state is State.REJECTED


def test_future_rotation_completion():
    value = scenario()

    change(
        value,
        "timing",
        last_completed_rotation_at=
            NOW+timedelta(seconds=1),
    )

    assert assess_rotation_eligibility(
        **value
    ).state is State.REJECTED


def test_duplicate_attempt_reference():
    value = scenario()

    attempt = RotationAttemptReference(
        operation_id="previous",
        attempted_at=NOW-timedelta(seconds=10),
    )

    with pytest.raises(ValueError):
        replace(
            value["timing"],
            attempts=(attempt, attempt),
        )


def test_unhealthy_component():
    value = scenario()

    value["component"] = replace(
        value["component"],
        status=ComponentStatus.UNAVAILABLE,
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_unverified_component_configuration():
    value = scenario()

    value["component"] = replace(
        value["component"],
        config_verified=False,
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_component_generation_change():
    value = scenario()

    value["component"] = replace(
        value["component"],
        component_generation=(
            value["component"].component_generation+1
        ),
    )

    result = assess_rotation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("field", ("current", "target"))
def test_strategy_fingerprint_reassessment(field):
    value = scenario()
    value[field].parameters["revision"] = 99

    result = assess_rotation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("maximum", (
    0, -1, 1025, True, None, "3",
))
def test_invalid_attempt_limit(maximum):
    policy = scenario()["timing"].policy

    with pytest.raises(ValueError):
        replace(policy, maximum_attempts=maximum)


@pytest.mark.parametrize("field", (
    "minimum_interval", "attempt_window",
))
@pytest.mark.parametrize("duration", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=8),
    True,
    None,
    60,
))
def test_invalid_timing_duration(field, duration):
    policy = scenario()["timing"].policy

    with pytest.raises(ValueError):
        replace(policy, **{field: duration})


@pytest.mark.parametrize("age", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(seconds=301),
    True,
    None,
    60,
))
def test_invalid_maximum_age(age):
    value = scenario()
    value["maximum_age"] = age

    with pytest.raises(ValueError):
        assess_rotation_eligibility(**value)


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", (
    "assessment", "readiness", "timing", "policy",
))
def test_authority_immutable(field, kind):
    value = scenario()

    item = {
        "assessment": assess_rotation_eligibility(**value),
        "readiness": value["readiness"],
        "timing": value["timing"],
        "policy": value["timing"].policy,
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(item, field, True)

    assert getattr(item, field) is False
