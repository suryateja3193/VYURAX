"""Offline Layer 2 ACRR remediation eligibility regression."""

from dataclasses import replace
from datetime import timedelta

import pytest

from backend.app.core.component_manager import (
    Formation as RuntimeFormation,
    ComponentStatus,
)

from backend.app.core.layer2_aslfr_contracts import (
    reference_from_snapshot,
)

from backend.app.core.layer2_aslfr_health import (
    Layer2HealthReference,
    Layer2HealthObservation,
    Layer2HealthDomain,
    HealthState,
)

from backend.app.core.layer2_acrr_health import (
    RemediationEligibilityState as State,
    RemediationReadinessReference,
    READINESS_ASSERTIONS,
    assess_remediation_eligibility,
)

from test_layer2_acrr_contracts import (
    scenario as contract_scenario,
    denied as contract_denied,
    NOW,
)


AGE = timedelta(seconds=60)

AUTHORITY_FIELDS = (
    "operational_eligibility_established",
    "operational_health_verified",
    "operational_quarantine_verified",
    "remediation_plan_execution_authorized",
    "rollback_execution_authorized",
)


def scenario(formation=RuntimeFormation.PRIMARY, reverse=False):
    value = contract_scenario(formation, reverse)

    def health(component, target):
        reference = reference_from_snapshot(component)

        return Layer2HealthReference(
            component=reference,
            observations=tuple(
                Layer2HealthObservation(
                    component=reference,
                    domain=domain,
                    state=(
                        HealthState.UNAVAILABLE
                        if target and domain in (
                            Layer2HealthDomain.COMPONENT_AVAILABILITY,
                            Layer2HealthDomain.CONFIGURATION_INTEGRITY,
                        )
                        else HealthState.HEALTHY
                    ),
                    observer_id=(
                        "target-health-observer"
                        if target else "active-health-observer"
                    ),
                    observed_at=NOW-timedelta(seconds=2),
                    evidence_sha256="c"*64 if target else "d"*64,
                )
                for domain in Layer2HealthDomain
            ),
        )

    target_health = health(value["target"], True)
    active_health = health(value["active"], False)

    readiness = RemediationReadinessReference(
        remediation=value["reference"],
        observer_id="readiness-observer",
        observed_at=NOW-timedelta(seconds=1),
        evidence_sha256="e"*64,
        trusted_configuration_sha256=
            value["expected_configuration_sha256"],
        policy_reference_sha256=
            value["expected_policy_reference_sha256"],
        **{name: True for name in READINESS_ASSERTIONS},
    )

    value.update({
        "target_health": target_health,
        "expected_target_health": target_health,
        "active_health": active_health,
        "expected_active_health": active_health,
        "readiness": readiness,
        "expected_readiness": readiness,
        "expected_readiness_observer": "readiness-observer",
        "maximum_age": AGE,
    })

    return value


def denied(result):
    contract_denied(result)

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


def change(value, name, **updates):
    item = replace(value[name], **updates)
    value[name] = item
    value["expected_"+name] = item


def health_change(value, name, domain, **updates):
    observations = tuple(
        replace(item, **updates)
        if item.domain is domain else item
        for item in value[name].observations
    )

    change(value, name, observations=observations)


@pytest.mark.parametrize("formation", tuple(RuntimeFormation))
@pytest.mark.parametrize("reverse", (False, True))
def test_complete_remediation_eligibility(formation, reverse):
    value = scenario(formation, reverse)
    result = assess_remediation_eligibility(**value)

    assert result.state is State.REVIEWABLE_REFERENCE
    assert result.reviewable
    assert result.reference == value["reference"]

    denied(result)
    denied(value["readiness"])


@pytest.mark.parametrize("name", (
    "target_health", "active_health", "readiness",
))
def test_missing_reference(name):
    value = scenario()
    value[name] = None

    result = assess_remediation_eligibility(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert not result.reviewable
    denied(result)


@pytest.mark.parametrize("name", ("target_health", "active_health"))
@pytest.mark.parametrize("domain", tuple(Layer2HealthDomain))
def test_missing_health_domain(name, domain):
    value = scenario()

    change(
        value, name,
        observations=tuple(
            item for item in value[name].observations
            if item.domain is not domain
        ),
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.INSUFFICIENT_EVIDENCE
    denied(result)


@pytest.mark.parametrize("domain", tuple(Layer2HealthDomain))
def test_unhealthy_active_component(domain):
    value = scenario()

    health_change(
        value, "active_health", domain,
        state=HealthState.UNAVAILABLE,
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("domain", (
    Layer2HealthDomain.COMPONENT_AVAILABILITY,
    Layer2HealthDomain.CONFIGURATION_INTEGRITY,
))
def test_target_must_not_be_available_or_trusted(domain):
    value = scenario()

    health_change(
        value, "target_health", domain,
        state=HealthState.HEALTHY,
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("domain", (
    Layer2HealthDomain.NETWORK_SEGMENTATION,
    Layer2HealthDomain.POLICY_ENFORCEMENT,
    Layer2HealthDomain.TELEMETRY_CONTINUITY,
))
def test_target_containment_health_required(domain):
    value = scenario()

    health_change(
        value, "target_health", domain,
        state=HealthState.UNAVAILABLE,
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("name", ("target_health", "active_health"))
@pytest.mark.parametrize("domain", tuple(Layer2HealthDomain))
@pytest.mark.parametrize("seconds", (60, 61, 300))
def test_stale_health(name, domain, seconds):
    value = scenario()

    health_change(
        value, name, domain,
        observed_at=NOW-timedelta(seconds=seconds),
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.STALE
    denied(result)


@pytest.mark.parametrize("name", ("target_health", "active_health"))
@pytest.mark.parametrize("domain", tuple(Layer2HealthDomain))
def test_future_health(name, domain):
    value = scenario()

    health_change(
        value, name, domain,
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("name", READINESS_ASSERTIONS)
@pytest.mark.parametrize("assertion", (False, None))
def test_readiness_assertions(name, assertion):
    value = scenario()

    change(value, "readiness", **{name: assertion})

    result = assess_remediation_eligibility(**value)

    assert result.state is (
        State.REJECTED if assertion is False
        else State.INSUFFICIENT_EVIDENCE
    )

    denied(result)


@pytest.mark.parametrize("name", READINESS_ASSERTIONS)
@pytest.mark.parametrize("invalid", (0, 1, "true"))
def test_invalid_readiness_assertions(name, invalid):
    with pytest.raises(TypeError):
        replace(scenario()["readiness"], **{name: invalid})


@pytest.mark.parametrize("name", (
    "trusted_configuration_sha256",
    "policy_reference_sha256",
))
def test_readiness_fingerprint_conflict(name):
    value = scenario()

    change(value, "readiness", **{name: "f"*64})

    result = assess_remediation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_readiness_evidence_mismatch():
    value = scenario()

    value["readiness"] = replace(
        value["readiness"], evidence_sha256="f"*64
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_observer_mismatch():
    value = scenario()

    change(
        value, "readiness",
        observer_id="unexpected-observer",
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("observer", (
    "target-health-observer", "active-health-observer",
))
def test_observer_collision(observer):
    value = scenario()

    value["expected_readiness_observer"] = observer
    change(value, "readiness", observer_id=observer)

    result = assess_remediation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_readiness_predates_health():
    value = scenario()

    change(
        value, "readiness",
        observed_at=NOW-timedelta(seconds=3),
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_future_readiness():
    value = scenario()

    change(
        value, "readiness",
        observed_at=NOW+timedelta(seconds=1),
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_stale_complete_reference():
    value = scenario()
    value["evaluated_at"] = NOW+AGE

    result = assess_remediation_eligibility(**value)

    assert result.state is State.STALE
    denied(result)


def test_quarantine_contract_reassessment():
    value = scenario()

    value["target"] = replace(
        value["target"],
        status=ComponentStatus.HEALTHY,
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


def test_active_contract_reassessment():
    value = scenario()

    value["active"] = replace(
        value["active"],
        status=ComponentStatus.UNAVAILABLE,
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.REJECTED
    denied(result)


@pytest.mark.parametrize("name", ("target", "active"))
def test_generation_reassessment(name):
    value = scenario()

    value[name] = replace(
        value[name],
        component_generation=value[name].component_generation+1,
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


def test_record_fingerprint_reassessment():
    value = scenario()

    value["record"] = replace(
        value["record"],
        reason="Modified remediation record",
    )

    result = assess_remediation_eligibility(**value)

    assert result.state is State.CONFLICTING
    denied(result)


@pytest.mark.parametrize("age", (
    timedelta(0), timedelta(seconds=-1),
    timedelta(seconds=301), None, True, 60,
))
def test_invalid_maximum_age(age):
    value = scenario()
    value["maximum_age"] = age

    with pytest.raises(ValueError):
        assess_remediation_eligibility(**value)


@pytest.mark.parametrize("name", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", ("assessment", "readiness"))
def test_authority_immutable(name, kind):
    value = scenario()

    item = (
        assess_remediation_eligibility(**value)
        if kind == "assessment"
        else value["readiness"]
    )

    with pytest.raises((AttributeError, TypeError)):
        setattr(item, name, True)

    assert getattr(item, name) is False
