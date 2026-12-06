"""Permanent regression tests for integrated health assessments."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product
import hashlib

import pytest

from backend.app.core.health_integration import (
    HealthIntegrationService,
    IntegratedHealthAssessment,
)
from backend.app.models.health_models import (
    HealthDomain,
    HealthObservation,
    HealthState,
)
from backend.app.core.suricata_health import (
    SuricataHealthEvidence,
    SuricataHealthEvaluator,
)
from backend.app.core.firewall_health import (
    FirewallHealthEvidence,
    FirewallHealthEvaluator,
)
from backend.app.core.configuration_health import (
    ConfigurationHealthEvidence,
    ConfigurationHealthEvaluator,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)
COMPONENT = "L1-PRIMARY-ACTIVE"
OBSERVER = "laboratory-observer"
DIGEST = hashlib.sha256(b"accepted evidence").hexdigest()

DOMAINS = tuple(HealthDomain)
STATES = tuple(HealthState)


def observation(domain, state=HealthState.HEALTHY, **changes):
    stale = state is HealthState.STALE

    values = {
        "component_id": COMPONENT,
        "observer_id": OBSERVER,
        "domain": domain,
        "state": HealthState.HEALTHY if stale else state,
        "observed_at": (
            NOW - timedelta(seconds=61) if stale else NOW
        ),
        "evidence_digest": DIGEST,
    }

    values.update(changes)
    return HealthObservation(**values)


def observations():
    return tuple(observation(domain) for domain in DOMAINS)


def assess(items=None, **changes):
    values = {
        "component_id": COMPONENT,
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)

    return HealthIntegrationService.evaluate(
        observations() if items is None else items,
        **values,
    )


@pytest.mark.parametrize(
    "states",
    list(product(STATES, repeat=3)),
)
def test_complete_health_matrix(states):
    items = tuple(
        observation(domain, state)
        for domain, state in zip(DOMAINS, states)
    )

    if HealthState.UNAVAILABLE in states:
        expected = HealthState.UNAVAILABLE
    elif HealthState.DEGRADED in states:
        expected = HealthState.DEGRADED
    elif HealthState.STALE in states:
        expected = HealthState.STALE
    elif HealthState.INDETERMINATE in states:
        expected = HealthState.INDETERMINATE
    else:
        expected = HealthState.HEALTHY

    result = assess(items)

    assert result.state is expected
    assert result.complete is True

    assert {
        item.domain: item.state
        for item in result.results
    } == dict(zip(DOMAINS, states))


@pytest.mark.parametrize(
    "present",
    list(product([True, False], repeat=3)),
)
def test_domain_inventory(present):
    items = tuple(
        observation(domain)
        for domain, include in zip(DOMAINS, present)
        if include
    )

    result = assess(items)

    assert result.complete is all(present)
    assert set(result.missing_domains) == {
        domain for domain, include in zip(DOMAINS, present)
        if not include
    }

    expected = (
        HealthState.HEALTHY if all(present)
        else HealthState.INDETERMINATE
    )

    assert result.state is expected


@pytest.mark.parametrize("domain", DOMAINS)
def test_duplicate_domain_rejected(domain):
    item = observation(domain)

    with pytest.raises(ValueError):
        assess((item, item))


@pytest.mark.parametrize("domain", DOMAINS)
def test_cross_component_rejected(domain):
    item = observation(
        domain, component_id="L1-SECONDARY-ACTIVE"
    )

    with pytest.raises(ValueError):
        assess((item,))


@pytest.mark.parametrize("domain", DOMAINS)
def test_future_observation_rejected(domain):
    item = observation(
        domain, observed_at=NOW + timedelta(seconds=1)
    )

    with pytest.raises(ValueError):
        assess((item,))


@pytest.mark.parametrize("value", [[], {}, "bad", False, 1])
def test_invalid_inventory(value):
    with pytest.raises(ValueError):
        assess(value)


@pytest.mark.parametrize("value", [None, False, {}, "bad", 1])
def test_invalid_observation(value):
    with pytest.raises(ValueError):
        assess((value,))


@pytest.mark.parametrize(
    "value",
    [None, "", " ", " bad", "bad ", "x" * 257, True, 1],
)
def test_invalid_component(value):
    with pytest.raises(ValueError):
        assess(component_id=value)


@pytest.mark.parametrize(
    "value",
    [None, True, 123, "now", datetime(2026, 1, 1)],
)
def test_invalid_evaluation_timestamp(value):
    with pytest.raises(ValueError):
        assess(evaluated_at=value)


@pytest.mark.parametrize(
    "value",
    [None, True, 60, "60", timedelta(0), timedelta(seconds=-1)],
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        assess(max_age=value)


@pytest.mark.parametrize(
    "age,expected",
    [
        (0, HealthState.HEALTHY),
        (59, HealthState.HEALTHY),
        (60, HealthState.HEALTHY),
        (61, HealthState.STALE),
    ],
)
def test_freshness_boundary(age, expected):
    result = assess(
        evaluated_at=NOW + timedelta(seconds=age)
    )

    assert result.state is expected


def test_order_independent_identity():
    first = assess(observations())
    second = assess(tuple(reversed(observations())))

    assert first.payload() == second.payload()
    assert first.assessment_id == second.assessment_id


def test_identity_binds_threshold():
    assert assess().assessment_id != assess(
        max_age=timedelta(seconds=61)
    ).assessment_id


def test_identity_binds_timestamp():
    assert assess().assessment_id != assess(
        evaluated_at=NOW + timedelta(seconds=1)
    ).assessment_id


def test_identity_binds_observations():
    items = list(observations())

    items[0] = replace(
        items[0], evidence_digest="a" * 64
    )

    assert assess().assessment_id != assess(
        tuple(items)
    ).assessment_id


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))

    assert assess(
        evaluated_at=NOW.astimezone(offset)
    ).assessment_id == assess().assessment_id


def test_immutable_assessment():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.component_id = "changed"


def test_immutable_domain_result():
    result = assess().results[0]

    with pytest.raises(FrozenInstanceError):
        result.state = HealthState.UNAVAILABLE


def test_detached_payload():
    result = assess()
    payload = result.payload()
    payload["domains"][0]["state"] = "UNAVAILABLE"

    assert result.state is HealthState.HEALTHY


@pytest.mark.parametrize(
    "state",
    [HealthState.UNAVAILABLE, HealthState.DEGRADED],
)
def test_known_failure_not_hidden_by_missing_domains(state):
    result = assess((observation(DOMAINS[0], state),))

    assert result.state is state
    assert result.complete is False


def test_secondary_component_assessment():
    component = "L1-SECONDARY-ACTIVE"

    items = tuple(
        observation(domain, component_id=component)
        for domain in DOMAINS
    )

    result = assess(items, component_id=component)

    assert result.component_id == component
    assert result.state is HealthState.HEALTHY


def test_suricata_firewall_configuration_integration():
    suricata = SuricataHealthEvaluator.evaluate(
        SuricataHealthEvidence(
            process_running=True,
            telemetry_readable=True,
            configuration_valid=True,
            last_telemetry_at=NOW,
            observed_at=NOW,
        ),
        component_id=COMPONENT,
        observer_id=OBSERVER,
        max_telemetry_age=LIMIT,
    )

    firewall = FirewallHealthEvaluator.evaluate(
        FirewallHealthEvidence(
            backend_available=True,
            ruleset_readable=True,
            policy_consistent=True,
            enforcement_verified=True,
            observed_at=NOW,
        ),
        component_id=COMPONENT,
        observer_id=OBSERVER,
    )

    configuration = ConfigurationHealthEvaluator.evaluate(
        ConfigurationHealthEvidence(
            expected_digest=DIGEST,
            observed_digest=DIGEST,
            configuration_readable=True,
            permissions_verified=True,
            schema_valid=True,
            observed_at=NOW,
        ),
        component_id=COMPONENT,
        observer_id=OBSERVER,
    )

    result = assess((suricata, firewall, configuration))

    assert result.state is HealthState.HEALTHY
    assert result.complete is True

    assert {
        item.observation_id for item in result.results
    } == {
        suricata.observation_id,
        firewall.observation_id,
        configuration.observation_id,
    }


def test_no_operational_authority():
    for name in (
        "execute", "apply", "recover", "rotate",
        "set_component_status", "modify_firewall",
    ):
        assert not hasattr(HealthIntegrationService, name)
        assert not hasattr(IntegratedHealthAssessment, name)
