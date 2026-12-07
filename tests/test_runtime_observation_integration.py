"""Permanent Layer 1 runtime observation regression."""

import json
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.runtime_observation_integration import (
    MAX_GENERATION,
    ObservationDomain,
    ObservationOrigin,
    ObservationState,
    RuntimeObservation,
    RuntimeObservationIntegrationService,
    REQUIRED_DOMAINS,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
AGE = timedelta(minutes=5)

AUTHORITY_FIELDS = (
    "evidence_authenticated",
    "operational_status_verified",
    "laboratory_isolation_verified",
    "operational_execution_authorized",
    "automatic_recovery_authorized",
    "automatic_rotation_authorized",
    "automatic_remediation_authorized",
    "firewall_mutation_authorized",
    "sensor_execution_authorized",
    "trust_restoration_authorized",
    "reintegration_authorized",
)

RECORDED_STATES = tuple(
    state for state in ObservationState
    if state is not ObservationState.STALE
)


def observation(domain=ObservationDomain.HEALTH):
    return RuntimeObservation(
        domain=domain,
        origin=ObservationOrigin.SUPPLIED,
        state=ObservationState.EVIDENCE_CONSISTENT,
        formation="primary",
        layer_id=1,
        component_id="L1-PRIMARY-ACTIVE",
        component_generation=10,
        observer_id="laboratory-observer",
        observed_at=NOW,
        assessment_digest="a" * 64,
        record_digest="b" * 64,
    )


def all_observations():
    return tuple(
        observation(domain)
        for domain in REQUIRED_DOMAINS
    )


def evaluate(items=None, **overrides):
    if items is None:
        items = all_observations()

    options = {
        "formation": "primary",
        "layer_id": 1,
        "component_id": "L1-PRIMARY-ACTIVE",
        "component_generation": 10,
        "evaluated_at": NOW,
        "max_age": AGE,
    }

    options.update(overrides)

    return RuntimeObservationIntegrationService.evaluate(
        items, **options
    )


def test_complete_observation_inventory():
    result = evaluate()

    assert result.complete is True
    assert result.missing_domains == ()
    assert len(result.observations) == 7
    assert result.state is ObservationState.EVIDENCE_CONSISTENT


def test_empty_inventory_is_indeterminate():
    result = evaluate(())

    assert result.complete is False
    assert result.missing_domains == REQUIRED_DOMAINS
    assert result.state is ObservationState.INDETERMINATE

    assert all(
        item["present"] is False
        for item in result.payload()["domains"]
    )


@pytest.mark.parametrize("domain", REQUIRED_DOMAINS)
def test_missing_domain(domain):
    result = evaluate(tuple(
        item for item in all_observations()
        if item.domain is not domain
    ))

    assert result.complete is False
    assert result.missing_domains == (domain,)
    assert result.state is ObservationState.INDETERMINATE


@pytest.mark.parametrize("domain", REQUIRED_DOMAINS)
@pytest.mark.parametrize("state", RECORDED_STATES)
def test_domain_state_propagation(domain, state):
    items = tuple(
        replace(item, state=state)
        if item.domain is domain else item
        for item in all_observations()
    )

    assert evaluate(items).state is state


@pytest.mark.parametrize("domain", REQUIRED_DOMAINS)
def test_synthetic_origin_explicit(domain):
    items = tuple(
        replace(item, origin=ObservationOrigin.SYNTHETIC)
        if item.domain is domain else item
        for item in all_observations()
    )

    result = evaluate(items)

    assert result.contains_synthetic_evidence is True
    assert result.operational_status_verified is False

    selected = next(
        item for item in result.payload()["domains"]
        if item["domain"] == domain.value
    )

    assert selected["origin"] == "SYNTHETIC"


def test_supplied_evidence_never_authenticated():
    result = evaluate()

    assert result.contains_synthetic_evidence is False
    assert result.evidence_authenticated is False


@pytest.mark.parametrize("domain", REQUIRED_DOMAINS)
def test_duplicate_domain_rejected(domain):
    item = observation(domain)

    with pytest.raises(ValueError):
        evaluate((item, item))


@pytest.mark.parametrize(
    "items",
    [[], {}, "", 1, True, (None,), ("invalid",)],
)
def test_invalid_inventory_rejected(items):
    with pytest.raises(TypeError):
        evaluate(items)


def test_inventory_bound():
    with pytest.raises(ValueError):
        evaluate(all_observations() + (observation(),))


@pytest.mark.parametrize(
    "field,value",
    [
        ("formation", "secondary"),
        ("component_id", "different-component"),
        ("component_generation", 11),
    ],
)
def test_cross_scope_observation_rejected(field, value):
    item = replace(observation(), **{field: value})

    with pytest.raises(ValueError, match="scope"):
        evaluate((item,))


@pytest.mark.parametrize(
    "formation",
    ["", "PRIMARY", "other", None, True, 1],
)
def test_invalid_formation(formation):
    with pytest.raises(ValueError):
        replace(observation(), formation=formation)


@pytest.mark.parametrize(
    "layer",
    [0, 2, 8, -1, True, None, "1"],
)
def test_non_layer_one_rejected(layer):
    with pytest.raises((ValueError, TypeError)):
        replace(observation(), layer_id=layer)


@pytest.mark.parametrize(
    "generation",
    [-1, MAX_GENERATION + 1, True, None, "10", 1.5],
)
def test_invalid_generation(generation):
    with pytest.raises((ValueError, TypeError)):
        replace(
            observation(),
            component_generation=generation,
        )


@pytest.mark.parametrize(
    "generation",
    [0, 1, MAX_GENERATION],
)
def test_generation_boundaries(generation):
    item = replace(
        observation(),
        component_generation=generation,
    )

    result = evaluate(
        (item,),
        component_generation=generation,
    )

    assert result.component_generation == generation
    assert result.operational_execution_authorized is False


@pytest.mark.parametrize(
    "field",
    ["assessment_digest", "record_digest"],
)
@pytest.mark.parametrize(
    "value",
    ["", "A" * 64, "g" * 64, "a" * 63, None, 1],
)
def test_invalid_digest_rejected(field, value):
    with pytest.raises((ValueError, TypeError)):
        replace(observation(), **{field: value})


@pytest.mark.parametrize(
    "field",
    ["component_id", "observer_id"],
)
@pytest.mark.parametrize(
    "value",
    ["", " ", "\n", "x" * 257, None, 1],
)
def test_invalid_identifier_rejected(field, value):
    with pytest.raises((ValueError, TypeError)):
        replace(observation(), **{field: value})


@pytest.mark.parametrize(
    "field,value",
    [
        ("domain", "HEALTH"),
        ("domain", None),
        ("origin", "SUPPLIED"),
        ("origin", "AUTHENTICATED"),
        ("origin", "LIVE"),
        ("state", "EVIDENCE_CONSISTENT"),
        ("state", "HEALTHY"),
        ("state", None),
    ],
)
def test_invalid_enum_rejected(field, value):
    with pytest.raises(TypeError):
        replace(observation(), **{field: value})


def test_staleness_cannot_be_supplied():
    with pytest.raises(ValueError):
        replace(
            observation(),
            state=ObservationState.STALE,
        )


@pytest.mark.parametrize(
    "value",
    [
        timedelta(0),
        timedelta(seconds=-1),
        AGE + timedelta(microseconds=1),
        None,
        True,
        300,
    ],
)
def test_invalid_age_rejected(value):
    with pytest.raises(ValueError):
        evaluate(max_age=value)


@pytest.mark.parametrize(
    "value",
    [datetime(2026, 1, 1), None, "2026-01-01", 1],
)
def test_invalid_timestamp_rejected(value):
    with pytest.raises((ValueError, TypeError)):
        replace(observation(), observed_at=value)


def test_future_observation_rejected():
    item = replace(
        observation(),
        observed_at=NOW + timedelta(microseconds=1),
    )

    with pytest.raises(ValueError, match="Future"):
        evaluate((item,))


def test_effective_state_rejects_future_evaluation():
    with pytest.raises(ValueError):
        observation().effective_state(
            NOW - timedelta(microseconds=1),
            AGE,
        )


def test_exact_freshness_boundary():
    result = evaluate(evaluated_at=NOW + AGE)

    assert result.state is ObservationState.EVIDENCE_CONSISTENT


def test_stale_after_exact_boundary():
    result = evaluate(
        evaluated_at=NOW + AGE + timedelta(microseconds=1)
    )

    assert result.state is ObservationState.STALE


@pytest.mark.parametrize("domain", REQUIRED_DOMAINS)
def test_stale_domain_propagation(domain):
    items = tuple(
        replace(
            item,
            observed_at=NOW - AGE - timedelta(microseconds=1),
        )
        if item.domain is domain else item
        for item in all_observations()
    )

    result = evaluate(items)

    assert result.state is ObservationState.STALE
    assert result.complete is True


def test_blocked_has_precedence_over_missing():
    result = evaluate((
        replace(
            observation(),
            state=ObservationState.BLOCKED,
        ),
    ))

    assert result.state is ObservationState.BLOCKED


def test_unavailable_has_precedence_over_missing():
    result = evaluate((
        replace(
            observation(),
            state=ObservationState.UNAVAILABLE,
        ),
    ))

    assert result.state is ObservationState.UNAVAILABLE


def test_snapshot_order_independent():
    original = evaluate()
    reversed_result = evaluate(
        tuple(reversed(all_observations()))
    )

    assert original.snapshot_id == reversed_result.snapshot_id
    assert original.payload() == reversed_result.payload()


@pytest.mark.parametrize(
    "field,value",
    [
        ("observer_id", "different-observer"),
        ("component_generation", 11),
        ("formation", "secondary"),
        ("component_id", "different-component"),
        ("assessment_digest", "c" * 64),
        ("record_digest", "d" * 64),
        ("origin", ObservationOrigin.SYNTHETIC),
        ("domain", ObservationDomain.ACRR),
        ("state", ObservationState.BLOCKED),
        ("observed_at", NOW - timedelta(seconds=1)),
    ],
)
def test_observation_identity_binding(field, value):
    original = observation()
    changed = replace(original, **{field: value})

    assert original.observation_id != changed.observation_id


def test_evaluation_time_changes_snapshot_identity():
    assert (
        evaluate().snapshot_id
        != evaluate(
            evaluated_at=NOW + timedelta(seconds=1)
        ).snapshot_id
    )


def test_policy_lifetime_changes_snapshot_identity():
    assert (
        evaluate().snapshot_id
        != evaluate(
            max_age=timedelta(minutes=1)
        ).snapshot_id
    )


def test_payload_is_detached():
    result = evaluate()
    payload = result.payload()

    payload["domains"][0]["state"] = "CHANGED"
    payload["operational_execution_authorized"] = True

    assert result.payload()["domains"][0]["state"] != "CHANGED"
    assert result.operational_execution_authorized is False


def test_payload_is_json_serializable():
    result = evaluate()

    assert json.loads(json.dumps(
        result.payload()
    )) == result.payload()


def test_payload_excludes_raw_evidence():
    payload = evaluate().payload()
    encoded = json.dumps(payload)

    assert "a" * 64 not in encoded
    assert "b" * 64 not in encoded
    assert "laboratory-observer" not in encoded


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("state", RECORDED_STATES)
def test_authority_always_denied(field, state):
    result = evaluate(tuple(
        replace(item, state=state)
        for item in all_observations()
    ))

    assert getattr(result, field) is False
    assert result.payload()[field] is False


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
def test_empty_inventory_never_grants_authority(field):
    result = evaluate(())

    assert getattr(result, field) is False
    assert result.payload()[field] is False


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
def test_expired_inventory_never_grants_authority(field):
    result = evaluate(
        evaluated_at=NOW + AGE + timedelta(seconds=1)
    )

    assert getattr(result, field) is False
    assert result.payload()[field] is False


def test_observation_immutable():
    item = observation()

    with pytest.raises(FrozenInstanceError):
        item.component_generation = 20


def test_snapshot_immutable():
    result = evaluate()

    with pytest.raises(FrozenInstanceError):
        result.component_generation = 20


def test_secondary_scope_supported():
    items = tuple(
        replace(
            item,
            formation="secondary",
            component_id="L1-SECONDARY-ACTIVE",
        )
        for item in all_observations()
    )

    result = evaluate(
        items,
        formation="secondary",
        component_id="L1-SECONDARY-ACTIVE",
    )

    assert result.complete is True
    assert result.formation == "secondary"
    assert result.operational_status_verified is False


def test_timezone_normalization():
    local_zone = timezone(timedelta(hours=5, minutes=30))

    original = observation()

    changed = replace(
        original,
        observed_at=NOW.astimezone(local_zone),
    )

    assert changed.observed_at == NOW
    assert changed.observation_id == original.observation_id
