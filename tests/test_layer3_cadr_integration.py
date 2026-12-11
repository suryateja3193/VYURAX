from contextlib import closing
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

from backend.app.core.cadr_engine import (
    CADREngine,
    DefensiveStrategy,
    RotationStatus,
)

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole as CR,
    ComponentStatus as CS,
    Formation as F,
    SecurityComponent,
    MAX_COMPONENT_GENERATION,
)

from backend.app.core.event_store import EventStore

from backend.app.core.policy_validator import (
    PolicyRule, PolicyValidator,
)

from backend.app.core.health_integration import (
    IntegratedHealthAssessment,
)

from backend.app.models.health_models import (
    HealthDomain, HealthObservation, HealthState,
)

from backend.app.core.layer3_cadr_integration import (
    IdentityPolicyReference,
    Layer3RotationRequest,
    RotationAttemptReference,
    RotationReferenceOutcome as O,
    RotationReferenceReason as R,
    configuration_fingerprint,
    assess_layer3_rotation_reference,
    MAX_GENERATION,
    MAX_ATTEMPTS,
)


def now():
    return datetime.now(timezone.utc)


def health_for(component_id, timestamp, **changes):
    values = {
        "component_id": component_id,
        "evaluated_at": timestamp,
        "max_age": timedelta(seconds=60),
        "observations": tuple(
            HealthObservation(
                component_id=component_id,
                domain=domain,
                state=HealthState.HEALTHY,
                observer_id="laboratory-observer",
                observed_at=timestamp,
                evidence_digest="c"*64,
            )
            for domain in HealthDomain
        ),
    }

    values.update(changes)

    return IntegratedHealthAssessment(**values)


def laboratory(
    tmp_path,
    formation=F.PRIMARY,
    *,
    reversed_roles=False,
    established=True,
):
    path = tmp_path / "layer3-cadr-fixture.sqlite3"

    store = EventStore(path)
    manager = ComponentManager(event_store=store)

    prefix = f"L3-{formation.value.upper()}"

    active_id = prefix + (
        "-STANDBY" if reversed_roles else "-ACTIVE"
    )

    standby_id = prefix + (
        "-ACTIVE" if reversed_roles else "-STANDBY"
    )

    active = SecurityComponent(
        component_id=active_id,
        layer_id=3,
        formation=formation,
        function="identity_access_reference",
        role=CR.ACTIVE,
        status=CS.HEALTHY,
        config_verified=True,
    )

    standby = replace(
        active,
        component_id=standby_id,
        role=CR.STANDBY,
        standby_for=active_id,
    )

    manager.register_many([active, standby])

    policy = IdentityPolicyReference("identity-policy-1", 7)

    current = DefensiveStrategy(
        strategy_id="current-strategy",
        layer_id=3,
        formation=formation.value,
        enforcement_method="identity-reference",
        parameters=policy.parameters(),
        status=RotationStatus.ACTIVE,
        verified=True,
    )

    target = replace(
        current,
        strategy_id="target-strategy",
        parameters=policy.parameters(),
        status=RotationStatus.INACTIVE,
    )

    validator = PolicyValidator([
        PolicyRule(
            formation=formation.value,
            layer_id=3,
            allowed_enforcement_methods={"identity-reference"},
            required_parameters=set(policy.parameters()),
            forbidden_parameters={"bypass"},
        )
    ])

    if established:
        store.initialize_strategy_revision(formation.value, 3)

        store.advance_strategy_revision(
            formation.value,
            3,
            expected_generation=0,
            active_strategy_id=current.strategy_id,
            configuration_digest=configuration_fingerprint(
                current.enforcement_method, policy
            ),
        )

    observed = now()

    request = Layer3RotationRequest(
        "rotation-reference-1",
        formation,
        current.strategy_id,
        target.strategy_id,
        active_id,
        standby_id,
        1,
        0,
        0,
        policy,
        observed,
    )

    attempts = RotationAttemptReference(
        formation,
        observed - timedelta(seconds=60),
        observed,
        (),
    )

    return path, {
        "request": request,
        "current_strategy": current,
        "target_strategy": target,
        "policy_validator": validator,
        "active_health": health_for(active_id, observed),
        "standby_health": health_for(standby_id, observed),
        "attempt_reference": attempts,
        "evaluated_at": observed,
    }


def evaluate(path, values, **changes):
    arguments = {**values, **changes}

    with closing(sqlite3.connect(
        path.as_uri()+"?mode=ro",
        uri=True,
    )) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")

        before = connection.total_changes

        result = assess_layer3_rotation_reference(
            connection=connection,
            **arguments,
        )

        assert connection.total_changes == before
        assert connection.in_transaction
        assert connection.execute(
            "PRAGMA query_only"
        ).fetchone()[0] == 1

        connection.rollback()

        return result


def restricted(result):
    for name in (
        "access_granted",
        "privileges_expanded",
        "identity_policy_bypassed",
        "trust_restored",
        "external_configuration_verified",
        "external_configuration_changed",
        "rotation_executed",
        "durable_rotation_ownership_acquired",
        "operational_rate_limit_verified",
        "snapshot_provenance_authenticated",
        "operationally_authorized",
        "operational_execution_authorized",
    ):
        assert getattr(result, name) is False

    assert result.human_review_required is True
    assert result.fresh_authentication_required is True
    assert result.fresh_authorization_required is True


def blocked(result, reason, outcome=O.REJECTED):
    assert result.outcome is outcome
    assert result.reason is reason
    assert result.proposed_strategy_generation is None
    assert result.target_strategy_id is None
    assert result.ownership_snapshot_clear is False
    restricted(result)


def reviewable(result):
    assert result.outcome is O.REVIEWABLE_REFERENCE
    assert result.reason is R.REFERENCE_ONLY
    assert result.proposed_strategy_generation == 2
    assert result.ownership_snapshot_clear is True
    assert result.policy_reference_preserved is True
    assert len(result.health_assessment_ids) == 2
    restricted(result)


@pytest.mark.parametrize("formation", list(F))
@pytest.mark.parametrize("reversed_roles", [False, True])
def test_reference_rotation(tmp_path, formation, reversed_roles):
    path, values = laboratory(
        tmp_path, formation, reversed_roles=reversed_roles
    )

    result = evaluate(path, values)

    reviewable(result)

    assert result.current_strategy_id == "current-strategy"
    assert result.target_strategy_id == "target-strategy"
    assert result.observed_attempt_count == 0


@pytest.mark.parametrize(
    "field",
    ["current_strategy", "target_strategy"],
)
@pytest.mark.parametrize("layer", [1, 2, 4, 5, 6, 7, 8])
def test_cross_layer_strategy_rejected(tmp_path, field, layer):
    path, values = laboratory(tmp_path)

    changed = replace(values[field], layer_id=layer)

    blocked(
        evaluate(path, values, **{field: changed}),
        R.SCOPE_MISMATCH,
    )


@pytest.mark.parametrize(
    "field", ["current_strategy", "target_strategy"]
)
def test_cross_formation_strategy_rejected(tmp_path, field):
    path, values = laboratory(tmp_path)

    changed = replace(values[field], formation="secondary")

    blocked(
        evaluate(path, values, **{field: changed}),
        R.SCOPE_MISMATCH,
    )


def test_cross_formation_component_rejected(tmp_path):
    path, values = laboratory(tmp_path)

    request = replace(
        values["request"],
        standby_component_id="L3-SECONDARY-STANDBY",
    )

    blocked(
        evaluate(path, values, request=request),
        R.SCOPE_MISMATCH,
    )


@pytest.mark.parametrize(
    "field",
    ["current_strategy", "target_strategy"],
)
def test_unverified_strategy_rejected(tmp_path, field):
    path, values = laboratory(tmp_path)

    changed = replace(values[field], verified=False)

    blocked(
        evaluate(path, values, **{field: changed}),
        R.STRATEGY_STATE_MISMATCH,
    )


@pytest.mark.parametrize(
    "field,state",
    [
        ("current_strategy", RotationStatus.INACTIVE),
        ("target_strategy", RotationStatus.ACTIVE),
    ],
)
def test_incorrect_strategy_status(tmp_path, field, state):
    path, values = laboratory(tmp_path)

    changed = replace(values[field], status=state)

    blocked(
        evaluate(path, values, **{field: changed}),
        R.STRATEGY_STATE_MISMATCH,
    )


@pytest.mark.parametrize(
    "field",
    [
        "require_authentication",
        "require_authorization",
        "default_deny",
    ],
)
@pytest.mark.parametrize("invalid", [False, None, 1, "true"])
def test_identity_controls_cannot_be_weakened(
    tmp_path, field, invalid
):
    path, values = laboratory(tmp_path)

    target = values["target_strategy"]
    parameters = dict(target.parameters)
    parameters[field] = invalid

    changed = replace(target, parameters=parameters)

    blocked(
        evaluate(path, values, target_strategy=changed),
        R.POLICY_REFERENCE_MISMATCH,
    )


@pytest.mark.parametrize(
    "field",
    [
        "identity_policy_reference",
        "identity_policy_revision",
        "require_authentication",
        "require_authorization",
        "default_deny",
    ],
)
def test_missing_policy_parameter(tmp_path, field):
    path, values = laboratory(tmp_path)

    target = values["target_strategy"]
    parameters = dict(target.parameters)
    del parameters[field]

    blocked(
        evaluate(
            path,
            values,
            target_strategy=replace(target, parameters=parameters),
        ),
        R.POLICY_REFERENCE_MISMATCH,
    )


@pytest.mark.parametrize(
    "extra",
    ["bypass", "allow_all", "privilege_override"],
)
def test_extra_strategy_parameters_rejected(tmp_path, extra):
    path, values = laboratory(tmp_path)

    target = values["target_strategy"]

    changed = replace(
        target,
        parameters={**target.parameters, extra: True},
    )

    blocked(
        evaluate(path, values, target_strategy=changed),
        R.POLICY_REFERENCE_MISMATCH,
    )


def test_identity_policy_revision_preserved(tmp_path):
    path, values = laboratory(tmp_path)

    target = values["target_strategy"]

    parameters = dict(target.parameters)
    parameters["identity_policy_revision"] += 1

    blocked(
        evaluate(
            path,
            values,
            target_strategy=replace(target, parameters=parameters),
        ),
        R.POLICY_REFERENCE_MISMATCH,
    )


def test_identity_policy_reference_preserved(tmp_path):
    path, values = laboratory(tmp_path)

    target = values["target_strategy"]

    parameters = dict(target.parameters)
    parameters["identity_policy_reference"] = "different-policy"

    blocked(
        evaluate(
            path,
            values,
            target_strategy=replace(target, parameters=parameters),
        ),
        R.POLICY_REFERENCE_MISMATCH,
    )


def test_enforcement_method_preserved(tmp_path):
    path, values = laboratory(tmp_path)

    changed = replace(
        values["target_strategy"],
        enforcement_method="different-method",
    )

    blocked(
        evaluate(path, values, target_strategy=changed),
        R.POLICY_REFERENCE_MISMATCH,
    )


def test_existing_policy_validator_rejection(tmp_path):
    path, values = laboratory(tmp_path)

    validator = PolicyValidator([
        PolicyRule(
            formation="primary",
            layer_id=3,
            allowed_enforcement_methods={"other-method"},
            required_parameters=set(),
            forbidden_parameters=set(),
        )
    ])

    blocked(
        evaluate(path, values, policy_validator=validator),
        R.POLICY_VALIDATION_FAILED,
    )


@pytest.mark.parametrize(
    "field", ["current_strategy", "target_strategy"]
)
def test_strategy_identity_binding(tmp_path, field):
    path, values = laboratory(tmp_path)

    changed = replace(
        values[field],
        strategy_id="unexpected-strategy",
    )

    blocked(
        evaluate(path, values, **{field: changed}),
        R.STRATEGY_BINDING_MISMATCH,
    )


def test_missing_durable_revision(tmp_path):
    path, values = laboratory(tmp_path, established=False)

    blocked(
        evaluate(path, values),
        R.STRATEGY_BINDING_MISMATCH,
        O.UNKNOWN,
    )


@pytest.mark.parametrize(
    "field",
    [
        "expected_strategy_generation",
        "expected_active_generation",
        "expected_standby_generation",
    ],
)
def test_stale_generation_binding(tmp_path, field):
    path, values = laboratory(tmp_path)

    request = replace(values["request"], **{field: 25})

    blocked(
        evaluate(path, values, request=request),
        R.GENERATION_MISMATCH,
    )


def test_durable_configuration_digest_mismatch(tmp_path):
    path, values = laboratory(tmp_path)

    store = EventStore(path)

    store.advance_strategy_revision(
        "primary",
        3,
        expected_generation=1,
        active_strategy_id="current-strategy",
        configuration_digest="f"*64,
    )

    updated = now()

    request = replace(
        values["request"],
        expected_strategy_generation=2,
        observed_at=updated,
    )

    blocked(
        evaluate(
            path,
            values,
            request=request,
            evaluated_at=updated,
        ),
        R.STRATEGY_BINDING_MISMATCH,
    )


def test_durable_active_assignment_mismatch(tmp_path):
    path, values = laboratory(tmp_path)

    store = EventStore(path)

    store.advance_strategy_revision(
        "primary",
        3,
        expected_generation=1,
        active_strategy_id="different-strategy",
        configuration_digest=configuration_fingerprint(
            "identity-reference",
            values["request"].identity_policy,
        ),
    )

    updated = now()

    request = replace(
        values["request"],
        expected_strategy_generation=2,
        observed_at=updated,
    )

    blocked(
        evaluate(
            path,
            values,
            request=request,
            evaluated_at=updated,
        ),
        R.STRATEGY_BINDING_MISMATCH,
    )


def test_existing_recovery_ownership_blocks_rotation(tmp_path):
    path, values = laboratory(tmp_path)

    request = values["request"]

    store = EventStore(path)

    assert store.create_recovery_record(
        recovery_id="isolated-conflicting-recovery",
        active_component_id=request.active_component_id,
        standby_component_id=request.standby_component_id,
        formation=request.formation.value,
        layer_id=3,
        previous_status="healthy",
        reason="Ownership isolation regression fixture",
    ) is True

    blocked(
        evaluate(path, values),
        R.OWNERSHIP_CONFLICT,
    )


@pytest.mark.parametrize(
    "field", ["active_health", "standby_health"]
)
def test_missing_component_health(tmp_path, field):
    path, values = laboratory(tmp_path)

    blocked(
        evaluate(path, values, **{field: None}),
        R.HEALTH_EVIDENCE_MISSING,
        O.UNKNOWN,
    )


def test_health_bound_to_component(tmp_path):
    path, values = laboratory(tmp_path)

    blocked(
        evaluate(
            path,
            values,
            active_health=values["standby_health"],
        ),
        R.HEALTH_EVIDENCE_INVALID,
    )


@pytest.mark.parametrize(
    "field", ["active_health", "standby_health"]
)
def test_expired_health_reference(tmp_path, field):
    path, values = laboratory(tmp_path)

    item = values[field]
    old = values["evaluated_at"] - timedelta(seconds=61)

    changed = replace(
        item,
        evaluated_at=old,
        observations=tuple(
            replace(observation, observed_at=old)
            for observation in item.observations
        ),
    )

    blocked(
        evaluate(path, values, **{field: changed}),
        R.STALE_EVIDENCE,
    )


def test_missing_health_domain(tmp_path):
    path, values = laboratory(tmp_path)

    item = values["active_health"]

    changed = replace(
        item,
        observations=item.observations[:-1],
    )

    blocked(
        evaluate(path, values, active_health=changed),
        R.HEALTH_EVIDENCE_INVALID,
    )


def test_future_health_assessment(tmp_path):
    path, values = laboratory(tmp_path)

    item = values["active_health"]

    changed = replace(
        item,
        evaluated_at=values["evaluated_at"] + timedelta(seconds=1),
    )

    blocked(
        evaluate(path, values, active_health=changed),
        R.FUTURE_EVIDENCE,
    )


@pytest.mark.parametrize("seconds", [300, 301, 600])
def test_stale_request(tmp_path, seconds):
    path, values = laboratory(tmp_path)

    blocked(
        evaluate(
            path,
            values,
            evaluated_at=(
                values["evaluated_at"]+timedelta(seconds=seconds)
            ),
        ),
        R.STALE_EVIDENCE,
    )


def test_future_request(tmp_path):
    path, values = laboratory(tmp_path)

    blocked(
        evaluate(
            path,
            values,
            evaluated_at=(
                values["evaluated_at"]-timedelta(seconds=1)
            ),
        ),
        R.FUTURE_EVIDENCE,
    )


@pytest.mark.parametrize("count", [0, 1, 4, 5, 6])
def test_attempt_limit(tmp_path, count):
    path, values = laboratory(tmp_path)

    timestamp = values["evaluated_at"]

    window = replace(
        values["attempt_reference"],
        attempts=tuple(
            timestamp-timedelta(seconds=count-index)
            for index in range(count)
        ),
    )

    result = evaluate(
        path, values, attempt_reference=window
    )

    if count < MAX_ATTEMPTS:
        reviewable(result)
        assert result.observed_attempt_count == count
    else:
        blocked(result, R.ATTEMPT_LIMIT_REACHED)


def test_attempt_window_boundary(tmp_path):
    path, values = laboratory(tmp_path)

    timestamp = values["evaluated_at"]

    window = replace(
        values["attempt_reference"],
        attempts=(timestamp-timedelta(seconds=60),),
    )

    result = evaluate(path, values, attempt_reference=window)

    reviewable(result)
    assert result.observed_attempt_count == 0


def test_attempt_window_missing(tmp_path):
    path, values = laboratory(tmp_path)

    blocked(
        evaluate(path, values, attempt_reference=None),
        R.ATTEMPT_WINDOW_INCOMPLETE,
        O.UNKNOWN,
    )


def test_incomplete_attempt_coverage(tmp_path):
    path, values = laboratory(tmp_path)

    window = replace(
        values["attempt_reference"],
        coverage_started_at=(
            values["evaluated_at"]-timedelta(seconds=59)
        ),
    )

    blocked(
        evaluate(path, values, attempt_reference=window),
        R.ATTEMPT_WINDOW_INCOMPLETE,
        O.UNKNOWN,
    )


def test_stale_attempt_window(tmp_path):
    path, values = laboratory(tmp_path)

    window = replace(
        values["attempt_reference"],
        observed_at=(
            values["evaluated_at"]-timedelta(seconds=1)
        ),
    )

    blocked(
        evaluate(path, values, attempt_reference=window),
        R.ATTEMPT_WINDOW_INCOMPLETE,
        O.UNKNOWN,
    )


def test_cross_formation_attempt_window(tmp_path):
    path, values = laboratory(tmp_path)

    window = replace(
        values["attempt_reference"],
        formation=F.SECONDARY,
    )

    blocked(
        evaluate(path, values, attempt_reference=window),
        R.SCOPE_MISMATCH,
    )


@pytest.mark.parametrize(
    "foreign_keys,query_only,transaction",
    [
        (True, False, True),
        (False, True, True),
        (True, True, False),
    ],
)
def test_read_only_transaction_required(
    tmp_path, foreign_keys, query_only, transaction
):
    path, values = laboratory(tmp_path)

    with closing(sqlite3.connect(path)) as connection:
        connection.execute(
            f"PRAGMA foreign_keys={int(foreign_keys)}"
        )

        connection.execute(
            f"PRAGMA query_only={int(query_only)}"
        )

        if transaction:
            connection.execute("BEGIN")

        blocked(
            assess_layer3_rotation_reference(
                connection=connection, **values
            ),
            R.READ_ONLY_CONTEXT_REQUIRED,
            O.UNKNOWN,
        )


def test_missing_schema(tmp_path):
    _, values = laboratory(tmp_path)

    with closing(sqlite3.connect(":memory:")) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")

        blocked(
            assess_layer3_rotation_reference(
                connection=connection, **values
            ),
            R.STORAGE_EVIDENCE_UNAVAILABLE,
            O.UNKNOWN,
        )


@pytest.mark.parametrize(
    "field",
    [
        "rotation_reference",
        "current_strategy_id",
        "target_strategy_id",
        "active_component_id",
        "standby_component_id",
    ],
)
@pytest.mark.parametrize("invalid", [None, True, "", "*", "x"*129])
def test_invalid_request_identifiers(tmp_path, field, invalid):
    _, values = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(values["request"], **{field: invalid})


@pytest.mark.parametrize(
    "field",
    [
        "expected_strategy_generation",
        "expected_active_generation",
        "expected_standby_generation",
    ],
)
@pytest.mark.parametrize("invalid", [None, True, -1, "1", 2**63])
def test_invalid_generations(tmp_path, field, invalid):
    _, values = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(values["request"], **{field: invalid})


@pytest.mark.parametrize("invalid", [None, True, 0, -1, "1", 2**63])
def test_invalid_policy_revision(invalid):
    with pytest.raises(ValueError):
        IdentityPolicyReference("policy", invalid)


def test_naive_request_timestamp(tmp_path):
    _, values = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(
            values["request"],
            observed_at=values["evaluated_at"].replace(tzinfo=None),
        )


def test_same_strategy_cannot_rotate(tmp_path):
    _, values = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(
            values["request"],
            target_strategy_id=values["request"].current_strategy_id,
        )


def test_same_component_pair_rejected(tmp_path):
    _, values = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(
            values["request"],
            standby_component_id=values["request"].active_component_id,
        )


def test_unordered_attempts_rejected(tmp_path):
    _, values = laboratory(tmp_path)

    timestamp = values["evaluated_at"]

    with pytest.raises(ValueError):
        replace(
            values["attempt_reference"],
            attempts=(
                timestamp,
                timestamp-timedelta(seconds=1),
            ),
        )


def test_future_attempt_rejected_at_construction(tmp_path):
    _, values = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(
            values["attempt_reference"],
            attempts=(
                values["evaluated_at"]+timedelta(seconds=1),
            ),
        )


def test_reference_fingerprint_deterministic():
    policy = IdentityPolicyReference("policy", 1)

    assert configuration_fingerprint(
        "identity-reference", policy
    ) == configuration_fingerprint(
        "identity-reference", policy
    )


def test_reference_fingerprint_binds_policy_revision():
    first = IdentityPolicyReference("policy", 1)
    second = IdentityPolicyReference("policy", 2)

    assert configuration_fingerprint(
        "identity-reference", first
    ) != configuration_fingerprint(
        "identity-reference", second
    )


def snapshot(path):
    with closing(sqlite3.connect(
        path.as_uri()+"?mode=ro", uri=True
    )) as connection:
        return tuple(connection.iterdump())


def test_database_and_strategy_inputs_unchanged(tmp_path):
    path, values = laboratory(tmp_path)

    before = snapshot(path)

    current = deepcopy(values["current_strategy"])
    target = deepcopy(values["target_strategy"])

    reviewable(evaluate(path, values))

    assert snapshot(path) == before
    assert values["current_strategy"] == current
    assert values["target_strategy"] == target


def test_no_live_rotation_method_called(tmp_path, monkeypatch):
    path, values = laboratory(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("Live CADR rotation attempted")

    monkeypatch.setattr(CADREngine, "rotate", forbidden)

    reviewable(evaluate(path, values))


def test_no_attempt_consumption_or_revision_mutation(tmp_path):
    path, values = laboratory(tmp_path)

    before = snapshot(path)

    first = evaluate(path, values)
    second = evaluate(path, values)

    assert first == second
    assert first.observed_attempt_count == 0
    assert snapshot(path) == before

    reviewable(first)


def test_assessment_is_immutable(tmp_path):
    path, values = laboratory(tmp_path)
    result = evaluate(path, values)

    with pytest.raises(FrozenInstanceError):
        result.operational_execution_authorized = True


def test_no_executable_configuration_payload(tmp_path):
    path, values = laboratory(tmp_path)
    result = evaluate(path, values)

    reviewable(result)

    for name in (
        "parameters",
        "credentials",
        "token",
        "password",
        "command",
        "execution_adapter",
    ):
        assert not hasattr(result, name)
