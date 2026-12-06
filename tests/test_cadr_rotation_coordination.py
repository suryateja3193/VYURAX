from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.cadr_engine import RotationStatus
from backend.app.core.policy_validator import (
    PolicyValidator,
    PolicyRule,
)
from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)
from backend.app.core.cadr_strategy_evidence import (
    strategy_snapshot_fingerprint,
)
from backend.app.core.cadr_rotation_coordination import (
    RotationCoordinationService,
    RotationCoordinationState as State,
    RotationVerificationEvidence,
    VERIFICATION_ASSERTIONS,
    policy_rules_fingerprint,
)
from backend.app.models.health_models import HealthState

from test_cadr_rotation_safeguards import make_policy_case
from test_cadr_strategy_evidence import NOW, AGE


def prepare(case, **changes):
    context = {
        "expected_observer_id": "observer",
        "expected_target_configuration_digest": "b" * 64,
        "expected_policy_reference_digest": "e" * 64,
        "prepared_at": NOW,
        "max_age": AGE,
    }

    context.update(changes)

    return RotationCoordinationService.prepare(
        *case, **context
    )


def verification_case(
    *,
    formation="primary",
    strategy_changes=None,
    policy_changes=None,
    evidence_changes=None,
    post_health_changes=None,
):
    case = make_policy_case(
        strategy_changes={
            "formation": formation,
            **(strategy_changes or {}),
        },
        policy_changes=policy_changes,
    )

    revision, current, target, component, health = case[:5]

    plan = prepare(case)

    successor = replace(
        revision,
        strategy_generation=revision.strategy_generation + 1,
        active_strategy_id=target.strategy_id,
        configuration_digest="b" * 64,
        updated_at=NOW,
    )

    current_result = replace(
        deepcopy(current),
        status=RotationStatus.INACTIVE,
    )

    target_result = replace(
        deepcopy(target),
        status=RotationStatus.ACTIVE,
    )

    component_result = replace(component)

    post_health = replace(
        health,
        observations=tuple(
            replace(
                observation,
                observer_id="independent-verifier",
            )
            for observation in health.observations
        ),
        **(post_health_changes or {}),
    )

    values = {
        "preparation_id": plan.preparation_id,
        "rotation_id": "laboratory-rotation-001",
        "verifier_id": "independent-verifier",
        "observed_at": NOW,
        "history_digest": "1" * 64,
        "successor_revision_id": successor.revision_id,
        "current_result_fingerprint":
            strategy_snapshot_fingerprint(current_result),
        "target_result_fingerprint":
            strategy_snapshot_fingerprint(target_result),
        "component_result_fingerprint":
            component_snapshot_fingerprint(component_result),
        "post_health_assessment_id":
            post_health.assessment_id,
        "record_digest": "2" * 64,
        **{
            name: True for name in VERIFICATION_ASSERTIONS
        },
    }

    values.update(evidence_changes or {})

    return (
        *case,
        successor,
        current_result,
        target_result,
        component_result,
        post_health,
        RotationVerificationEvidence(**values),
    )


def verify(*case, **changes):
    context = {
        "expected_observer_id": "observer",
        "expected_verifier_id": "independent-verifier",
        "expected_rotation_id": "laboratory-rotation-001",
        "expected_target_configuration_digest": "b" * 64,
        "expected_policy_reference_digest": "e" * 64,
        "prepared_at": NOW,
        "evaluated_at": NOW,
        "max_age": AGE,
    }

    context.update(changes)

    return RotationCoordinationService.verify(
        *case, **context
    )


@pytest.fixture
def case():
    return verification_case()


@pytest.mark.parametrize("formation", ["primary", "secondary"])
def test_valid_preparation(formation):
    case = verification_case(formation=formation)
    plan = prepare(case[:9])

    assert plan.state is State.PREPARED
    assert plan.proposed_generation == 13
    assert plan.reasons == ()

    assert plan.expected_current_fingerprint == (
        strategy_snapshot_fingerprint(case[10])
    )

    assert plan.expected_target_fingerprint == (
        strategy_snapshot_fingerprint(case[11])
    )


@pytest.mark.parametrize("formation", ["primary", "secondary"])
def test_consistent_rotation(formation):
    result = verify(
        *verification_case(formation=formation)
    )

    assert result.state is State.VERIFIED_CONSISTENT
    assert result.reasons == ()


@pytest.mark.parametrize(
    "name",
    [
        "rotation_authorized",
        "automatic_rotation_authorized",
        "durable_preparation_established",
        "strategy_mutation_authorized",
        "configuration_mutation_authorized",
    ],
)
def test_no_preparation_authority(case, name):
    assert getattr(prepare(case[:9]), name) is False


@pytest.mark.parametrize(
    "name",
    [
        "operational_rotation_completed",
        "operational_evidence_authenticated",
        "independent_verifier_authenticated",
        "durable_revision_verified",
        "durable_ownership_verified",
        "live_configuration_verified",
        "rotation_authorized",
        "automatic_rotation_authorized",
        "strategy_mutation_authorized",
        "configuration_mutation_authorized",
    ],
)
def test_no_verification_authority(case, name):
    assert getattr(verify(*case), name) is False


@pytest.mark.parametrize("name", VERIFICATION_ASSERTIONS)
@pytest.mark.parametrize(
    "value,expected",
    [
        (True, State.VERIFIED_CONSISTENT),
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
    ],
)
def test_verification_assertions(name, value, expected):
    case = verification_case(
        evidence_changes={name: value}
    )

    assert verify(*case).state is expected


@pytest.mark.parametrize("name", VERIFICATION_ASSERTIONS)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_assertion_types(case, name, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[-1], **{name: value})


@pytest.mark.parametrize(
    "value,expected",
    [
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
    ],
)
def test_safeguard_state_propagates(value, expected):
    case = verification_case(
        policy_changes={
            "operation_ownership_clear_reported": value
        }
    )

    assert prepare(case[:9]).state is expected
    assert verify(*case).state is expected


@pytest.mark.parametrize(
    "field,value",
    [
        ("strategy_generation", 12),
        ("strategy_generation", 14),
        ("active_strategy_id", "current"),
        ("active_strategy_id", "unrelated"),
        ("configuration_digest", "a" * 64),
        ("formation", "secondary"),
        ("updated_at", NOW-timedelta(seconds=1)),
        ("updated_at", NOW+timedelta(seconds=1)),
    ],
)
def test_successor_revision_conflicts(case, field, value):
    arguments = list(case)

    arguments[9] = replace(
        arguments[9], **{field: value}
    )

    # Rebind the supplied evidence to demonstrate that
    # internally consistent but incorrect results are blocked.
    arguments[-1] = replace(
        arguments[-1],
        successor_revision_id=arguments[9].revision_id,
    )

    assert verify(*arguments).state is State.BLOCKED


@pytest.mark.parametrize("position", [10, 11])
@pytest.mark.parametrize(
    "field,value",
    [
        ("strategy_id", "other-strategy"),
        ("formation", "secondary"),
        ("layer_id", 2),
        ("parameters", {"mode": "modified"}),
        ("verified", False),
        ("enforcement_method", "other-method"),
    ],
)
def test_rebound_strategy_result_conflicts(
    case, position, field, value
):
    arguments = list(case)

    arguments[position] = replace(
        arguments[position], **{field: value}
    )

    evidence_field = (
        "current_result_fingerprint"
        if position == 10
        else "target_result_fingerprint"
    )

    arguments[-1] = replace(
        arguments[-1],
        **{
            evidence_field: strategy_snapshot_fingerprint(
                arguments[position]
            )
        },
    )

    assert verify(*arguments).state is State.BLOCKED


@pytest.mark.parametrize(
    "position,status",
    [
        (10, RotationStatus.ACTIVE),
        (11, RotationStatus.INACTIVE),
    ],
)
def test_failed_role_transition(case, position, status):
    arguments = list(case)

    arguments[position] = replace(
        arguments[position],
        status=status,
    )

    assert verify(*arguments).state is State.BLOCKED


def test_component_generation_changed(case):
    arguments = list(case)

    arguments[12] = replace(
        arguments[12],
        component_generation=21,
    )

    arguments[-1] = replace(
        arguments[-1],
        component_result_fingerprint=(
            component_snapshot_fingerprint(arguments[12])
        ),
    )

    assert verify(*arguments).state is State.BLOCKED


@pytest.mark.parametrize(
    "field,value",
    [
        ("preparation_id", "3" * 64),
        ("rotation_id", "other-rotation"),
        ("verifier_id", "other-verifier"),
        ("successor_revision_id", "3" * 64),
        ("current_result_fingerprint", "3" * 64),
        ("target_result_fingerprint", "3" * 64),
        ("component_result_fingerprint", "3" * 64),
        ("post_health_assessment_id", "3" * 64),
    ],
)
def test_verification_evidence_binding(case, field, value):
    arguments = list(case)

    arguments[-1] = replace(
        arguments[-1], **{field: value}
    )

    assert verify(*arguments).state is State.BLOCKED


def test_verifier_observer_collision(case):
    result = verify(
        *case,
        expected_verifier_id="observer",
    )

    assert result.state is State.BLOCKED
    assert "VERIFIER_OBSERVER_COLLISION" in result.reasons


@pytest.mark.parametrize("position", range(9, 15))
def test_missing_result_information(case, position):
    arguments = list(case)
    arguments[position] = None

    assert verify(*arguments).state is State.INDETERMINATE


@pytest.mark.parametrize(
    "delta,expected",
    [
        (timedelta(0), State.VERIFIED_CONSISTENT),
        (AGE, State.VERIFIED_CONSISTENT),
        (
            AGE + timedelta(microseconds=1),
            State.BLOCKED,
        ),
        (
            -timedelta(microseconds=1),
            State.BLOCKED,
        ),
    ],
)
def test_verification_time_boundary(case, delta, expected):
    assert verify(
        *case,
        evaluated_at=NOW+delta,
    ).state is expected


@pytest.mark.parametrize(
    "delta",
    [
        timedelta(microseconds=1),
        -timedelta(microseconds=1),
    ],
)
def test_verification_evidence_time(case, delta):
    arguments = list(case)

    arguments[-1] = replace(
        arguments[-1],
        observed_at=NOW+delta,
    )

    assert verify(*arguments).state is State.BLOCKED


@pytest.mark.parametrize(
    "state,expected",
    [
        (HealthState.HEALTHY, State.VERIFIED_CONSISTENT),
        (HealthState.DEGRADED, State.BLOCKED),
        (HealthState.UNAVAILABLE, State.BLOCKED),
        (
            HealthState.INDETERMINATE,
            State.INDETERMINATE,
        ),
    ],
)
def test_post_rotation_health(case, state, expected):
    arguments = list(case)

    arguments[13] = replace(
        arguments[13],
        observations=tuple(
            replace(observation, state=state)
            for observation in arguments[13].observations
        ),
    )

    arguments[-1] = replace(
        arguments[-1],
        post_health_assessment_id=arguments[13].assessment_id,
    )

    assert verify(*arguments).state is expected


@pytest.mark.parametrize("count", [0, 1, 2])
def test_post_health_incomplete(case, count):
    arguments = list(case)

    arguments[13] = replace(
        arguments[13],
        observations=arguments[13].observations[:count],
    )

    arguments[-1] = replace(
        arguments[-1],
        post_health_assessment_id=arguments[13].assessment_id,
    )

    assert verify(*arguments).state is State.INDETERMINATE


def test_post_health_verifier_mismatch(case):
    arguments = list(case)

    arguments[13] = replace(
        arguments[13],
        observations=tuple(
            replace(observation, observer_id="observer")
            for observation in arguments[13].observations
        ),
    )

    arguments[-1] = replace(
        arguments[-1],
        post_health_assessment_id=arguments[13].assessment_id,
    )

    assert verify(*arguments).state is State.BLOCKED


def test_post_health_predates_revision(case):
    arguments = list(case)

    updated = NOW + timedelta(seconds=1)

    arguments[9] = replace(
        arguments[9], updated_at=updated
    )

    arguments[-1] = replace(
        arguments[-1],
        successor_revision_id=arguments[9].revision_id,
        observed_at=updated,
    )

    result = verify(
        *arguments,
        evaluated_at=updated,
    )

    assert result.state is State.BLOCKED
    assert "POST_HEALTH_PREDATES_REVISION" in result.reasons


def test_oldest_observation_limits_verification():
    case = verification_case(
        strategy_changes={
            "health_observed_at":
                NOW-timedelta(minutes=2)
        }
    )

    plan = prepare(case[:9])

    assert plan.state is State.PREPARED
    assert plan.evidence_valid_until == (
        NOW+timedelta(minutes=3)
    )

    result = verify(
        *case,
        evaluated_at=NOW+timedelta(minutes=4),
    )

    assert result.state is State.BLOCKED
    assert "UNDERLYING_EVIDENCE_EXPIRED" in result.reasons


def test_policy_content_changes_preparation_identity(case):
    arguments = list(case)

    original = prepare(case[:9])

    arguments[6] = PolicyValidator([
        PolicyRule(
            formation="primary",
            layer_id=1,
            allowed_enforcement_methods={
                "laboratory-policy-a",
                "laboratory-policy-b",
                "additional-method",
            },
            required_parameters={"mode"},
            forbidden_parameters={"forbidden"},
        )
    ])

    changed = prepare(arguments[:9])

    assert changed.state is State.PREPARED
    assert changed.policy_rules_digest != original.policy_rules_digest
    assert changed.preparation_id != original.preparation_id

    # The old verification evidence cannot validate
    # against a modified policy inventory.
    assert verify(*arguments).state is State.BLOCKED


def test_policy_rule_order_canonicalization(case):
    original = case[6]

    rules = list(original.rules.values())

    equivalent = PolicyValidator(
        list(reversed(deepcopy(rules)))
    )

    assert policy_rules_fingerprint(original) == (
        policy_rules_fingerprint(equivalent)
    )


def test_empty_policy_blocks_preparation(case):
    arguments = list(case)
    arguments[6] = PolicyValidator([])

    assert prepare(arguments[:9]).state is State.BLOCKED


@pytest.mark.parametrize(
    "field,value",
    [
        ("preparation_id", "invalid"),
        ("rotation_id", ""),
        ("verifier_id", " verifier"),
        ("history_digest", "A" * 64),
        ("successor_revision_id", None),
        ("current_result_fingerprint", ""),
        ("target_result_fingerprint", "invalid"),
        ("component_result_fingerprint", False),
        ("post_health_assessment_id", None),
        ("record_digest", "invalid"),
        ("observed_at", datetime(2026, 1, 1)),
        ("observed_at", "2026-01-01"),
    ],
)
def test_invalid_evidence_fields(case, field, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[-1], **{field: value})


@pytest.mark.parametrize(
    "age",
    [
        timedelta(0),
        timedelta(seconds=-1),
        AGE+timedelta(microseconds=1),
        True,
        300,
        None,
    ],
)
def test_invalid_evidence_lifetime(case, age):
    with pytest.raises((TypeError, ValueError)):
        verify(*case, max_age=age)


@pytest.mark.parametrize("position", range(9, 15))
def test_invalid_result_types(case, position):
    arguments = list(case)
    arguments[position] = {}

    with pytest.raises((TypeError, ValueError)):
        verify(*arguments)


def test_preparation_immutable(case):
    result = prepare(case[:9])

    with pytest.raises(FrozenInstanceError):
        result.proposed_generation = 99


def test_evidence_immutable(case):
    with pytest.raises(FrozenInstanceError):
        case[-1].verifier_id = "changed"


def test_verification_immutable(case):
    result = verify(*case)

    with pytest.raises(FrozenInstanceError):
        result.state = State.BLOCKED


def test_detached_evidence_payload(case):
    evidence = case[-1]
    before = evidence.evidence_id

    payload = evidence.payload()
    payload["rotation_id"] = "changed"

    assert evidence.evidence_id == before


def test_deterministic_preparation(case):
    first = prepare(case[:9])
    second = prepare(case[:9])

    assert first == second
    assert first.preparation_id == second.preparation_id


def test_deterministic_verification(case):
    first = verify(*case)
    second = verify(*case)

    assert first == second
    assert first.assessment_id == second.assessment_id


def test_no_input_mutation(case):
    before = (
        strategy_snapshot_fingerprint(case[1]),
        strategy_snapshot_fingerprint(case[2]),
        component_snapshot_fingerprint(case[3]),
        policy_rules_fingerprint(case[6]),
    )

    prepare(case[:9])
    verify(*case)

    assert before == (
        strategy_snapshot_fingerprint(case[1]),
        strategy_snapshot_fingerprint(case[2]),
        component_snapshot_fingerprint(case[3]),
        policy_rules_fingerprint(case[6]),
    )


def test_utc_equivalence(case):
    evidence = case[-1]

    equivalent = replace(
        evidence,
        observed_at=NOW.astimezone(
            timezone(timedelta(hours=5, minutes=30))
        ),
    )

    assert equivalent.evidence_id == evidence.evidence_id


def test_blocked_precedes_indeterminate():
    case = verification_case(
        evidence_changes={
            "verifier_id": "other-verifier",
            "ownership_release_reported": None,
        }
    )

    assert verify(*case).state is State.BLOCKED


def test_no_execution_interface():
    for name in (
        "execute",
        "rotate",
        "advance",
        "commit",
        "apply",
        "persist",
    ):
        assert not hasattr(
            RotationCoordinationService, name
        )
