from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.cadr_engine import (
    DefensiveStrategy,
    RotationStatus,
)
from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)
from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)
from backend.app.core.health_integration import (
    IntegratedHealthAssessment,
)
from backend.app.models.health_models import (
    HealthDomain,
    HealthObservation,
    HealthState,
)
from backend.app.core.cadr_strategy_evidence import (
    StrategyRevisionSnapshot,
    RotationStrategyEvidence,
    RotationEligibilityService,
    RotationEligibilityState as State,
    REQUIRED_ASSERTIONS,
    MAX_GENERATION,
    strategy_snapshot_fingerprint,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
AGE = timedelta(minutes=5)


def make_case(
    *,
    formation="primary",
    revision_changes=None,
    current_changes=None,
    target_changes=None,
    component_changes=None,
    evidence_changes=None,
    health_state=HealthState.HEALTHY,
    health_observer="observer",
    health_domains=tuple(HealthDomain),
    health_observed_at=NOW,
    health_evaluated_at=NOW,
):
    revision = StrategyRevisionSnapshot(
        formation=formation,
        layer_id=1,
        strategy_generation=12,
        active_strategy_id="current",
        configuration_digest="a" * 64,
        updated_at=NOW-timedelta(hours=1),
    )

    current = DefensiveStrategy(
        strategy_id="current",
        layer_id=1,
        formation=formation,
        enforcement_method="laboratory-policy-a",
        parameters={"mode": "a"},
        status=RotationStatus.ACTIVE,
        verified=True,
    )

    target = DefensiveStrategy(
        strategy_id="target",
        layer_id=1,
        formation=formation,
        enforcement_method="laboratory-policy-b",
        parameters={"mode": "b"},
        status=RotationStatus.INACTIVE,
        verified=True,
    )

    component = SecurityComponent(
        component_id="L1-ACTIVE",
        formation=Formation(formation),
        layer_id=1,
        function="perimeter",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
        standby_for=None,
        config_verified=True,
        component_generation=20,
    )

    revision = replace(revision, **(revision_changes or {}))
    current = replace(current, **(current_changes or {}))
    target = replace(target, **(target_changes or {}))
    component = replace(component, **(component_changes or {}))

    health = IntegratedHealthAssessment(
        component_id=component.component_id,
        evaluated_at=health_evaluated_at,
        max_age=AGE,
        observations=tuple(
            HealthObservation(
                component_id=component.component_id,
                domain=domain,
                state=health_state,
                observer_id=health_observer,
                observed_at=health_observed_at,
                evidence_digest="c" * 64,
            )
            for domain in health_domains
        ),
    )

    values = {
        "revision_id": revision.revision_id,
        "current_strategy_fingerprint":
            strategy_snapshot_fingerprint(current),
        "target_strategy_fingerprint":
            strategy_snapshot_fingerprint(target),
        "component_fingerprint":
            component_snapshot_fingerprint(component),
        "current_configuration_digest": "a" * 64,
        "target_configuration_digest": "b" * 64,
        "health_assessment_id": health.assessment_id,
        "observer_id": "observer",
        "observed_at": NOW,
        "record_digest": "d" * 64,
        **{name: True for name in REQUIRED_ASSERTIONS},
    }

    values.update(evidence_changes or {})

    return (
        revision,
        current,
        target,
        component,
        health,
        RotationStrategyEvidence(**values),
    )


def assess(*case, **changes):
    context = {
        "expected_observer_id": "observer",
        "expected_target_configuration_digest": "b" * 64,
        "evaluated_at": NOW,
        "max_age": AGE,
    }

    context.update(changes)

    return RotationEligibilityService.assess(
        *case, **context
    )


@pytest.fixture
def case():
    return make_case()


@pytest.mark.parametrize("formation", ["primary", "secondary"])
def test_consistent_rotation(formation):
    result = assess(*make_case(formation=formation))

    assert result.state is State.EVIDENCE_CONSISTENT
    assert result.reasons == ()


@pytest.mark.parametrize(
    "attribute",
    [
        "rotation_authorized",
        "automatic_rotation_authorized",
        "operational_evidence_authenticated",
        "operational_eligibility_established",
        "durable_revision_verified",
        "durable_ownership_verified",
        "policy_validation_completed",
        "rate_limit_verified",
        "configuration_mutation_authorized",
        "strategy_mutation_authorized",
    ],
)
def test_no_operational_authority(case, attribute):
    assert getattr(assess(*case), attribute) is False


@pytest.mark.parametrize("name", REQUIRED_ASSERTIONS)
@pytest.mark.parametrize(
    "value,expected",
    [
        (True, State.EVIDENCE_CONSISTENT),
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
    ],
)
def test_assertion_matrix(name, value, expected):
    case = make_case(evidence_changes={name: value})

    assert assess(*case).state is expected


@pytest.mark.parametrize("name", REQUIRED_ASSERTIONS)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_assertion_types(case, name, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[-1], **{name: value})


@pytest.mark.parametrize(
    "changes",
    [
        {"strategy_id": "current"},
        {"layer_id": 2},
        {"formation": "secondary"},
        {"verified": False},
        {"status": RotationStatus.ACTIVE},
    ],
)
def test_target_constraints(changes):
    assert assess(
        *make_case(target_changes=changes)
    ).state is State.BLOCKED


@pytest.mark.parametrize(
    "changes",
    [
        {"verified": False},
        {"status": RotationStatus.INACTIVE},
        {"layer_id": 2},
        {"formation": "secondary"},
    ],
)
def test_current_constraints(changes):
    assert assess(
        *make_case(current_changes=changes)
    ).state is State.BLOCKED


@pytest.mark.parametrize(
    "status",
    [
        ComponentStatus.DEGRADED,
        ComponentStatus.UNAVAILABLE,
        ComponentStatus.SUSPECTED_COMPROMISE,
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    ],
)
def test_component_health_requirement(status):
    assert assess(
        *make_case(component_changes={"status": status})
    ).state is State.BLOCKED


@pytest.mark.parametrize(
    "changes",
    [
        {"formation": Formation.SECONDARY},
        {"layer_id": 2},
        {"config_verified": False},
        {"component_generation": MAX_GENERATION},
        {
            "role": ComponentRole.STANDBY,
            "standby_for": "other-active",
        },
    ],
)
def test_component_eligibility(changes):
    assert assess(
        *make_case(component_changes=changes)
    ).state is State.BLOCKED


@pytest.mark.parametrize(
    "changes",
    [
        {"strategy_generation": MAX_GENERATION},
        {"active_strategy_id": "other"},
        {"formation": "secondary"},
        {"configuration_digest": "b" * 64},
        {"updated_at": NOW+timedelta(seconds=1)},
    ],
)
def test_revision_conflicts(changes):
    assert assess(
        *make_case(revision_changes=changes)
    ).state is State.BLOCKED


def test_unestablished_revision():
    case = make_case(
        revision_changes={
            "strategy_generation": 0,
            "active_strategy_id": None,
            "configuration_digest": None,
        }
    )

    assert assess(*case).state is State.INDETERMINATE


@pytest.mark.parametrize(
    "name,value",
    [
        ("revision_id", "e" * 64),
        ("current_strategy_fingerprint", "e" * 64),
        ("target_strategy_fingerprint", "e" * 64),
        ("component_fingerprint", "e" * 64),
        ("current_configuration_digest", "e" * 64),
        ("target_configuration_digest", "e" * 64),
        ("health_assessment_id", "e" * 64),
        ("observer_id", "other"),
    ],
)
def test_evidence_bindings(name, value):
    assert assess(
        *make_case(evidence_changes={name: value})
    ).state is State.BLOCKED


@pytest.mark.parametrize(
    "delta,expected",
    [
        (timedelta(0), State.EVIDENCE_CONSISTENT),
        (AGE, State.EVIDENCE_CONSISTENT),
        (
            AGE+timedelta(microseconds=1),
            State.BLOCKED,
        ),
        (
            -timedelta(microseconds=1),
            State.BLOCKED,
        ),
    ],
)
def test_freshness(case, delta, expected):
    assert assess(
        *case, evaluated_at=NOW+delta
    ).state is expected


@pytest.mark.parametrize(
    "age",
    [
        timedelta(0),
        timedelta(seconds=-1),
        AGE+timedelta(microseconds=1),
        300,
        True,
        None,
    ],
)
def test_invalid_age(case, age):
    with pytest.raises((TypeError, ValueError)):
        assess(*case, max_age=age)


@pytest.mark.parametrize(
    "state,expected",
    [
        (HealthState.HEALTHY, State.EVIDENCE_CONSISTENT),
        (HealthState.DEGRADED, State.BLOCKED),
        (HealthState.UNAVAILABLE, State.BLOCKED),
        (HealthState.INDETERMINATE, State.INDETERMINATE),
    ],
)
def test_health_assessment(state, expected):
    assert assess(
        *make_case(health_state=state)
    ).state is expected


@pytest.mark.parametrize("count", [0, 1, 2])
def test_missing_health_domains(count):
    case = make_case(
        health_domains=tuple(HealthDomain)[:count]
    )

    assert assess(*case).state is State.INDETERMINATE


def test_stale_underlying_health():
    case = make_case(
        health_observed_at=NOW-AGE-timedelta(seconds=1)
    )

    assert assess(*case).state is State.INDETERMINATE


def test_health_observer_mismatch():
    assert assess(
        *make_case(health_observer="other")
    ).state is State.BLOCKED


def test_future_health_assessment():
    assert assess(
        *make_case(
            health_evaluated_at=NOW+timedelta(seconds=1)
        )
    ).state is State.BLOCKED


@pytest.mark.parametrize("position", [4, 5])
def test_missing_inputs(case, position):
    arguments = list(case)
    arguments[position] = None

    assert assess(*arguments).state is State.INDETERMINATE


@pytest.mark.parametrize("position", range(6))
def test_invalid_input_types(case, position):
    arguments = list(case)
    arguments[position] = {}

    with pytest.raises((TypeError, ValueError)):
        assess(*arguments)


@pytest.mark.parametrize(
    "field,value",
    [
        ("formation", "unknown"),
        ("layer_id", True),
        ("layer_id", 2),
        ("strategy_generation", -1),
        ("strategy_generation", True),
        ("strategy_generation", MAX_GENERATION+1),
        ("strategy_generation", 0),
        ("active_strategy_id", ""),
        ("active_strategy_id", None),
        ("configuration_digest", None),
        ("configuration_digest", "A" * 64),
        ("updated_at", datetime(2026, 1, 1)),
    ],
)
def test_invalid_revision_fields(case, field, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[0], **{field: value})


@pytest.mark.parametrize(
    "field,value",
    [
        ("revision_id", "invalid"),
        ("current_strategy_fingerprint", "A" * 64),
        ("target_strategy_fingerprint", None),
        ("component_fingerprint", ""),
        ("record_digest", "invalid"),
        ("observer_id", " observer"),
        ("observed_at", datetime(2026, 1, 1)),
    ],
)
def test_invalid_evidence_fields(case, field, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[-1], **{field: value})


@pytest.mark.parametrize(
    "parameters",
    [
        {"value": float("nan")},
        {"value": float("inf")},
        {"value": {1, 2}},
        {"value": b"bytes"},
        {1: "not-string-key"},
        {"value": MAX_GENERATION+1},
        {"value": object()},
        [],
    ],
)
def test_invalid_strategy_parameters(case, parameters):
    strategy = replace(case[1], parameters=parameters)

    with pytest.raises((TypeError, ValueError)):
        strategy_snapshot_fingerprint(strategy)


def test_strategy_parameter_canonicalization(case):
    first = replace(
        case[1], parameters={"a": 1, "b": 2}
    )

    second = replace(
        case[1], parameters={"b": 2, "a": 1}
    )

    assert (
        strategy_snapshot_fingerprint(first)
        == strategy_snapshot_fingerprint(second)
    )


def test_strategy_mutation_breaks_binding(case):
    arguments = list(case)

    arguments[2] = replace(
        arguments[2],
        parameters={"mode": "changed"},
    )

    result = assess(*arguments)

    assert result.state is State.BLOCKED
    assert "TARGET_STRATEGY_MISMATCH" in result.reasons


def test_generation_change_breaks_binding(case):
    arguments = list(case)

    arguments[0] = replace(
        arguments[0], strategy_generation=13
    )

    assert assess(*arguments).state is State.BLOCKED


def test_component_generation_change_breaks_binding(case):
    arguments = list(case)

    arguments[3] = replace(
        arguments[3], component_generation=21
    )

    assert assess(*arguments).state is State.BLOCKED


def test_blocked_precedes_unknown():
    case = make_case(
        evidence_changes={
            "observer_id": "other",
            "rotation_need_corroborated": None,
        }
    )

    assert assess(*case).state is State.BLOCKED


def test_revision_immutable(case):
    with pytest.raises(FrozenInstanceError):
        case[0].strategy_generation = 99


def test_evidence_immutable(case):
    with pytest.raises(FrozenInstanceError):
        case[-1].observer_id = "changed"


def test_assessment_immutable(case):
    result = assess(*case)

    with pytest.raises(FrozenInstanceError):
        result.state = State.BLOCKED


def test_detached_payload(case):
    evidence = case[-1]
    before = evidence.evidence_id

    payload = evidence.payload()
    payload["observer_id"] = "changed"

    assert evidence.evidence_id == before


def test_deterministic_assessment(case):
    first = assess(*case)
    second = assess(*case)

    assert first == second
    assert first.assessment_id == second.assessment_id


def test_no_strategy_or_component_mutation(case):
    before = (
        strategy_snapshot_fingerprint(case[1]),
        strategy_snapshot_fingerprint(case[2]),
        component_snapshot_fingerprint(case[3]),
    )

    assess(*case)

    after = (
        strategy_snapshot_fingerprint(case[1]),
        strategy_snapshot_fingerprint(case[2]),
        component_snapshot_fingerprint(case[3]),
    )

    assert before == after


def test_no_execution_interface():
    for name in (
        "execute", "rotate", "advance", "commit", "apply"
    ):
        assert not hasattr(RotationEligibilityService, name)
