from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.cadr_engine import RotationStatus
from backend.app.core.policy_validator import PolicyValidator, PolicyRule
from backend.app.core.cadr_strategy_evidence import (
    RotationEligibilityService,
    MAX_GENERATION,
    strategy_snapshot_fingerprint,
)
from backend.app.core.cadr_rotation_safeguards import (
    RotationAttemptWindow,
    RotationPolicyEvidence,
    RotationSafeguardService,
    RotationSafeguardState as State,
    POLICY_ASSERTIONS,
    MAX_ATTEMPT_RECORDS,
    ROTATION_WINDOW,
)

from test_cadr_strategy_evidence import (
    make_case,
    NOW,
    AGE,
)


def make_policy_case(
    *,
    strategy_changes=None,
    window_changes=None,
    policy_changes=None,
):
    case = make_case(**(strategy_changes or {}))

    eligibility = RotationEligibilityService.assess(
        *case,
        expected_observer_id="observer",
        expected_target_configuration_digest="b" * 64,
        evaluated_at=NOW,
        max_age=AGE,
    )

    window_values = {
        "formation": case[0].formation,
        "layer_id": 1,
        "observed_at": NOW,
        "coverage_started_at": NOW-ROTATION_WINDOW,
        "attempts": (),
    }

    window_values.update(window_changes or {})
    window = RotationAttemptWindow(**window_values)

    values = {
        "eligibility_assessment_id":
            eligibility.assessment_id,
        "policy_reference_digest": "e" * 64,
        "attempt_window_id": window.window_id,
        "observer_id": "observer",
        "observed_at": NOW,
        "record_digest": "f" * 64,
        **{name: True for name in POLICY_ASSERTIONS},
    }

    values.update(policy_changes or {})

    return (
        *case,
        PolicyValidator([
            PolicyRule(
                formation=case[0].formation,
                layer_id=1,
                allowed_enforcement_methods={
                    "laboratory-policy-a",
                    "laboratory-policy-b",
                },
                required_parameters={"mode"},
                forbidden_parameters={"forbidden"},
            )
        ]),
        window,
        RotationPolicyEvidence(**values),
    )


def assess(*case, **changes):
    context = {
        "expected_observer_id": "observer",
        "expected_target_configuration_digest": "b" * 64,
        "expected_policy_reference_digest": "e" * 64,
        "evaluated_at": NOW,
        "max_age": AGE,
    }

    context.update(changes)

    return RotationSafeguardService.assess(
        *case, **context
    )


@pytest.fixture
def case():
    return make_policy_case()


@pytest.mark.parametrize("formation", ["primary", "secondary"])
def test_consistent_policy(formation):
    case = make_policy_case(
        strategy_changes={"formation": formation}
    )

    result = assess(*case)

    assert result.state is State.EVIDENCE_CONSISTENT
    assert result.laboratory_policy_valid is True
    assert result.proposed_generation == 13
    assert result.current_generation == 12
    assert result.observed_attempt_count == 0
    assert result.reasons == ()


@pytest.mark.parametrize(
    "name",
    [
        "rotation_authorized",
        "automatic_rotation_authorized",
        "operational_evidence_authenticated",
        "operational_eligibility_established",
        "operational_policy_validated",
        "operational_rate_limit_verified",
        "durable_revision_verified",
        "durable_ownership_verified",
        "strategy_mutation_authorized",
        "configuration_mutation_authorized",
    ],
)
def test_authority_separation(case, name):
    assert getattr(assess(*case), name) is False


@pytest.mark.parametrize("name", POLICY_ASSERTIONS)
@pytest.mark.parametrize(
    "value,expected",
    [
        (True, State.EVIDENCE_CONSISTENT),
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
    ],
)
def test_policy_assertion_matrix(name, value, expected):
    case = make_policy_case(
        policy_changes={name: value}
    )

    result = assess(*case)

    assert result.state is expected

    if expected is not State.EVIDENCE_CONSISTENT:
        assert result.proposed_generation is None


@pytest.mark.parametrize("name", POLICY_ASSERTIONS)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_assertion_types(case, name, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[-1], **{name: value})


@pytest.mark.parametrize("count", range(8))
def test_rotation_attempt_limit(count):
    attempts = tuple(
        NOW-timedelta(seconds=offset)
        for offset in reversed(range(count))
    )

    case = make_policy_case(
        window_changes={"attempts": attempts}
    )

    result = assess(*case)

    assert result.observed_attempt_count == count

    if count >= 5:
        assert result.state is State.BLOCKED
        assert result.proposed_generation is None
        assert "ROTATION_ATTEMPT_LIMIT_REACHED" in result.reasons

    else:
        assert result.state is State.EVIDENCE_CONSISTENT


@pytest.mark.parametrize(
    "offset,expected",
    [
        (timedelta(seconds=60), 0),
        (
            timedelta(seconds=60)-timedelta(microseconds=1),
            1,
        ),
        (timedelta(seconds=1), 1),
        (timedelta(0), 1),
    ],
)
def test_rolling_window_boundary(offset, expected):
    case = make_policy_case(
        window_changes={"attempts": (NOW-offset,)}
    )

    assert assess(*case).observed_attempt_count == expected


def test_duplicate_timestamps_count_separately():
    case = make_policy_case(
        window_changes={"attempts": (NOW,)*5}
    )

    assert assess(*case).state is State.BLOCKED


def test_incomplete_attempt_window():
    case = make_policy_case(
        window_changes={
            "coverage_started_at":
                NOW-timedelta(seconds=59)
        }
    )

    result = assess(*case)

    assert result.state is State.INDETERMINATE
    assert "ATTEMPT_WINDOW_INCOMPLETE" in result.reasons


def test_historical_attempt_window():
    case = make_policy_case(
        window_changes={
            "observed_at": NOW-timedelta(seconds=1)
        }
    )

    result = assess(*case)

    assert result.state is State.INDETERMINATE
    assert "ATTEMPT_WINDOW_NOT_CURRENT" in result.reasons


def test_future_attempt_window():
    case = make_policy_case(
        window_changes={
            "observed_at": NOW+timedelta(seconds=1)
        }
    )

    assert assess(*case).state is State.BLOCKED


def test_cross_formation_attempt_window():
    case = make_policy_case(
        window_changes={"formation": "secondary"}
    )

    assert assess(*case).state is State.BLOCKED


@pytest.mark.parametrize(
    "generation,expected",
    [
        (1, State.EVIDENCE_CONSISTENT),
        (MAX_GENERATION-2, State.EVIDENCE_CONSISTENT),
        (MAX_GENERATION-1, State.BLOCKED),
        (MAX_GENERATION, State.BLOCKED),
    ],
)
def test_generation_boundary(generation, expected):
    case = make_policy_case(
        strategy_changes={
            "revision_changes":{
                "strategy_generation": generation
            }
        }
    )

    result = assess(*case)

    assert result.state is expected

    if expected is State.EVIDENCE_CONSISTENT:
        assert result.proposed_generation == generation + 1

    else:
        assert result.proposed_generation is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("eligibility_assessment_id", "0" * 64),
        ("policy_reference_digest", "0" * 64),
        ("attempt_window_id", "0" * 64),
        ("observer_id", "different-observer"),
    ],
)
def test_policy_evidence_binding(field, value):
    case = make_policy_case(
        policy_changes={field: value}
    )

    assert assess(*case).state is State.BLOCKED


@pytest.mark.parametrize(
    "delta",
    [
        timedelta(microseconds=1),
        -timedelta(microseconds=1),
        -AGE-timedelta(seconds=1),
    ],
)
def test_policy_evidence_time_conflict(delta):
    case = make_policy_case(
        policy_changes={"observed_at": NOW+delta}
    )

    assert assess(*case).state is State.BLOCKED


@pytest.mark.parametrize("position", [7, 8])
def test_missing_policy_information(case, position):
    arguments = list(case)
    arguments[position] = None

    result = assess(*arguments)

    assert result.state is State.INDETERMINATE
    assert result.proposed_generation is None


@pytest.mark.parametrize(
    "changes",
    [
        {"target_changes":{"verified":False}},
        {"target_changes":{"formation":"secondary"}},
        {"component_changes":{"config_verified":False}},
        {"evidence_changes":{
            "operation_ownership_clear_reported":False
        }},
    ],
)
def test_blocked_eligibility_propagates(changes):
    case = make_policy_case(strategy_changes=changes)

    result = assess(*case)

    assert result.state is State.BLOCKED
    assert result.proposed_generation is None


def test_indeterminate_eligibility_propagates():
    case = make_policy_case(
        strategy_changes={
            "evidence_changes":{
                "rotation_need_corroborated":None
            }
        }
    )

    assert assess(*case).state is State.INDETERMINATE


def test_actual_validator_rejection(case, monkeypatch):
    # Inject a deterministic rejection in an isolated test;
    # the original implementation is restored by pytest.
    class Rejection:
        valid = False
        errors = ("laboratory policy rejection",)

    monkeypatch.setattr(
        PolicyValidator,
        "validate",
        lambda self, strategy: Rejection(),
    )

    result = assess(*case)

    assert result.state is State.BLOCKED
    assert result.laboratory_policy_valid is False
    assert "LABORATORY_POLICY_REJECTED" in result.reasons


def test_policy_validator_error(case, monkeypatch):
    def fail(self, strategy):
        raise RuntimeError("Invalid laboratory policy.")

    monkeypatch.setattr(
        PolicyValidator, "validate", fail
    )

    assert assess(*case).state is State.BLOCKED


@pytest.mark.parametrize(
    "field,value",
    [
        ("formation", "invalid"),
        ("layer_id", 2),
        ("layer_id", True),
        ("observed_at", datetime(2026, 1, 1)),
        ("coverage_started_at", NOW+timedelta(seconds=1)),
        ("attempts", []),
        ("attempts", (NOW+timedelta(seconds=1),)),
        ("attempts", (NOW-timedelta(seconds=61),)),
        ("attempts", (NOW, NOW-timedelta(seconds=1))),
        ("attempts", (NOW,)*(MAX_ATTEMPT_RECORDS+1)),
    ],
)
def test_invalid_attempt_windows(case, field, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[7], **{field:value})


@pytest.mark.parametrize(
    "field,value",
    [
        ("eligibility_assessment_id", "invalid"),
        ("policy_reference_digest", "A"*64),
        ("attempt_window_id", None),
        ("record_digest", ""),
        ("observer_id", " observer"),
        ("observed_at", datetime(2026, 1, 1)),
    ],
)
def test_invalid_policy_evidence(case, field, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[-1], **{field:value})


@pytest.mark.parametrize("position", [6, 7, 8])
def test_invalid_arguments(case, position):
    arguments = list(case)
    arguments[position] = {}

    with pytest.raises((TypeError, ValueError)):
        assess(*arguments)


def test_no_strategy_mutation(case):
    before = (
        strategy_snapshot_fingerprint(case[1]),
        strategy_snapshot_fingerprint(case[2]),
    )

    assess(*case)

    assert before == (
        strategy_snapshot_fingerprint(case[1]),
        strategy_snapshot_fingerprint(case[2]),
    )

    assert case[1].status is RotationStatus.ACTIVE
    assert case[2].status is RotationStatus.INACTIVE


def test_attempt_window_immutable(case):
    with pytest.raises(FrozenInstanceError):
        case[7].attempts = (NOW,)


def test_policy_evidence_immutable(case):
    with pytest.raises(FrozenInstanceError):
        case[8].observer_id = "changed"


def test_assessment_immutable(case):
    result = assess(*case)

    with pytest.raises(FrozenInstanceError):
        result.proposed_generation = 99


def test_detached_window_payload(case):
    window = case[7]
    before = window.window_id

    payload = window.payload()
    payload["attempts"].append(NOW.isoformat())

    assert window.window_id == before


def test_detached_policy_payload(case):
    evidence = case[8]
    before = evidence.evidence_id

    payload = evidence.payload()
    payload["observer_id"] = "changed"

    assert evidence.evidence_id == before


def test_deterministic_assessment(case):
    first = assess(*case)
    second = assess(*case)

    assert first == second
    assert first.assessment_id == second.assessment_id


def test_blocked_precedes_indeterminate():
    case = make_policy_case(
        policy_changes={
            "observer_id":"other",
            "policy_reference_consistent":None,
        }
    )

    assert assess(*case).state is State.BLOCKED


def test_utc_equivalence(case):
    window = case[7]

    equivalent = replace(
        window,
        observed_at=NOW.astimezone(
            timezone(timedelta(hours=5, minutes=30))
        ),
    )

    assert window.window_id == equivalent.window_id


def test_no_execution_interface():
    for name in (
        "execute", "rotate", "advance",
        "commit", "apply", "persist",
    ):
        assert not hasattr(RotationSafeguardService, name)


@pytest.mark.parametrize(
    "formation", ["primary", "secondary"]
)
@pytest.mark.parametrize(
    "restriction",
    [
        "empty-policy",
        "target-method-denied",
        "required-parameter-missing",
        "forbidden-parameter-present",
    ],
)
def test_real_policy_rule_enforcement(
    formation, restriction
):
    arguments = list(
        make_policy_case(
            strategy_changes={
                "formation": formation,
                **(
                    {
                        "target_changes": {
                            "parameters": {
                                "mode": "b",
                                "forbidden": True,
                            },
                        },
                    }
                    if restriction == "forbidden-parameter-present"
                    else {}
                ),
            }
        )
    )

    if restriction == "empty-policy":
        validator = PolicyValidator([])

    else:
        allowed = {
            "laboratory-policy-a",
            "laboratory-policy-b",
        }

        required = {"mode"}
        forbidden = {"forbidden"}

        if restriction == "target-method-denied":
            allowed = {"laboratory-policy-a"}

        elif restriction == "required-parameter-missing":
            required = {"mode", "required-extra"}

        elif restriction == "forbidden-parameter-present":
            forbidden = {"forbidden"}

        validator = PolicyValidator([
            PolicyRule(
                formation=formation,
                layer_id=1,
                allowed_enforcement_methods=allowed,
                required_parameters=required,
                forbidden_parameters=forbidden,
            )
        ])

    if restriction == "forbidden-parameter-present":
        current_result = validator.validate(arguments[1])
        target_result = validator.validate(arguments[2])

        assert current_result.valid is True
        assert target_result.valid is False
        assert any(
            "Forbidden parameters detected" in error
            for error in target_result.errors
        )

    arguments[6] = validator

    result = assess(*arguments)

    assert result.state is State.BLOCKED
    assert result.proposed_generation is None
    assert result.laboratory_policy_valid is False
    assert "LABORATORY_POLICY_REJECTED" in result.reasons
    assert result.rotation_authorized is False
