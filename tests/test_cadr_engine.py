
import pytest

from backend.app.core.cadr_engine import (
    CADREngine,
    DefensiveStrategy,
    RotationStatus,
)
from backend.app.core.policy_validator import (
    PolicyRule,
    PolicyValidator,
)


def create_strategy(
    strategy_id,
    formation="primary",
    layer_id=1,
    verified=True,
    enforcement_method="SECURE_GATEWAY",
    parameters=None,
):
    if parameters is None:
        parameters = {"session_validation": True}

    return DefensiveStrategy(
        strategy_id=strategy_id,
        layer_id=layer_id,
        formation=formation,
        enforcement_method=enforcement_method,
        parameters=parameters,
        verified=verified,
    )


def create_policy_validator():
    rules = [
        PolicyRule(
            formation="primary",
            layer_id=1,
            allowed_enforcement_methods={"SECURE_GATEWAY"},
            required_parameters={"session_validation"},
            forbidden_parameters=set(),
        ),
        PolicyRule(
            formation="primary",
            layer_id=2,
            allowed_enforcement_methods={"SECURE_GATEWAY"},
            required_parameters={"session_validation"},
            forbidden_parameters=set(),
        ),
        PolicyRule(
            formation="secondary",
            layer_id=1,
            allowed_enforcement_methods={"SECURE_GATEWAY"},
            required_parameters={"session_validation"},
            forbidden_parameters=set(),
        ),
    ]

    return PolicyValidator(rules)


def create_engine():
    return CADREngine(
        policy_validator=create_policy_validator()
    )


def create_engine_with_two_strategies():
    engine = create_engine()

    first = create_strategy("strategy-A")
    second = create_strategy("strategy-B")

    engine.register_strategy(first)
    engine.register_strategy(second)

    engine.activate_initial_strategy("strategy-A")

    return engine, first, second


def test_policy_validator_is_required():
    with pytest.raises(TypeError):
        CADREngine()


def test_invalid_policy_validator_is_rejected():
    with pytest.raises(ValueError):
        CADREngine(None)


def test_register_valid_strategy():
    engine = create_engine()
    strategy = create_strategy("strategy-A")

    engine.register_strategy(strategy)

    assert engine.get_strategy("strategy-A") is strategy


def test_duplicate_strategy_registration_is_rejected():
    engine = create_engine()

    engine.register_strategy(create_strategy("strategy-A"))

    with pytest.raises(ValueError):
        engine.register_strategy(create_strategy("strategy-A"))


def test_invalid_layer_id_is_rejected():
    engine = create_engine()

    strategy = create_strategy("invalid-layer", layer_id=9)

    with pytest.raises(ValueError):
        engine.register_strategy(strategy)


def test_invalid_formation_is_rejected():
    engine = create_engine()

    strategy = create_strategy("invalid-formation")
    strategy.formation = "unknown"

    with pytest.raises(ValueError):
        engine.register_strategy(strategy)


def test_unverified_strategy_cannot_be_activated():
    engine = create_engine()

    strategy = create_strategy(
        "strategy-A",
        verified=False,
    )

    engine.register_strategy(strategy)

    with pytest.raises(ValueError):
        engine.activate_initial_strategy("strategy-A")


def test_strategy_violating_policy_cannot_be_activated():
    engine = create_engine()

    strategy = create_strategy(
        "strategy-A",
        enforcement_method="UNAPPROVED_GATEWAY",
    )

    engine.register_strategy(strategy)

    with pytest.raises(ValueError, match="Policy validation failed"):
        engine.activate_initial_strategy("strategy-A")

    assert strategy.status == RotationStatus.INACTIVE
    assert engine.active_strategies == {}


def test_successful_initial_activation():
    engine = create_engine()
    strategy = create_strategy("strategy-A")

    engine.register_strategy(strategy)
    engine.activate_initial_strategy("strategy-A")

    assert strategy.status == RotationStatus.ACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-A"


def test_second_initial_activation_is_rejected():
    engine = create_engine()

    first = create_strategy("strategy-A")
    second = create_strategy("strategy-B")

    engine.register_strategy(first)
    engine.register_strategy(second)

    engine.activate_initial_strategy("strategy-A")

    with pytest.raises(ValueError):
        engine.activate_initial_strategy("strategy-B")


def test_successful_strategy_rotation():
    engine, first, second = create_engine_with_two_strategies()

    result = engine.rotate(
        "strategy-A",
        "strategy-B",
        health_check=lambda strategy: True,
    )

    assert result is second
    assert first.status == RotationStatus.INACTIVE
    assert second.status == RotationStatus.ACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-B"
    assert engine.rotation_history[-1].success is True


def test_rotation_without_health_check_is_rejected():
    engine, first, second = create_engine_with_two_strategies()

    with pytest.raises(ValueError, match="health check"):
        engine.rotate("strategy-A", "strategy-B")

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-A"
    assert engine.rotation_history == []


def test_policy_violating_target_strategy_cannot_rotate():
    engine = create_engine()

    first = create_strategy("strategy-A")
    second = create_strategy(
        "strategy-B",
        enforcement_method="UNAPPROVED_GATEWAY",
    )

    engine.register_strategy(first)
    engine.register_strategy(second)
    engine.activate_initial_strategy("strategy-A")

    with pytest.raises(ValueError, match="Policy validation failed"):
        engine.rotate(
            "strategy-A",
            "strategy-B",
            health_check=lambda strategy: True,
        )

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-A"
    assert engine.rotation_history == []


def test_cross_layer_rotation_is_rejected():
    engine = create_engine()

    first = create_strategy("strategy-A", layer_id=1)
    second = create_strategy("strategy-B", layer_id=2)

    engine.register_strategy(first)
    engine.register_strategy(second)
    engine.activate_initial_strategy("strategy-A")

    with pytest.raises(ValueError):
        engine.rotate(
            "strategy-A",
            "strategy-B",
            health_check=lambda strategy: True,
        )

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-A"


def test_cross_formation_rotation_is_rejected():
    engine = create_engine()

    first = create_strategy("strategy-A", formation="primary")
    second = create_strategy("strategy-B", formation="secondary")

    engine.register_strategy(first)
    engine.register_strategy(second)
    engine.activate_initial_strategy("strategy-A")

    with pytest.raises(ValueError):
        engine.rotate(
            "strategy-A",
            "strategy-B",
            health_check=lambda strategy: True,
        )

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE


def test_unverified_target_strategy_cannot_be_activated():
    engine = create_engine()

    first = create_strategy("strategy-A")
    second = create_strategy("strategy-B", verified=False)

    engine.register_strategy(first)
    engine.register_strategy(second)
    engine.activate_initial_strategy("strategy-A")

    with pytest.raises(ValueError):
        engine.rotate(
            "strategy-A",
            "strategy-B",
            health_check=lambda strategy: True,
        )

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE


def test_failed_health_check_rolls_back_rotation():
    engine, first, second = create_engine_with_two_strategies()

    def failed_health_check(strategy):
        return False

    with pytest.raises(RuntimeError):
        engine.rotate(
            "strategy-A",
            "strategy-B",
            health_check=failed_health_check,
        )

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-A"
    assert engine.rotation_history[-1].success is False


def test_health_check_exception_rolls_back_rotation():
    engine, first, second = create_engine_with_two_strategies()

    def failing_health_check(strategy):
        raise RuntimeError("Health verification unavailable.")

    with pytest.raises(
        RuntimeError,
        match="Health verification unavailable",
    ):
        engine.rotate(
            "strategy-A",
            "strategy-B",
            health_check=failing_health_check,
        )

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-A"
    assert engine.rotation_history[-1].success is False


def test_invalid_health_check_is_rejected_without_state_change():
    engine, first, second = create_engine_with_two_strategies()

    with pytest.raises(ValueError, match="health check"):
        engine.rotate(
            "strategy-A",
            "strategy-B",
            health_check="not-callable",
        )

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-A"
    assert engine.rotation_history == []


def test_same_strategy_rotation_is_rejected():
    engine, first, second = create_engine_with_two_strategies()

    with pytest.raises(ValueError, match="same strategy"):
        engine.rotate(
            "strategy-A",
            "strategy-A",
            health_check=lambda strategy: True,
        )

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE

def test_rotation_rate_limit_allows_five_and_rejects_sixth(
    monkeypatch,
):
    clock = [100.0]

    monkeypatch.setattr(
        "backend.app.core.cadr_engine.monotonic",
        lambda: clock[0],
    )

    engine = CADREngine(
        policy_validator=create_policy_validator(),
    )

    strategies = [
        create_strategy(f"strategy-{index}")
        for index in range(7)
    ]

    for strategy in strategies:
        engine.register_strategy(strategy)

    engine.activate_initial_strategy("strategy-0")

    for index in range(5):
        engine.rotate(
            f"strategy-{index}",
            f"strategy-{index + 1}",
            health_check=lambda strategy: True,
        )

    with pytest.raises(RuntimeError, match="rate limit exceeded"):
        engine.rotate(
            "strategy-5",
            "strategy-6",
            health_check=lambda strategy: True,
        )

    assert strategies[5].status == RotationStatus.ACTIVE
    assert strategies[6].status == RotationStatus.INACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-5"
    assert len(engine.rotation_history) == 5


def test_failed_health_check_consumes_rotation_attempt(
    monkeypatch,
):
    clock = [100.0]

    monkeypatch.setattr(
        "backend.app.core.cadr_engine.monotonic",
        lambda: clock[0],
    )

    engine = CADREngine(
        policy_validator=create_policy_validator(),
        max_rotations_per_window=1,
    )

    first = create_strategy("strategy-A")
    second = create_strategy("strategy-B")

    engine.register_strategy(first)
    engine.register_strategy(second)
    engine.activate_initial_strategy("strategy-A")

    with pytest.raises(RuntimeError, match="health check failed"):
        engine.rotate(
            "strategy-A",
            "strategy-B",
            health_check=lambda strategy: False,
        )

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE
    assert engine.rotation_history[-1].success is False

    with pytest.raises(RuntimeError, match="rate limit exceeded"):
        engine.rotate(
            "strategy-A",
            "strategy-B",
            health_check=lambda strategy: True,
        )

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE
    assert len(engine.rotation_history) == 1


def test_expired_rotation_attempt_leaves_rolling_window(
    monkeypatch,
):
    clock = [100.0]

    monkeypatch.setattr(
        "backend.app.core.cadr_engine.monotonic",
        lambda: clock[0],
    )

    engine = CADREngine(
        policy_validator=create_policy_validator(),
        max_rotations_per_window=1,
        rotation_window_seconds=60,
    )

    first = create_strategy("strategy-A")
    second = create_strategy("strategy-B")
    third = create_strategy("strategy-C")

    for strategy in (first, second, third):
        engine.register_strategy(strategy)

    engine.activate_initial_strategy("strategy-A")

    engine.rotate(
        "strategy-A",
        "strategy-B",
        health_check=lambda strategy: True,
    )

    clock[0] = 161.0

    result = engine.rotate(
        "strategy-B",
        "strategy-C",
        health_check=lambda strategy: True,
    )

    assert result is third
    assert second.status == RotationStatus.INACTIVE
    assert third.status == RotationStatus.ACTIVE
    assert len(engine.rotation_history) == 2


def test_rotation_rate_limits_are_isolated_by_formation_and_layer(
    monkeypatch,
):
    clock = [100.0]

    monkeypatch.setattr(
        "backend.app.core.cadr_engine.monotonic",
        lambda: clock[0],
    )

    engine = CADREngine(
        policy_validator=create_policy_validator(),
        max_rotations_per_window=1,
    )

    primary_layer_one = ("primary", 1)
    primary_layer_two = ("primary", 2)
    secondary_layer_one = ("secondary", 1)

    engine._enforce_rotation_rate_limit(primary_layer_one)

    engine._enforce_rotation_rate_limit(primary_layer_two)
    engine._enforce_rotation_rate_limit(secondary_layer_one)

    with pytest.raises(RuntimeError, match="rate limit exceeded"):
        engine._enforce_rotation_rate_limit(primary_layer_one)


@pytest.mark.parametrize(
    "limit",
    [0, -1, 1.5, True, "5"],
)
def test_invalid_rotation_attempt_limit_is_rejected(limit):
    with pytest.raises(ValueError, match="positive integer"):
        CADREngine(
            policy_validator=create_policy_validator(),
            max_rotations_per_window=limit,
        )


@pytest.mark.parametrize(
    "window",
    [0, -1, float("inf"), float("-inf"), float("nan"), True, "60"],
)
def test_invalid_rotation_window_is_rejected(window):
    with pytest.raises(ValueError, match="positive finite number"):
        CADREngine(
            policy_validator=create_policy_validator(),
            rotation_window_seconds=window,
        )

def test_monitoring_snapshot_reports_cadr_state():
    engine, first, second = create_engine_with_two_strategies()

    engine.rotate(
        "strategy-A",
        "strategy-B",
        health_check=lambda strategy: True,
    )

    snapshot = engine.get_monitoring_snapshot()

    assert len(snapshot["strategies"]) == 2
    assert snapshot["active_assignments"] == [
        {
            "formation": "primary",
            "layer_id": 1,
            "strategy_id": "strategy-B",
        }
    ]

    assert snapshot["rotation_history_total"] == 1
    assert snapshot["rotation_history_truncated"] is False

    assert snapshot["rotation_history"][0]["success"] is True
    assert snapshot["rotation_history"][0]["previous_strategy"] == "strategy-A"
    assert snapshot["rotation_history"][0]["new_strategy"] == "strategy-B"


def test_monitoring_snapshot_does_not_expose_mutable_engine_state():
    engine, first, second = create_engine_with_two_strategies()

    snapshot = engine.get_monitoring_snapshot()

    snapshot["strategies"][0]["strategy_id"] = "modified"
    snapshot["active_assignments"][0]["strategy_id"] = "modified"
    snapshot["rotation_history"].append({"success": False})

    refreshed = engine.get_monitoring_snapshot()

    assert refreshed["strategies"][0]["strategy_id"] == "strategy-A"
    assert refreshed["active_assignments"][0]["strategy_id"] == "strategy-A"
    assert refreshed["rotation_history"] == []


def test_monitoring_snapshot_limits_recent_rotation_history():
    engine = CADREngine(
        policy_validator=create_policy_validator(),
        max_rotations_per_window=100,
    )

    strategies = [
        create_strategy(f"strategy-{index}")
        for index in range(52)
    ]

    for strategy in strategies:
        engine.register_strategy(strategy)

    engine.activate_initial_strategy("strategy-0")

    for index in range(51):
        engine.rotate(
            f"strategy-{index}",
            f"strategy-{index + 1}",
            health_check=lambda strategy: True,
        )

    snapshot = engine.get_monitoring_snapshot()

    assert snapshot["rotation_history_total"] == 51
    assert len(snapshot["rotation_history"]) == 50
    assert snapshot["rotation_history_truncated"] is True
    assert snapshot["rotation_history"][0]["previous_strategy"] == "strategy-1"
    assert snapshot["rotation_history"][-1]["new_strategy"] == "strategy-51"
