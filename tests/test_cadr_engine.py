
import pytest

from backend.app.core.cadr_engine import (
    CADREngine,
    DefensiveStrategy,
    RotationStatus,
)


def create_strategy(
    strategy_id,
    formation="primary",
    layer_id=1,
    verified=True,
):
    return DefensiveStrategy(
        strategy_id=strategy_id,
        layer_id=layer_id,
        formation=formation,
        enforcement_method="SECURE_GATEWAY",
        parameters={"session_validation": True},
        verified=verified,
    )


def create_engine_with_two_strategies():
    engine = CADREngine()

    first = create_strategy("strategy-A")
    second = create_strategy("strategy-B")

    engine.register_strategy(first)
    engine.register_strategy(second)

    engine.activate_initial_strategy("strategy-A")

    return engine, first, second


def test_register_valid_strategy():
    engine = CADREngine()
    strategy = create_strategy("strategy-A")

    engine.register_strategy(strategy)

    assert engine.get_strategy("strategy-A") is strategy


def test_duplicate_strategy_registration_is_rejected():
    engine = CADREngine()

    engine.register_strategy(create_strategy("strategy-A"))

    with pytest.raises(ValueError):
        engine.register_strategy(create_strategy("strategy-A"))


def test_invalid_layer_id_is_rejected():
    engine = CADREngine()

    strategy = create_strategy("invalid-layer", layer_id=9)

    with pytest.raises(ValueError):
        engine.register_strategy(strategy)


def test_invalid_formation_is_rejected():
    engine = CADREngine()

    strategy = create_strategy("invalid-formation")
    strategy.formation = "unknown"

    with pytest.raises(ValueError):
        engine.register_strategy(strategy)


def test_unverified_strategy_cannot_be_activated():
    engine = CADREngine()

    strategy = create_strategy(
        "strategy-A",
        verified=False,
    )

    engine.register_strategy(strategy)

    with pytest.raises(ValueError):
        engine.activate_initial_strategy("strategy-A")


def test_successful_initial_activation():
    engine = CADREngine()
    strategy = create_strategy("strategy-A")

    engine.register_strategy(strategy)
    engine.activate_initial_strategy("strategy-A")

    assert strategy.status == RotationStatus.ACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-A"


def test_second_initial_activation_is_rejected():
    engine = CADREngine()

    first = create_strategy("strategy-A")
    second = create_strategy("strategy-B")

    engine.register_strategy(first)
    engine.register_strategy(second)

    engine.activate_initial_strategy("strategy-A")

    with pytest.raises(ValueError):
        engine.activate_initial_strategy("strategy-B")


def test_successful_strategy_rotation():
    engine, first, second = create_engine_with_two_strategies()

    result = engine.rotate("strategy-A", "strategy-B")

    assert result is second
    assert first.status == RotationStatus.INACTIVE
    assert second.status == RotationStatus.ACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-B"
    assert engine.rotation_history[-1].success is True


def test_cross_layer_rotation_is_rejected():
    engine = CADREngine()

    first = create_strategy("strategy-A", layer_id=1)
    second = create_strategy("strategy-B", layer_id=2)

    engine.register_strategy(first)
    engine.register_strategy(second)
    engine.activate_initial_strategy("strategy-A")

    with pytest.raises(ValueError):
        engine.rotate("strategy-A", "strategy-B")

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE
    assert engine.active_strategies[("primary", 1)] == "strategy-A"


def test_cross_formation_rotation_is_rejected():
    engine = CADREngine()

    first = create_strategy("strategy-A", formation="primary")
    second = create_strategy("strategy-B", formation="secondary")

    engine.register_strategy(first)
    engine.register_strategy(second)
    engine.activate_initial_strategy("strategy-A")

    with pytest.raises(ValueError):
        engine.rotate("strategy-A", "strategy-B")

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE


def test_unverified_target_strategy_cannot_be_activated():
    engine = CADREngine()

    first = create_strategy("strategy-A")
    second = create_strategy("strategy-B", verified=False)

    engine.register_strategy(first)
    engine.register_strategy(second)
    engine.activate_initial_strategy("strategy-A")

    with pytest.raises(ValueError):
        engine.rotate("strategy-A", "strategy-B")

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


def test_invalid_health_check_is_rejected_without_state_change():
    engine, first, second = create_engine_with_two_strategies()

    with pytest.raises(ValueError):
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

    with pytest.raises(ValueError):
        engine.rotate("strategy-A", "strategy-A")

    assert first.status == RotationStatus.ACTIVE
    assert second.status == RotationStatus.INACTIVE

