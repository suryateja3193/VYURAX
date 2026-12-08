"""Simulation-only CADR scenarios using existing policy enforcement."""

from dataclasses import dataclass
from time import monotonic_ns

from backend.app.core.cadr_engine import (
    CADREngine,
    DefensiveStrategy,
    RotationStatus,
)

from backend.app.core.policy_validator import (
    PolicyRule,
    PolicyValidator,
)

from backend.app.core.demo_journal import emit


@dataclass(frozen=True, slots=True)
class DemonstrationRotation:
    outcome: str
    formation: str
    previous_strategy: str
    active_strategy: str
    target_strategy: str
    duration_ns: int
    rotation_successful: bool
    classification: str = "SYNTHETIC_LABORATORY"
    operational_authorization: bool = False


def execute_rotation(demonstration, formation, scenario):
    if formation not in {"primary", "secondary"}:
        raise ValueError("Invalid formation.")

    if scenario not in {
        "cadr_success",
        "cadr_policy_rejection",
        "cadr_health_failure",
    }:
        raise ValueError("Invalid rotation scenario.")

    runtime = demonstration.runtime
    manager = runtime.component_manager

    before = {
        identity: manager.get_component_snapshot(identity)
        for identity in manager.components
    }

    validator = PolicyValidator([
        PolicyRule(
            formation=formation,
            layer_id=1,
            allowed_enforcement_methods=frozenset({
                "synthetic-policy",
            }),
        ),
    ])

    engine = CADREngine(validator)

    current = DefensiveStrategy(
        strategy_id="original",
        layer_id=1,
        formation=formation,
        enforcement_method="synthetic-policy",
        verified=True,
    )

    target = DefensiveStrategy(
        strategy_id="replacement",
        layer_id=1,
        formation=formation,
        enforcement_method=(
            "disallowed-policy"
            if scenario == "cadr_policy_rejection"
            else "synthetic-policy"
        ),
        verified=True,
    )

    engine.register_strategy(current)
    engine.register_strategy(target)
    engine.activate_initial_strategy(current.strategy_id)

    emit("CADR_STRATEGY_INITIALIZED", {
        "active_strategy": current.strategy_id,
        "formation": formation,
    })

    started = monotonic_ns()

    try:
        result = engine.rotate(
            current.strategy_id,
            target.strategy_id,
            health_check=lambda strategy: (
                scenario != "cadr_health_failure"
            ),
        )

    except ValueError as error:
        if (
            scenario != "cadr_policy_rejection"
            or "Policy validation failed" not in str(error)
        ):
            raise

        outcome = "CADR_POLICY_REJECTED"

    except RuntimeError:
        if scenario != "cadr_health_failure":
            raise

        if (
            not engine.rotation_history
            or engine.rotation_history[-1].success
        ):
            raise

        outcome = "CADR_HEALTH_ROLLBACK"

    else:
        if (
            scenario != "cadr_success"
            or result.strategy_id != target.strategy_id
            or not engine.rotation_history[-1].success
        ):
            raise RuntimeError("Unexpected CADR outcome.")

        outcome = "CADR_ROTATION_COMPLETED"

    success = outcome == "CADR_ROTATION_COMPLETED"

    if success:
        if (
            target.status is not RotationStatus.ACTIVE
            or current.status is not RotationStatus.INACTIVE
        ):
            raise RuntimeError("Invalid rotation result.")
    else:
        if (
            current.status is not RotationStatus.ACTIVE
            or target.status is not RotationStatus.INACTIVE
        ):
            raise RuntimeError("Invalid rotation rollback.")

    after = {
        identity: manager.get_component_snapshot(identity)
        for identity in manager.components
    }

    if before != after:
        raise RuntimeError("CADR altered component inventory.")

    active = engine.active_strategies[(formation, 1)]

    emit(outcome, {
        "active_strategy": active,
        "duration_ns": monotonic_ns() - started,
    })

    return DemonstrationRotation(
        outcome=outcome,
        formation=formation,
        previous_strategy=current.strategy_id,
        active_strategy=active,
        target_strategy=target.strategy_id,
        duration_ns=monotonic_ns() - started,
        rotation_successful=success,
    )
