import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from threading import RLock
from time import monotonic

class RotationStatus(str, Enum):
    ACTIVE = "ACTIVE"
    INACTIVE = "INACTIVE"


@dataclass
class DefensiveStrategy:
    strategy_id: str
    layer_id: int
    formation: str
    enforcement_method: str
    parameters: dict = field(default_factory=dict)
    status: RotationStatus = RotationStatus.INACTIVE
    verified: bool = False


@dataclass
class RotationRecord:
    previous_strategy: str
    new_strategy: str
    layer_id: int
    formation: str
    timestamp: str
    success: bool
    reason: str


class CADREngine:
    VALID_FORMATIONS = {"primary", "secondary"}

    def __init__(
        self,
        policy_validator,
        max_rotations_per_window=5,
        rotation_window_seconds=60.0,
    ):
        """Initialize CADR with policy and rotation-rate safeguards."""

        if not callable(getattr(policy_validator, "validate", None)):
            raise ValueError("A valid policy validator is required.")

        if (
            not isinstance(max_rotations_per_window, int)
            or isinstance(max_rotations_per_window, bool)
            or max_rotations_per_window <= 0
        ):
            raise ValueError(
                "Maximum rotations per window must be a positive integer."
            )

        if (
            not isinstance(rotation_window_seconds, (int, float))
            or isinstance(rotation_window_seconds, bool)
            or not math.isfinite(rotation_window_seconds)
            or rotation_window_seconds <= 0
        ):
            raise ValueError(
                "Rotation window must be a positive finite number."
            )

        self.policy_validator = policy_validator
        self.max_rotations_per_window = max_rotations_per_window
        self.rotation_window_seconds = float(rotation_window_seconds)

        self.strategies: dict[str, DefensiveStrategy] = {}
        self.active_strategies: dict[tuple[str, int], str] = {}
        self.rotation_history: list[RotationRecord] = []

        self._rotation_attempts: dict[tuple[str, int], list[float]] = {}
        self._lock = RLock()

    def register_strategy(self, strategy: DefensiveStrategy):
        """Register a defensive strategy after validating its metadata."""

        with self._lock:
            if not isinstance(strategy, DefensiveStrategy):
                raise ValueError("Invalid defensive strategy.")

            if (
                not isinstance(strategy.strategy_id, str)
                or not strategy.strategy_id.strip()
            ):
                raise ValueError("Strategy ID cannot be empty.")

            if strategy.strategy_id in self.strategies:
                raise ValueError("Strategy ID already exists.")

            if (
                not isinstance(strategy.layer_id, int)
                or isinstance(strategy.layer_id, bool)
                or not 1 <= strategy.layer_id <= 8
            ):
                raise ValueError("Layer ID must be between 1 and 8.")

            if strategy.formation not in self.VALID_FORMATIONS:
                raise ValueError("Invalid formation.")

            if (
                not isinstance(strategy.enforcement_method, str)
                or not strategy.enforcement_method.strip()
            ):
                raise ValueError("Enforcement method cannot be empty.")

            if not isinstance(strategy.parameters, dict):
                raise ValueError("Strategy parameters must be a dictionary.")

            if strategy.status != RotationStatus.INACTIVE:
                raise ValueError("New strategies must be registered as inactive.")

            self.strategies[strategy.strategy_id] = strategy

    def get_strategy(self, strategy_id: str):
        """Retrieve a registered defensive strategy."""

        with self._lock:
            strategy = self.strategies.get(strategy_id)

            if strategy is None:
                raise ValueError("Strategy not found.")

            return strategy

    def _validate_policy(self, strategy: DefensiveStrategy) -> None:
        """Reject strategies that do not satisfy their security policy."""

        result = self.policy_validator.validate(strategy)

        if not isinstance(getattr(result, "valid", None), bool):
            raise RuntimeError(
                "Policy validator returned an invalid result."
            )

        if not result.valid:
            errors = getattr(result, "errors", ())
            details = "; ".join(str(error) for error in errors)

            raise ValueError(
                f"Policy validation failed: "
                f"{details or 'No details provided.'}"
            )

    def activate_initial_strategy(self, strategy_id: str):
        """Activate the first verified strategy for a formation and layer."""

        with self._lock:
            strategy = self.get_strategy(strategy_id)
            key = (strategy.formation, strategy.layer_id)

            if not strategy.verified:
                raise ValueError("Strategy is not verified.")

            self._validate_policy(strategy)

            if key in self.active_strategies:
                raise ValueError("An active strategy already exists.")

            strategy.status = RotationStatus.ACTIVE
            self.active_strategies[key] = strategy_id

    def validate_transition(self, current_id: str, target_id: str):
        """Validate whether two strategies can safely transition."""

        current = self.get_strategy(current_id)
        target = self.get_strategy(target_id)

        if not current.verified or not target.verified:
            raise ValueError("Both strategies must be verified.")

        if current.strategy_id == target.strategy_id:
            raise ValueError("Cannot rotate to the same strategy.")

        if current.layer_id != target.layer_id:
            raise ValueError("Cross-layer rotation is prohibited.")

        if current.formation != target.formation:
            raise ValueError("Cross-formation rotation is prohibited.")

        if current.status != RotationStatus.ACTIVE:
            raise ValueError("Current strategy is not active.")

        if target.status != RotationStatus.INACTIVE:
            raise ValueError("Target strategy is not inactive.")

        key = (current.formation, current.layer_id)

        if self.active_strategies.get(key) != current_id:
            raise ValueError(
                "Current strategy does not match active assignment."
            )

        return True

    def _enforce_rotation_rate_limit(self, key: tuple[str, int]) -> None:
        """Enforce the rolling rotation-attempt limit for one layer."""

        now = monotonic()
        window_start = now - self.rotation_window_seconds

        attempts = self._rotation_attempts.get(key, [])

        attempts = [
            timestamp
            for timestamp in attempts
            if timestamp > window_start
        ]

        if len(attempts) >= self.max_rotations_per_window:
            self._rotation_attempts[key] = attempts

            raise RuntimeError(
                "Rotation rate limit exceeded for this formation and layer."
            )

        attempts.append(now)
        self._rotation_attempts[key] = attempts

    def rotate(
        self,
        current_id: str,
        target_id: str,
        health_check=None,
    ):
        """Perform a controlled logical strategy transition."""

        with self._lock:
            current = self.get_strategy(current_id)
            target = self.get_strategy(target_id)

            if not callable(health_check):
                raise ValueError(
                    "A callable health check is required for rotation."
                )

            self.validate_transition(current_id, target_id)

            self._validate_policy(target)

            key = (current.formation, current.layer_id)

            # Count the attempt immediately before transition begins.
            self._enforce_rotation_rate_limit(key)

            try:
                current.status = RotationStatus.INACTIVE
                target.status = RotationStatus.ACTIVE
                self.active_strategies[key] = target_id

                if not health_check(target):
                    raise RuntimeError(
                        "Target strategy health check failed."
                    )

                self.rotation_history.append(
                    RotationRecord(
                        previous_strategy=current_id,
                        new_strategy=target_id,
                        layer_id=current.layer_id,
                        formation=current.formation,
                        timestamp=datetime.now(
                            timezone.utc
                        ).isoformat(),
                        success=True,
                        reason="Strategy transition completed.",
                    )
                )

                return target

            except Exception as error:
                current.status = RotationStatus.ACTIVE
                target.status = RotationStatus.INACTIVE
                self.active_strategies[key] = current_id

                self.rotation_history.append(
                    RotationRecord(
                        previous_strategy=current_id,
                        new_strategy=target_id,
                        layer_id=current.layer_id,
                        formation=current.formation,
                        timestamp=datetime.now(
                            timezone.utc
                        ).isoformat(),
                        success=False,
                        reason=str(error),
                    )
                )

                raise

    def get_monitoring_snapshot(self) -> dict:
        """Return a defensive, read-only snapshot of CADR state."""

        with self._lock:
            strategies = [
                {
                    "strategy_id": strategy.strategy_id,
                    "layer_id": strategy.layer_id,
                    "formation": strategy.formation,
                    "enforcement_method": strategy.enforcement_method,
                    "status": strategy.status.value,
                    "verified": strategy.verified,
                }
                for strategy in sorted(
                    self.strategies.values(),
                    key=lambda item: item.strategy_id,
                )
            ]

            active_assignments = [
                {
                    "formation": formation,
                    "layer_id": layer_id,
                    "strategy_id": strategy_id,
                }
                for (formation, layer_id), strategy_id
                in sorted(self.active_strategies.items())
            ]

            history_total = len(self.rotation_history)

            recent_history = [
                {
                    "previous_strategy": record.previous_strategy,
                    "new_strategy": record.new_strategy,
                    "layer_id": record.layer_id,
                    "formation": record.formation,
                    "timestamp": record.timestamp,
                    "success": record.success,
                    "reason": record.reason,
                }
                for record in self.rotation_history[-50:]
            ]

            return {
                "strategies": strategies,
                "active_assignments": active_assignments,
                "rotation_history": recent_history,
                "rotation_history_total": history_total,
                "rotation_history_truncated": history_total > 50,
            }
