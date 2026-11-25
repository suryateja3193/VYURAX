
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from threading import RLock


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

    def __init__(self, policy_validator):
        """Initialize CADR with a mandatory policy validator."""

        if not callable(getattr(policy_validator, "validate", None)):
            raise ValueError("A valid policy validator is required.")

        self.policy_validator = policy_validator
        self.strategies: dict[str, DefensiveStrategy] = {}
        self.active_strategies: dict[tuple[str, int], str] = {}
        self.rotation_history: list[RotationRecord] = []
        self._lock = RLock()

    def register_strategy(self, strategy: DefensiveStrategy):
        """Register a defensive strategy after validating its metadata."""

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

            # Validate the transition before modifying active state.
            self.validate_transition(current_id, target_id)

            # Enforce policy before beginning the transition.
            self._validate_policy(target)

            if health_check is not None and not callable(health_check):
                raise ValueError("Health check must be callable.")

            key = (current.formation, current.layer_id)

            try:
                # Begin the logical transition.
                current.status = RotationStatus.INACTIVE
                target.status = RotationStatus.ACTIVE
                self.active_strategies[key] = target_id

                if health_check is not None:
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
                # Restore the original logical assignment.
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

