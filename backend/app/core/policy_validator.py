
from dataclasses import dataclass, field

from backend.app.core.cadr_engine import DefensiveStrategy


@dataclass(frozen=True)
class PolicyRule:
    formation: str
    layer_id: int
    allowed_enforcement_methods: frozenset[str]
    required_parameters: frozenset[str] = field(default_factory=frozenset)
    forbidden_parameters: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class PolicyValidationResult:
    valid: bool
    errors: tuple[str, ...] = ()


class PolicyValidator:
    VALID_FORMATIONS = {"primary", "secondary"}

    def __init__(self, rules: list[PolicyRule]):
        self.rules = {}

        for rule in rules:
            self._validate_rule(rule)

            key = (rule.formation, rule.layer_id)

            if key in self.rules:
                raise ValueError(
                    f"Duplicate policy rule for {key}."
                )

            self.rules[key] = rule

    def _validate_rule(self, rule: PolicyRule) -> None:
        if not isinstance(rule, PolicyRule):
            raise ValueError("Invalid policy rule.")

        if not isinstance(rule.formation, str):
            raise ValueError("Invalid formation in policy rule.")

        if rule.formation not in self.VALID_FORMATIONS:
            raise ValueError("Invalid formation in policy rule.")

        if (
            not isinstance(rule.layer_id, int)
            or isinstance(rule.layer_id, bool)
            or not 1 <= rule.layer_id <= 8
        ):
            raise ValueError("Invalid layer ID in policy rule.")

        if not isinstance(
            rule.allowed_enforcement_methods, (set, frozenset)
        ):
            raise ValueError("Allowed methods must be a set.")

        if not rule.allowed_enforcement_methods:
            raise ValueError(
                "At least one enforcement method must be allowed."
            )

        for method in rule.allowed_enforcement_methods:
            if not isinstance(method, str) or not method.strip():
                raise ValueError(
                    "Invalid enforcement method in policy rule."
                )

        if not isinstance(rule.required_parameters, (set, frozenset)):
            raise ValueError("Required parameters must be a set.")

        if not isinstance(rule.forbidden_parameters, (set, frozenset)):
            raise ValueError("Forbidden parameters must be a set.")

        for parameter in (
            rule.required_parameters | rule.forbidden_parameters
        ):
            if not isinstance(parameter, str) or not parameter.strip():
                raise ValueError("Invalid policy parameter name.")

        overlap = (
            rule.required_parameters & rule.forbidden_parameters
        )

        if overlap:
            raise ValueError(
                "A parameter cannot be both required and forbidden."
            )

    def validate(
        self,
        strategy: DefensiveStrategy
    ) -> PolicyValidationResult:

        errors = []

        if not isinstance(strategy, DefensiveStrategy):
            return PolicyValidationResult(
                valid=False,
                errors=("Invalid defensive strategy object.",),
            )

        if (
            not isinstance(strategy.strategy_id, str)
            or not strategy.strategy_id.strip()
        ):
            errors.append("Invalid strategy ID.")

        if (
            not isinstance(strategy.layer_id, int)
            or isinstance(strategy.layer_id, bool)
        ):
            errors.append("Invalid layer ID.")
        elif not 1 <= strategy.layer_id <= 8:
            errors.append("Layer ID must be between 1 and 8.")

        if (
            not isinstance(strategy.formation, str)
            or strategy.formation not in self.VALID_FORMATIONS
        ):
            errors.append("Invalid formation.")

        if (
            not isinstance(strategy.enforcement_method, str)
            or not strategy.enforcement_method.strip()
        ):
            errors.append("Invalid enforcement method.")

        if not isinstance(strategy.parameters, dict):
            errors.append("Strategy parameters must be a dictionary.")
        else:
            if not all(
                isinstance(key, str) and key.strip()
                for key in strategy.parameters
            ):
                errors.append(
                    "Parameter names must be non-empty strings."
                )

        if errors:
            return PolicyValidationResult(
                valid=False,
                errors=tuple(errors),
            )

        key = (strategy.formation, strategy.layer_id)
        rule = self.rules.get(key)

        if rule is None:
            return PolicyValidationResult(
                valid=False,
                errors=("No matching policy rule found.",),
            )

        if (
            strategy.enforcement_method
            not in rule.allowed_enforcement_methods
        ):
            errors.append("Enforcement method is not permitted.")

        parameter_names = set(strategy.parameters)

        missing = rule.required_parameters - parameter_names

        if missing:
            errors.append(
                f"Missing required parameters: {sorted(missing)}"
            )

        forbidden = rule.forbidden_parameters & parameter_names

        if forbidden:
            errors.append(
                f"Forbidden parameters detected: {sorted(forbidden)}"
            )

        return PolicyValidationResult(
            valid=not errors,
            errors=tuple(errors),
        )

