
import pytest

from backend.app.core.cadr_engine import (
    DefensiveStrategy,
    RotationStatus,
)
from backend.app.core.policy_validator import (
    PolicyRule,
    PolicyValidator,
)


@pytest.fixture
def validator():
    rules = [
        PolicyRule(
            formation="primary",
            layer_id=1,
            allowed_enforcement_methods=frozenset({
                "ngfw_rule_set",
                "ip_reputation",
            }),
            required_parameters=frozenset({"policy_id"}),
            forbidden_parameters=frozenset({"allow_all"}),
        )
    ]

    return PolicyValidator(rules)


def make_strategy(**overrides):
    values = {
        "strategy_id": "primary_layer1_strategy",
        "layer_id": 1,
        "formation": "primary",
        "enforcement_method": "ngfw_rule_set",
        "parameters": {"policy_id": "POLICY-001"},
        "status": RotationStatus.INACTIVE,
        "verified": True,
    }

    values.update(overrides)
    return DefensiveStrategy(**values)


def test_valid_strategy_passes_validation(validator):
    result = validator.validate(make_strategy())

    assert result.valid is True
    assert result.errors == ()


def test_missing_policy_rule_is_rejected(validator):
    strategy = make_strategy(layer_id=2)

    result = validator.validate(strategy)

    assert result.valid is False
    assert "No matching policy rule found." in result.errors


def test_unapproved_enforcement_method_is_rejected(validator):
    strategy = make_strategy(
        enforcement_method="unauthorized_method"
    )

    result = validator.validate(strategy)

    assert result.valid is False
    assert "Enforcement method is not permitted." in result.errors


def test_missing_required_parameter_is_rejected(validator):
    strategy = make_strategy(parameters={})

    result = validator.validate(strategy)

    assert result.valid is False
    assert any("Missing required parameters" in error for error in result.errors)


def test_forbidden_parameter_is_rejected(validator):
    strategy = make_strategy(
        parameters={
            "policy_id": "POLICY-001",
            "allow_all": True,
        }
    )

    result = validator.validate(strategy)

    assert result.valid is False
    assert any("Forbidden parameters detected" in error for error in result.errors)


def test_invalid_layer_id_is_rejected(validator):
    strategy = make_strategy(layer_id=9)

    result = validator.validate(strategy)

    assert result.valid is False
    assert "Layer ID must be between 1 and 8." in result.errors


def test_invalid_formation_is_rejected(validator):
    strategy = make_strategy(formation="unknown")

    result = validator.validate(strategy)

    assert result.valid is False
    assert "Invalid formation." in result.errors


def test_non_dictionary_parameters_are_rejected(validator):
    strategy = make_strategy(parameters=[])

    result = validator.validate(strategy)

    assert result.valid is False
    assert "Strategy parameters must be a dictionary." in result.errors


def test_invalid_strategy_object_is_rejected(validator):
    result = validator.validate("not a strategy")

    assert result.valid is False
    assert "Invalid defensive strategy object." in result.errors


def test_duplicate_policy_rules_are_rejected():
    rule = PolicyRule(
        formation="primary",
        layer_id=1,
        allowed_enforcement_methods=frozenset({"ngfw_rule_set"}),
    )

    with pytest.raises(ValueError, match="Duplicate policy rule"):
        PolicyValidator([rule, rule])


def test_boolean_layer_id_is_rejected():
    rule = PolicyRule(
        formation="primary",
        layer_id=True,
        allowed_enforcement_methods=frozenset({"ngfw_rule_set"}),
    )

    with pytest.raises(ValueError, match="Invalid layer ID"):
        PolicyValidator([rule])


def test_required_and_forbidden_parameter_overlap_is_rejected():
    rule = PolicyRule(
        formation="primary",
        layer_id=1,
        allowed_enforcement_methods=frozenset({"ngfw_rule_set"}),
        required_parameters=frozenset({"policy_id"}),
        forbidden_parameters=frozenset({"policy_id"}),
    )

    with pytest.raises(ValueError, match="both required and forbidden"):
        PolicyValidator([rule])


def test_invalid_policy_method_type_is_rejected():
    rule = PolicyRule(
        formation="primary",
        layer_id=1,
        allowed_enforcement_methods=frozenset({123}),
    )

    with pytest.raises(ValueError, match="Invalid enforcement method"):
        PolicyValidator([rule])


def test_empty_parameter_name_is_rejected(validator):
    strategy = make_strategy(
        parameters={"": "POLICY-001"}
    )

    result = validator.validate(strategy)

    assert result.valid is False
    assert "Parameter names must be non-empty strings." in result.errors

