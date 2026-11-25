
import pytest

from backend.app.core.aslfr_engine import ASLFREngine
from backend.app.core.cadr_engine import CADREngine
from backend.app.core.component_manager import ComponentManager
from backend.app.core.event_manager import EventManager
from backend.app.core.integration_engine import IntegrationEngine
from backend.app.core.policy_validator import PolicyValidator
from backend.app.core.rotation_coordinator import RotationCoordinator


@pytest.fixture
def integration_dependencies():
    component_manager = ComponentManager()
    policy_validator = PolicyValidator([])

    event_manager = EventManager(
        local_formation="primary",
        shared_secret=b"x" * 32,
    )

    aslfr_engine = ASLFREngine(
        component_manager,
        event_manager,
    )

    rotation_coordinator = RotationCoordinator()

    cadr_engine = CADREngine(policy_validator)

    return {
        "component_manager": component_manager,
        "aslfr_engine": aslfr_engine,
        "rotation_coordinator": rotation_coordinator,
        "event_manager": event_manager,
        "cadr_engine": cadr_engine,
        "policy_validator": policy_validator,
    }


def create_integration_engine(dependencies):
    return IntegrationEngine(**dependencies)


def test_integration_engine_initializes_successfully(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    assert isinstance(engine, IntegrationEngine)


def test_integration_engine_preserves_dependency_references(
    integration_dependencies,
):
    engine = create_integration_engine(integration_dependencies)

    for name, dependency in integration_dependencies.items():
        assert getattr(engine, name) is dependency


def test_integration_engine_rejects_missing_dependency(
    integration_dependencies,
):
    integration_dependencies["event_manager"] = None

    with pytest.raises(ValueError, match="event_manager"):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_invalid_module_interface(
    integration_dependencies,
):
    integration_dependencies["rotation_coordinator"] = object()

    with pytest.raises(
        ValueError,
        match="rotation_coordinator",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_mismatched_component_manager(
    integration_dependencies,
):
    another_component_manager = ComponentManager()

    integration_dependencies["aslfr_engine"] = ASLFREngine(
        another_component_manager,
        integration_dependencies["event_manager"],
    )

    with pytest.raises(
        ValueError,
        match="Component Manager instance",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_mismatched_policy_validator(
    integration_dependencies,
):
    another_policy_validator = PolicyValidator([])

    integration_dependencies["cadr_engine"] = CADREngine(
        another_policy_validator
    )

    with pytest.raises(
        ValueError,
        match="Policy Validator instance",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_invalid_event_formation(
    integration_dependencies,
):
    integration_dependencies["event_manager"].local_formation = "unknown"

    with pytest.raises(
        ValueError,
        match="invalid local formation",
    ):
        create_integration_engine(integration_dependencies)


def test_integration_engine_rejects_mismatched_event_manager(
    integration_dependencies,
):
    another_event_manager = EventManager(
        local_formation="primary",
        shared_secret=b"y" * 32,
    )

    integration_dependencies["aslfr_engine"] = ASLFREngine(
        integration_dependencies["component_manager"],
        another_event_manager,
    )

    with pytest.raises(
        ValueError,
        match="Event Manager instance",
    ):
        create_integration_engine(integration_dependencies)

