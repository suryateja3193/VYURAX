
from backend.app.core.aslfr_engine import ASLFREngine
from backend.app.core.cadr_engine import CADREngine
from backend.app.core.component_manager import ComponentManager
from backend.app.core.event_manager import EventManager
from backend.app.core.policy_validator import PolicyValidator
from backend.app.core.rotation_coordinator import RotationCoordinator


class IntegrationEngine:
    """
    Coordinates the core VYURAX defensive modules.

    Initial responsibilities:
    - Accept the six core modules through dependency injection.
    - Validate required module interfaces.
    - Verify shared dependency ownership.
    - Establish a controlled integration boundary.

    This initial implementation does not execute failover,
    strategy rotation, or event propagation automatically.
    """

    REQUIRED_METHODS = {
        "component_manager": (
            "register",
            "get_component",
            "validate_standby_pair",
            "get_authorized_standby",
        ),
        "aslfr_engine": (
            "failover",
        ),
        "rotation_coordinator": (
            "get_state",
            "advance",
            "reset",
            "get_all_states",
        ),
        "event_manager": (
            "create_event",
            "receive_event",
        ),
        "cadr_engine": (
            "register_strategy",
            "get_strategy",
            "activate_initial_strategy",
            "validate_transition",
            "rotate",
        ),
        "policy_validator": (
            "validate",
        ),
    }

    VALID_FORMATIONS = {"primary", "secondary"}

    def __init__(
        self,
        component_manager: ComponentManager,
        aslfr_engine: ASLFREngine,
        rotation_coordinator: RotationCoordinator,
        event_manager: EventManager,
        cadr_engine: CADREngine,
        policy_validator: PolicyValidator,
    ):
        self.component_manager = component_manager
        self.aslfr_engine = aslfr_engine
        self.rotation_coordinator = rotation_coordinator
        self.event_manager = event_manager
        self.cadr_engine = cadr_engine
        self.policy_validator = policy_validator

        self._validate_dependencies()

    @staticmethod
    def _require_methods(
        dependency_name: str,
        dependency: object,
        required_methods: tuple[str, ...],
    ) -> None:
        """Verify that a dependency exposes its required methods."""

        if dependency is None:
            raise ValueError(
                f"Required dependency is missing: {dependency_name}."
            )

        for method_name in required_methods:
            method = getattr(dependency, method_name, None)

            if not callable(method):
                raise ValueError(
                    f"Invalid {dependency_name}: "
                    f"missing callable method '{method_name}'."
                )

    def _validate_dependencies(self) -> None:
        """Validate module interfaces and shared dependencies."""

        dependencies = {
            "component_manager": self.component_manager,
            "aslfr_engine": self.aslfr_engine,
            "rotation_coordinator": self.rotation_coordinator,
            "event_manager": self.event_manager,
            "cadr_engine": self.cadr_engine,
            "policy_validator": self.policy_validator,
        }

        # Validate every required module interface.
        for dependency_name, dependency in dependencies.items():
            self._require_methods(
                dependency_name,
                dependency,
                self.REQUIRED_METHODS[dependency_name],
            )

        # ASLFR must use the same Component Manager.
        if (
            getattr(self.aslfr_engine, "component_manager", None)
            is not self.component_manager
        ):
            raise ValueError(
                "ASLFR Engine must use the Integration Engine's "
                "Component Manager instance."
            )

        # ASLFR must use the same Event Manager.
        if (
            getattr(self.aslfr_engine, "event_manager", None)
            is not self.event_manager
        ):
            raise ValueError(
                "ASLFR Engine must use the Integration Engine's "
                "Event Manager instance."
            )

        # CADR must use the same Policy Validator.
        if (
            getattr(self.cadr_engine, "policy_validator", None)
            is not self.policy_validator
        ):
            raise ValueError(
                "CADR Engine must use the Integration Engine's "
                "Policy Validator instance."
            )

        # Verify that the Event Manager belongs to a valid formation.
        local_formation = getattr(
            self.event_manager,
            "local_formation",
            None,
        )

        if local_formation not in self.VALID_FORMATIONS:
            raise ValueError(
                "Event Manager has an invalid local formation."
            )

