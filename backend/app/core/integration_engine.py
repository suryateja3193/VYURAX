
from datetime import datetime, timezone
from threading import RLock

from backend.app.core.aslfr_engine import ASLFREngine
from backend.app.core.cadr_engine import CADREngine
from backend.app.core.component_manager import ComponentManager
from backend.app.core.event_exchange import EventExchange
from backend.app.core.event_manager import EventManager
from backend.app.core.policy_validator import PolicyValidator
from backend.app.core.rotation_coordinator import RotationCoordinator


class IntegrationEngine:
    """
    Coordinates the core VYURAX defensive modules.

    Responsibilities:
    - Accept core modules through dependency injection.
    - Validate required module interfaces.
    - Verify shared dependency ownership.
    - Connect primary and secondary Event Managers.
    - Establish a controlled integration boundary.

    Event delivery is available through EventExchange.

    This implementation does not automatically execute failover,
    strategy rotation, or defensive actions after event delivery.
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
        "secondary_event_manager": (
            "create_event",
            "receive_event",
        ),
        "event_exchange": (
            "deliver",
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
        secondary_event_manager: EventManager,
        event_exchange: EventExchange,
        cadr_engine: CADREngine,
        policy_validator: PolicyValidator,
    ):
        self.component_manager = component_manager
        self.aslfr_engine = aslfr_engine
        self.rotation_coordinator = rotation_coordinator
        self.event_manager = event_manager
        self.secondary_event_manager = secondary_event_manager
        self.event_exchange = event_exchange
        self.cadr_engine = cadr_engine
        self.policy_validator = policy_validator

        # In-memory event delivery tracking.
        self.delivered_event_ids: set[str] = set()
        self.event_delivery_errors: list[dict[str, str]] = []
        self._delivery_lock = RLock()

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
            "secondary_event_manager": self.secondary_event_manager,
            "event_exchange": self.event_exchange,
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

        # ASLFR must use the primary Event Manager.
        if (
            getattr(self.aslfr_engine, "event_manager", None)
            is not self.event_manager
        ):
            raise ValueError(
                "ASLFR Engine must use the Integration Engine's "
                "Event Manager instance."
            )

        # Primary Event Manager must belong to primary formation.
        if self.event_manager.local_formation != "primary":
            raise ValueError(
                "Primary Event Manager must belong to primary formation."
            )

        # Secondary Event Manager must belong to secondary formation.
        if self.secondary_event_manager.local_formation != "secondary":
            raise ValueError(
                "Secondary Event Manager must belong to secondary formation."
            )

        # EventExchange must use the exact configured Event Managers.
        if (
            getattr(self.event_exchange, "primary_event_manager", None)
            is not self.event_manager
        ):
            raise ValueError(
                "EventExchange must use the Integration Engine's "
                "Primary Event Manager instance."
            )

        if (
            getattr(self.event_exchange, "secondary_event_manager", None)
            is not self.secondary_event_manager
        ):
            raise ValueError(
                "EventExchange must use the Integration Engine's "
                "Secondary Event Manager instance."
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

        # Both Event Managers must use the same prototype exchange secret.
        if (
            self.event_manager.shared_secret
            != self.secondary_event_manager.shared_secret
        ):
            raise ValueError(
                "Both Event Managers must use the same prototype "
                "exchange secret."
            )

        # Validate formation identifiers.
        for manager_name, manager in (
            ("Primary", self.event_manager),
            ("Secondary", self.secondary_event_manager),
        ):
            if manager.local_formation not in self.VALID_FORMATIONS:
                raise ValueError(
                    f"{manager_name} Event Manager has an invalid "
                    "local formation."
                )

    def propagate_pending_events(self) -> dict[str, list]:
        """
        Deliver pending ASLFR events to their target formations.

        Successfully delivered events are tracked by event ID.
        Malformed or failed events remain pending for retry.
        Individual event failures do not interrupt batch processing.
        """

        results = {
            "delivered": [],
            "failed": [],
        }

        with self._delivery_lock:
            pending_events = self.aslfr_engine.outgoing_events.snapshot()

            for event in pending_events:
                event_id = None

                try:
                    event_id = getattr(event, "event_id", None)

                    # Validate the identifier before set operations.
                    if (
                        not isinstance(event_id, str)
                        or not event_id.strip()
                    ):
                        raise ValueError(
                            "Event has a missing or invalid event ID."
                        )

                    # Skip events already delivered successfully.
                    if event_id in self.delivered_event_ids:
                        continue

                    delivered = self.event_exchange.deliver(event)

                    if delivered is not True:
                        raise RuntimeError(
                            "Event Exchange did not confirm delivery."
                        )

                    self.delivered_event_ids.add(event_id)
                    results["delivered"].append(event_id)

                except Exception as exc:
                    error_record = {
                        "timestamp": datetime.now(
                            timezone.utc
                        ).isoformat(),
                        "event_id": (
                            event_id
                            if isinstance(event_id, str)
                            and event_id.strip()
                            else "<missing>"
                        ),
                        "error": str(exc),
                    }

                    self.event_delivery_errors.append(error_record)
                    results["failed"].append(error_record)

        return results

