
from backend.app.core.event_manager import EventManager, SecurityEvent


class EventExchange:
    """
    Controlled authenticated event exchange between
    VYURAX primary and secondary formations.

    Responsibilities:
    - Validate formation-specific Event Managers.
    - Route events to the correct receiving formation.
    - Delegate event authentication and replay protection.
    - Keep delivery separate from defensive actions.
    """

    VALID_FORMATIONS = {"primary", "secondary"}

    def __init__(
        self,
        primary_event_manager: EventManager,
        secondary_event_manager: EventManager,
    ):
        self.primary_event_manager = primary_event_manager
        self.secondary_event_manager = secondary_event_manager

        self._validate_event_managers()

    def _validate_event_managers(self) -> None:
        """Validate the two formation-specific Event Managers."""

        if not isinstance(self.primary_event_manager, EventManager):
            raise ValueError(
                "Invalid primary Event Manager."
            )

        if not isinstance(self.secondary_event_manager, EventManager):
            raise ValueError(
                "Invalid secondary Event Manager."
            )

        if (
            self.primary_event_manager.local_formation
            != "primary"
        ):
            raise ValueError(
                "Primary Event Manager must belong to primary formation."
            )

        if (
            self.secondary_event_manager.local_formation
            != "secondary"
        ):
            raise ValueError(
                "Secondary Event Manager must belong to secondary formation."
            )

        if (
            self.primary_event_manager.shared_secret
            != self.secondary_event_manager.shared_secret
        ):
            raise ValueError(
                "Event Managers must use the same prototype exchange secret."
            )

    def _get_receiver(
        self,
        event: SecurityEvent,
    ) -> EventManager:
        """Resolve the destination Event Manager."""

        if not isinstance(event, SecurityEvent):
            raise ValueError("Invalid security event.")

        if event.source_formation not in self.VALID_FORMATIONS:
            raise ValueError("Invalid event source formation.")

        if event.target_formation not in self.VALID_FORMATIONS:
            raise ValueError("Invalid event target formation.")

        if event.source_formation == event.target_formation:
            raise ValueError(
                "Source and target formations must differ."
            )

        if event.source_formation == "primary":
            if event.target_formation != "secondary":
                raise ValueError("Invalid event destination.")

            return self.secondary_event_manager

        if event.source_formation == "secondary":
            if event.target_formation != "primary":
                raise ValueError("Invalid event destination.")

            return self.primary_event_manager

        raise ValueError("Unable to resolve event destination.")

    def deliver(self, event: SecurityEvent) -> bool:
        """
        Deliver an event to its destination formation.

        The receiving Event Manager independently verifies
        authenticity, integrity, freshness and replay status.
        """

        receiver = self._get_receiver(event)

        return receiver.receive_event(event)

