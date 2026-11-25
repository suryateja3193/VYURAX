
from datetime import datetime, timezone
from threading import RLock
from typing import Callable

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    SecurityComponent,
)


class ASLFREngine:
    """
    Autonomous Same-Layer Failover and Recovery.

    Prototype implementation:
    - Supports unavailable and confirmed-compromised components.
    - Uses ComponentManager to authorize standby selection.
    - Promotes only healthy, configuration-verified standbys.
    - Verifies the replacement before completing recovery.
    - Rolls back failed promotions.
    - Maintains recovery event records.
    """

    def __init__(self, component_manager: ComponentManager):
        self.component_manager = component_manager
        self.recovery_log: list[dict[str, str]] = []
        self._lock = RLock()

    def _record_event(
        self,
        active_id: str,
        standby_id: str,
        outcome: str,
        reason: str,
    ) -> None:
        """Record a recovery event."""

        self.recovery_log.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "active_component": active_id,
            "replacement_component": standby_id,
            "outcome": outcome,
            "reason": reason,
        })

    def failover(
        self,
        active_id: str,
        health_check: Callable[[SecurityComponent], bool],
    ) -> SecurityComponent:
        """
        Promote an authorized standby and verify its health.

        The health_check must return True only when the replacement
        has passed the required operational checks.
        """

        with self._lock:

            active = self.component_manager.get_component(active_id)

            # Validate the source component.
            if active.role != ComponentRole.ACTIVE:
                raise ValueError("Source component is not active.")

            if active.status not in (
                ComponentStatus.UNAVAILABLE,
                ComponentStatus.COMPROMISED,
            ):
                raise ValueError(
                    "Failover requires an unavailable or "
                    "confirmed-compromised component."
                )

            # Find an authorized, healthy, verified standby.
            standby = self.component_manager.get_authorized_standby(
                active_id
            )

            previous_status = active.status

            # Fence confirmed compromise.
            if previous_status == ComponentStatus.COMPROMISED:
                active.status = ComponentStatus.FENCED

            # Retire the old active assignment before promotion.
            active.role = ComponentRole.STANDBY
            active.standby_for = standby.component_id

            # Promote the authorized standby.
            standby.role = ComponentRole.ACTIVE
            standby.standby_for = None

            # Verify the replacement.
            try:
                verified = health_check(standby)

            except Exception:
                verified = False

            # Roll back if replacement verification fails.
            if not verified:

                standby.role = ComponentRole.STANDBY
                standby.standby_for = active_id

                # Restore the original active assignment.
                active.role = ComponentRole.ACTIVE
                active.standby_for = None

                # Important:
                # A compromised component remains FENCED.
                # Its trust must never be restored automatically.

                self._record_event(
                    active_id,
                    standby.component_id,
                    "FAILED",
                    "Replacement failed its health check.",
                )

                raise RuntimeError(
                    "Failover aborted: replacement health check failed."
                )

            # Replacement successfully passed verification.
            # The old component remains a standby assignment.
            # Its status remains UNAVAILABLE or FENCED.

            self._record_event(
                active_id,
                standby.component_id,
                "SUCCESS",
                "Replacement promoted and health check passed.",
            )

            return standby

