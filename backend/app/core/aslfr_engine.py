from datetime import datetime, timezone
from threading import RLock
from typing import Callable
from uuid import uuid4

from backend.app.core.event_queue import EventQueue

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    SecurityComponent,
)
from backend.app.core.event_manager import EventManager, SecurityEvent


class ASLFREngine:
    """
    Autonomous Same-Layer Failover and Recovery.

    Prototype implementation:
    - Supports unavailable and confirmed-compromised components.
    - Uses ComponentManager to authorize standby selection.
    - Promotes only healthy, configuration-verified standbys.
    - Verifies the replacement before completing recovery.
    - Rolls back failed promotions.
    - Maintains recovery logs.
    - Optionally generates authenticated security events.
    - Optionally maintains a durable recovery journal.
    """

    def __init__(
        self,
        component_manager: ComponentManager,
        event_manager: EventManager | None = None,
        recovery_store=None,
    ):
        self.component_manager = component_manager
        self.event_manager = event_manager
        self.recovery_store = (
            recovery_store
            if recovery_store is not None
            else getattr(component_manager, "event_store", None)
        )

        self.recovery_log: list[dict[str, str]] = []
        self.outgoing_events = EventQueue()
        self.event_reporting_errors: list[dict[str, str]] = []
        self.recovery_journal_errors: list[dict[str, str]] = []
        self.outbox_store = None
        self._lock = RLock()

    def _record_event(
        self,
        active_id: str,
        standby_id: str,
        outcome: str,
        reason: str,
    ) -> None:
        """Record a recovery outcome."""

        self.recovery_log.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "active_component": active_id,
            "replacement_component": standby_id,
            "outcome": outcome,
            "reason": reason,
        })

    def _update_recovery_journal(
        self,
        recovery_id: str | None,
        new_state: str,
        active_id: str,
        standby_id: str,
    ) -> bool:
        """Update the durable recovery journal without hiding failures."""

        if self.recovery_store is None or recovery_id is None:
            return True

        try:
            updated = self.recovery_store.update_recovery_state(
                recovery_id,
                new_state,
            )

            if updated is not True:
                raise RuntimeError(
                    "Recovery journal record was not updated."
                )

            return True

        except Exception as exc:
            self.recovery_journal_errors.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "recovery_id": recovery_id,
                "active_component": active_id,
                "replacement_component": standby_id,
                "requested_state": new_state,
                "error": str(exc),
            })

            return False


    def _persist_component_transition(
        self,
        recovery_id: str | None,
        active: SecurityComponent,
        standby: SecurityComponent,
        new_state: str,
    ) -> bool:
        """
        Atomically persist both component snapshots and the
        terminal recovery-journal state.
        """

        if self.recovery_store is None or recovery_id is None:
            return True

        try:
            persisted = self.recovery_store.persist_component_transition(
                recovery_id,
                (active, standby),
                new_state,
            )

            if persisted is not True:
                raise RuntimeError(
                    "Atomic component transition was not persisted."
                )

            return True

        except Exception as exc:
            self.recovery_journal_errors.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "recovery_id": recovery_id,
                "active_component": active.component_id,
                "replacement_component": standby.component_id,
                "requested_state": new_state,
                "error": str(exc),
            })

            return False


    def _publish_security_event(
        self,
        active_id: str,
        standby_id: str,
        outcome: str,
        reason: str,
    ) -> None:
        """
        Generate and retain an authenticated outgoing event.

        Event reporting is deliberately isolated from failover.
        Reporting errors must never reverse a completed recovery.
        """

        if self.event_manager is None:
            return

        try:
            active = self.component_manager.get_component(active_id)

            source_formation = active.formation.value

            if self.event_manager.local_formation != source_formation:
                raise ValueError(
                    "Event Manager formation does not match "
                    "the active component formation."
                )

            target_formation = (
                "secondary"
                if source_formation == "primary"
                else "primary"
            )

            event_type = (
                "FAILOVER_SUCCESS"
                if outcome == "SUCCESS"
                else "FAILOVER_FAILED"
            )

            severity = (
                "HIGH"
                if outcome == "SUCCESS"
                else "CRITICAL"
            )

            event = self.event_manager.create_event(
                target_formation=target_formation,
                layer_id=active.layer_id,
                event_type=event_type,
                severity=severity,
                component_id=active_id,
                payload={
                    "replacement_component": standby_id,
                    "recovery_outcome": outcome,
                    "reason": reason,
                },
            )

            # Persist immediately when a durable outbox is configured.
            # Persistence failure must not interrupt failover or
            # prevent the event from being retained in memory.
            if self.outbox_store is not None:
                try:
                    stored = self.outbox_store.store_outgoing_event(event)

                    if stored is not True:
                        raise RuntimeError(
                            "Durable outbox did not confirm event persistence."
                        )

                except Exception as exc:
                    self.event_reporting_errors.append({
                        "timestamp": datetime.now(
                            timezone.utc
                        ).isoformat(),
                        "active_component": active_id,
                        "replacement_component": standby_id,
                        "recovery_outcome": outcome,
                        "error": f"Outbox persistence failed: {exc}",
                    })

            self.outgoing_events.append(event)

        except Exception as exc:
            self.event_reporting_errors.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "active_component": active_id,
                "replacement_component": standby_id,
                "recovery_outcome": outcome,
                "error": str(exc),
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

            if active.role != ComponentRole.ACTIVE:
                raise ValueError("Source component is not active.")

            if active.status not in (
                ComponentStatus.UNAVAILABLE,
                ComponentStatus.COMPROMISED,
                ComponentStatus.FENCED,
            ):
                raise ValueError(
                    "Failover requires an unavailable, compromised, or fenced "
                    "component."
                )

            standby = self.component_manager.get_authorized_standby(
                active_id
            )

            previous_status = active.status
            recovery_id = None

            # Persist recovery intent before changing component roles.
            if self.recovery_store is not None:
                recovery_id = str(uuid4())

                stored = self.recovery_store.create_recovery_record(
                    recovery_id=recovery_id,
                    active_component_id=active.component_id,
                    standby_component_id=standby.component_id,
                    formation=active.formation.value,
                    layer_id=active.layer_id,
                    previous_status=previous_status.value,
                    reason="ASLFR failover initiated.",
                )

                if stored is not True:
                    raise RuntimeError(
                        "Failover aborted: recovery intent "
                        "was not durably persisted."
                    )

            # Fence a compromised component before removing it
            # from the active role.
            if previous_status == ComponentStatus.COMPROMISED:
                active.status = ComponentStatus.FENCED

            active.role = ComponentRole.STANDBY
            active.standby_for = standby.component_id

            standby.role = ComponentRole.ACTIVE
            standby.standby_for = None

            try:
                verified = health_check(standby)

            except Exception:
                verified = False

            # Replacement verification failed: restore the previous
            # role arrangement without restoring compromised trust.
            if not verified:

                standby.role = ComponentRole.STANDBY
                standby.standby_for = active_id

                active.role = ComponentRole.ACTIVE
                active.standby_for = None

                reason = "Replacement failed its health check."

                # Atomically persist rollback snapshots and ABORTED.
                self._persist_component_transition(
                    recovery_id,
                    active,
                    standby,
                    "ABORTED",
                )

                self._record_event(
                    active_id,
                    standby.component_id,
                    "FAILED",
                    reason,
                )

                self._publish_security_event(
                    active_id,
                    standby.component_id,
                    "FAILED",
                    reason,
                )

                raise RuntimeError(
                    "Failover aborted: replacement health check failed."
                )

            reason = "Replacement promoted and health check passed."

            # Atomically persist both component snapshots and COMPLETED.
            if not self._persist_component_transition(
                recovery_id,
                active,
                standby,
                "COMPLETED",
            ):
                # Durable persistence failed. Roll back the in-memory
                # promotion rather than reporting a completed recovery.
                standby.role = ComponentRole.STANDBY
                standby.standby_for = active_id

                active.role = ComponentRole.ACTIVE
                active.standby_for = None

                if previous_status == ComponentStatus.COMPROMISED:
                    active.status = ComponentStatus.FENCED

                reason = "Atomic component-state persistence failed."

                self._record_event(
                    active_id,
                    standby.component_id,
                    "FAILED",
                    reason,
                )

                self._publish_security_event(
                    active_id,
                    standby.component_id,
                    "FAILED",
                    reason,
                )

                raise RuntimeError(
                    "Failover aborted: durable component transition failed."
                )

            self._record_event(
                active_id,
                standby.component_id,
                "SUCCESS",
                reason,
            )

            self._publish_security_event(
                active_id,
                standby.component_id,
                "SUCCESS",
                reason,
            )

            return standby
