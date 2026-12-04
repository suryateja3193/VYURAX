from dataclasses import replace
from datetime import datetime, timezone
from threading import RLock
from typing import Callable
from uuid import uuid4

from backend.app.core.event_queue import EventQueue

from backend.app.core.component_manager import (
    MAX_COMPONENT_GENERATION,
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
        *,
        expected_snapshots: tuple[SecurityComponent, SecurityComponent] | None = None,
    ) -> bool:
        """
        Atomically persist both component snapshots and the
        terminal recovery-journal state.
        """

        if self.recovery_store is None or recovery_id is None:
            return True

        try:
            # Preserve compatibility for legacy callers.
            # Generation-aware recovery supplies both original
            # component baselines to the durable transaction.

            persistence_options = {}

            if expected_snapshots is not None:
                persistence_options["expected_snapshots"] = (
                    expected_snapshots
                )

            persisted = self.recovery_store.persist_component_transition(
                recovery_id,
                (active, standby),
                new_state,
                **persistence_options,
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


    @staticmethod
    def _build_recovery_candidates(
        active: SecurityComponent,
        standby: SecurityComponent,
        *,
        promote: bool,
    ) -> tuple[SecurityComponent, SecurityComponent]:
        """Construct detached recovery component candidates.

        Preserve baseline generations until the recovery
        transaction confirms the resulting committed state.

        Never modify the supplied component snapshots.
        """

        if not isinstance(promote, bool):
            raise ValueError("promote must be a boolean.")

        ComponentManager._validate_component(active)
        ComponentManager._validate_component(standby)

        if active.component_id == standby.component_id:
            raise ValueError(
                "Recovery requires distinct components."
            )

        if active.role != ComponentRole.ACTIVE:
            raise ValueError("Source component is not active.")

        if standby.role != ComponentRole.STANDBY:
            raise ValueError("Replacement is not a standby.")

        if standby.standby_for != active.component_id:
            raise ValueError(
                "Standby is not assigned to this active component."
            )

        if active.layer_id != standby.layer_id:
            raise ValueError(
                "Cross-layer recovery is prohibited."
            )

        if active.formation != standby.formation:
            raise ValueError(
                "Cross-formation recovery is prohibited."
            )

        if active.function != standby.function:
            raise ValueError(
                "Standby function does not match active function."
            )

        if active.status not in (
            ComponentStatus.UNAVAILABLE,
            ComponentStatus.COMPROMISED,
            ComponentStatus.FENCED,
        ):
            raise ValueError(
                "Failover requires an unavailable, compromised, "
                "or fenced component."
            )

        if (
            standby.status != ComponentStatus.HEALTHY
            or standby.config_verified is not True
        ):
            raise ValueError(
                "Replacement must be healthy and "
                "configuration-verified."
            )

        # Construct candidates without exposing or modifying
        # the original component objects.

        active_candidate = replace(active)
        standby_candidate = replace(standby)

        # Compromise fencing is preserved in both successful
        # and aborted recovery candidates.

        if active.status == ComponentStatus.COMPROMISED:
            active_candidate.status = ComponentStatus.FENCED

        if active_candidate.status in (
            ComponentStatus.COMPROMISED,
            ComponentStatus.FENCED,
        ):
            active_candidate.config_verified = False

        if promote:

            active_candidate.role = ComponentRole.STANDBY

            active_candidate.standby_for = (
                standby.component_id
            )

            standby_candidate.role = ComponentRole.ACTIVE
            standby_candidate.standby_for = None

        # When promotion is not requested, retain the
        # original role arrangement and standby ownership.

        ComponentManager._validate_component(
            active_candidate
        )

        ComponentManager._validate_component(
            standby_candidate
        )

        return active_candidate, standby_candidate


    def _capture_recovery_baseline(
        self,
        active_id: str,
        *,
        check_durable_generation: bool = True,
        check_recovery_ownership: bool = True,
    ) -> tuple[SecurityComponent, SecurityComponent]:
        """Capture and validate detached recovery baselines.

        Capture both component snapshots under the same
        ComponentManager synchronization boundary.

        This operation does not modify components, advance
        generations, or create a recovery journal record.
        """

        if (
            not isinstance(active_id, str)
            or not active_id.strip()
            or active_id != active_id.strip()
        ):
            raise ValueError("Invalid component ID.")

        with self.component_manager._lock:

            active = (
                self.component_manager.get_component_snapshot(
                    active_id
                )
            )

            if active.component_id != active_id:
                raise ValueError(
                    "Active component identity mismatch."
                )

            if active.role != ComponentRole.ACTIVE:
                raise ValueError(
                    "Source component is not active."
                )

            if active.status not in (
                ComponentStatus.UNAVAILABLE,
                ComponentStatus.COMPROMISED,
                ComponentStatus.FENCED,
            ):
                raise ValueError(
                    "Failover requires an unavailable, compromised, "
                    "or fenced component."
                )

            # Preserve the existing authorized standby
            # selection and ambiguity rejection contracts.

            if check_durable_generation and check_recovery_ownership:
                selected = (
                    self.component_manager.get_authorized_standby(
                        active_id
                    )
                )
            else:
                # Postcommit publication compares the original
                # registry baseline, not already advanced rows.
                selected = self.component_manager._select_standby(
                    active_id,
                    check_durable_generation=check_durable_generation,
                    check_recovery_ownership=check_recovery_ownership,
                )

            ComponentManager._validate_component(selected)

            standby = (
                self.component_manager.get_component_snapshot(
                    selected.component_id
                )
            )

            if standby != selected:
                raise ValueError(
                    "Selected standby snapshot mismatch."
                )

            if standby.component_id != selected.component_id:
                raise ValueError(
                    "Standby component identity mismatch."
                )

            # Reuse the strict recovery candidate validator.
            # Discard the candidates: this operation captures
            # baselines only and must not apply recovery changes.

            self._build_recovery_candidates(
                active,
                standby,
                promote=False,
            )

            return active, standby


    def _revalidate_recovery_baseline(
        self,
        active: SecurityComponent,
        standby: SecurityComponent,
        *,
        check_durable_generation: bool = True,
    ) -> None:
        """Reject recovery when either registry baseline has changed.

        Revalidate component generations, complete snapshots,
        and authorized standby selection under the shared
        ComponentManager synchronization boundary.

        The caller must retain the manager lock through the
        subsequent recovery commit.

        Durable recovery commits require additional
        transactional validation against persisted state.
        """

        with self.component_manager._lock:

            # Validate the supplied original recovery pair.

            self._build_recovery_candidates(
                active,
                standby,
                promote=False,
            )

            # Capture the current registry snapshots without
            # modifying either component.

            current_active = (
                self.component_manager.get_component_snapshot(
                    active.component_id
                )
            )

            current_standby = (
                self.component_manager.get_component_snapshot(
                    standby.component_id
                )
            )

            for label, baseline, current in (
                ("Active", active, current_active),
                ("Standby", standby, current_standby),
            ):

                if (
                    current.component_id
                    != baseline.component_id
                ):
                    raise ValueError(
                        f"{label} recovery baseline identity mismatch."
                    )

                if (
                    current.component_generation
                    != baseline.component_generation
                ):
                    raise ValueError(
                        f"{label} recovery baseline generation mismatch: "
                        f"expected {baseline.component_generation}, "
                        f"current {current.component_generation}."
                    )

                if current != baseline:
                    raise ValueError(
                        f"{label} recovery baseline snapshot mismatch."
                    )

            # Revalidate the recovery pair and ensure that
            # standby selection remains eligible and unambiguous.

            selected_active, selected_standby = (
                self._capture_recovery_baseline(
                    active.component_id,
                    check_durable_generation=(
                        check_durable_generation
                    ),
                    check_recovery_ownership=False,
                )
            )

            if selected_active != active:
                raise ValueError(
                    "Active recovery baseline changed."
                )

            if (
                selected_standby.component_id
                != standby.component_id
            ):
                raise ValueError(
                    "Authorized recovery standby changed."
                )

            if selected_standby != standby:
                raise ValueError(
                    "Standby recovery baseline changed."
                )


    def _calculate_recovery_generations(
        self,
        active: SecurityComponent,
        standby: SecurityComponent,
        active_candidate: SecurityComponent,
        standby_candidate: SecurityComponent,
        *,
        promote: bool,
    ) -> tuple[SecurityComponent, SecurityComponent]:
        """Calculate detached generation-aware recovery results.

        Validate candidates against the authorized recovery
        transition before calculating resulting generations.

        This helper performs no registry publication, database
        writes, recovery journal changes, or event reporting.

        Returned snapshots represent calculated results,
        not confirmation of a durable recovery commit.
        """

        # Reconstruct the authorized transition independently.

        expected_active, expected_standby = (
            self._build_recovery_candidates(
                active,
                standby,
                promote=promote,
            )
        )

        ComponentManager._validate_component(
            active_candidate
        )

        ComponentManager._validate_component(
            standby_candidate
        )

        if active_candidate != expected_active:
            raise ValueError(
                "Active recovery candidate does not match "
                "the authorized transition."
            )

        if standby_candidate != expected_standby:
            raise ValueError(
                "Standby recovery candidate does not match "
                "the authorized transition."
            )

        results = []

        # Calculate both resulting snapshots without modifying
        # the original baselines or supplied candidates.

        for baseline, candidate in (
            (active, active_candidate),
            (standby, standby_candidate),
        ):

            state_changed = (
                candidate.role != baseline.role
                or candidate.status != baseline.status
                or candidate.standby_for != baseline.standby_for
                or candidate.config_verified
                != baseline.config_verified
            )

            generation = baseline.component_generation

            if state_changed:

                if generation == MAX_COMPONENT_GENERATION:
                    raise OverflowError(
                        "Component generation has reached "
                        "its maximum value: "
                        f"{baseline.component_id}."
                    )

                generation += 1

            result = replace(
                candidate,
                component_generation=generation,
            )

            ComponentManager._validate_component(result)

            results.append(result)

        if (
            promote
            and results[1].component_generation
            == MAX_COMPONENT_GENERATION
        ):
            raise OverflowError(
                "Promotion would exhaust the replacement "
                "component generation."
            )

        return results[0], results[1]


    def _publish_committed_recovery(
        self,
        active: SecurityComponent,
        standby: SecurityComponent,
        active_result: SecurityComponent,
        standby_result: SecurityComponent,
        *,
        promote: bool,
    ) -> tuple[SecurityComponent, SecurityComponent]:
        """Validate and publish resulting recovery snapshots.

        The caller must retain the shared ComponentManager
        lock throughout baseline capture, recovery commit,
        and registry publication.

        In durable mode, the caller must confirm successful
        persistence before invoking this helper.

        This method validates publication consistency.
        It does not independently establish durable commit
        confirmation or perform additional database writes.
        """

        with self.component_manager._lock:

            # Independently reconstruct the authorized
            # recovery transition.

            active_candidate, standby_candidate = (
                self._build_recovery_candidates(
                    active,
                    standby,
                    promote=promote,
                )
            )

            expected_active, expected_standby = (
                self._calculate_recovery_generations(
                    active,
                    standby,
                    active_candidate,
                    standby_candidate,
                    promote=promote,
                )
            )

            # Validate and detach the supplied resulting
            # snapshots before comparing or publishing them.

            ComponentManager._validate_component(
                active_result
            )

            ComponentManager._validate_component(
                standby_result
            )

            committed_active = replace(active_result)
            committed_standby = replace(standby_result)

            if committed_active != expected_active:
                raise ValueError(
                    "Committed active recovery snapshot "
                    "does not match the expected result."
                )

            if committed_standby != expected_standby:
                raise ValueError(
                    "Committed standby recovery snapshot "
                    "does not match the expected result."
                )

            # Do not overwrite a registry state that changed
            # after the original recovery baseline capture.

            self._revalidate_recovery_baseline(
                active,
                standby,
                check_durable_generation=False,
            )

            # Prepare detached return values before changing
            # either registry entry.

            returned_active = replace(committed_active)
            returned_standby = replace(committed_standby)

            # ComponentManager owns all registry publication.
            # ASLFR has already validated the recovery transition
            # and confirmed persistence when durable mode is used.

            self.component_manager._publish_recovery_snapshots(
                (active, standby),
                (committed_active, committed_standby),
            )

            return returned_active, returned_standby


    def _commit_recovery_candidates(
        self,
        recovery_id: str | None,
        active: SecurityComponent,
        standby: SecurityComponent,
        active_candidate: SecurityComponent,
        standby_candidate: SecurityComponent,
        *,
        promote: bool,
    ) -> tuple[SecurityComponent, SecurityComponent]:
        """Commit and publish an authorized recovery transition.

        The caller must retain the shared manager lock and
        ASLFR lock throughout the complete recovery operation.

        Durable mode requires the recovery store and component
        persistence store to have consistent ownership.

        An unconfirmed durable outcome must not be retried
        automatically or published as a successful recovery.
        """

        with self.component_manager._lock, self._lock:

            component_store = (
                self.component_manager.event_store
            )

            recovery_store = self.recovery_store

            if component_store is not recovery_store:
                raise ValueError(
                    "Recovery and component persistence "
                    "stores must be identical."
                )

            if recovery_store is None:

                if recovery_id is not None:
                    raise ValueError(
                        "In-memory recovery cannot declare "
                        "a durable recovery ID."
                    )

            else:

                if (
                    not isinstance(recovery_id, str)
                    or not recovery_id.strip()
                    or recovery_id != recovery_id.strip()
                ):
                    raise ValueError(
                        "Durable recovery requires "
                        "a valid recovery ID."
                    )

            # Revalidate the original registry state before
            # calculating or persisting a recovery outcome.

            restricted = {
                active.component_id, standby.component_id
            }.intersection(
                self.component_manager._uncertain_recovery_components
            )

            if restricted:
                raise PermissionError(
                    "Recovery restrictions introduced before commitment."
                )

            self._revalidate_recovery_baseline(
                active,
                standby,
            )

            expected_active, expected_standby = (
                self._calculate_recovery_generations(
                    active,
                    standby,
                    active_candidate,
                    standby_candidate,
                    promote=promote,
                )
            )

            # Preserve the original candidates and baselines
            # when calling the persistence implementation.

            if recovery_store is not None:

                committed_active = replace(
                    active_candidate
                )

                committed_standby = replace(
                    standby_candidate
                )

                expected_baselines = (
                    replace(active),
                    replace(standby),
                )

                new_state = (
                    "COMPLETED"
                    if promote
                    else "ABORTED"
                )

                persisted = self._persist_component_transition(
                    recovery_id,
                    committed_active,
                    committed_standby,
                    new_state,
                    expected_snapshots=expected_baselines,
                )

                if persisted is not True:
                    raise RuntimeError(
                        "Recovery transition was not confirmed; "
                        "reconciliation is required."
                    )

                # EventStore must return the expected resulting
                # generations and configuration-trust values
                # through the detached persistence candidates.

                ComponentManager._validate_component(
                    committed_active
                )

                ComponentManager._validate_component(
                    committed_standby
                )

                if (
                    committed_active != expected_active
                    or committed_standby != expected_standby
                ):
                    raise RuntimeError(
                        "Committed recovery results differ "
                        "from expected snapshots; "
                        "reconciliation is required."
                    )

            else:

                committed_active = expected_active
                committed_standby = expected_standby

            # Publish only validated resulting snapshots.

            return self._publish_committed_recovery(
                active,
                standby,
                committed_active,
                committed_standby,
                promote=promote,
            )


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

    def _handle_uncertain_recovery(
        self,
        recovery_id: str | None,
        active: SecurityComponent,
        standby: SecurityComponent,
    ) -> str | None:
        """Restrict and conservatively classify uncertain recovery.

        Establish local restrictions before attempting any
        durable reconciliation recording.

        The supplied components must be the detached original
        recovery baselines, not potentially modified registry
        entries or health callback arguments.

        The caller must retain the shared manager recovery
        scope and engine lock.

        A durable classification does not establish current
        registry consistency or authorize restriction clearance.

        Recording failures must not replace the original
        recovery exception.

        This method does not retry recovery, modify component
        snapshots, advance generations, or clear restrictions.
        """

        self.component_manager.mark_recovery_uncertain(
            active.component_id,
            standby.component_id,
        )

        # Local restrictions remain in force regardless
        # of the durable classification result.

        try:

            recovery_store = self.recovery_store

            if (
                self.component_manager.event_store
                is not recovery_store
            ):

                raise ValueError(
                    "Recovery and component persistence "
                    "stores must be identical."
                )

            if recovery_store is None:

                if recovery_id is not None:

                    raise ValueError(
                        "In-memory recovery cannot declare "
                        "a durable recovery ID."
                    )

                return None

            if (
                not isinstance(recovery_id, str)
                or not recovery_id
                or recovery_id != recovery_id.strip()
            ):

                raise ValueError(
                    "Durable reconciliation requires "
                    "a valid recovery ID."
                )

            classification = (
                recovery_store.mark_recovery_requires_reconciliation(
                    recovery_id,
                    active_component_id=active.component_id,
                    standby_component_id=standby.component_id,
                    formation=active.formation.value,
                    layer_id=active.layer_id,
                    previous_status=active.status.value,
                )
            )

            if (
                type(classification) is not str
                or classification not in (
                    "REQUIRES_RECONCILIATION",
                    "COMPLETED",
                    "ABORTED",
                    "MISSING",
                )
            ):

                raise RuntimeError(
                    "Invalid durable recovery "
                    "reconciliation classification."
                )

            if classification == "MISSING":

                self.recovery_journal_errors.append({
                    "timestamp": datetime.now(
                        timezone.utc
                    ).isoformat(),
                    "recovery_id": recovery_id,
                    "active_component": active.component_id,
                    "replacement_component": standby.component_id,
                    "requested_state": "REQUIRES_RECONCILIATION",
                    "error": (
                        "Recovery journal record is missing; "
                        "local restrictions remain in force."
                    ),
                })

            # Terminal records are preserved by EventStore.
            # No classification authorizes local clearance.

            return classification

        except Exception as exc:

            self.recovery_journal_errors.append({
                "timestamp": datetime.now(
                    timezone.utc
                ).isoformat(),
                "recovery_id": recovery_id,
                "active_component": active.component_id,
                "replacement_component": standby.component_id,
                "requested_state": "REQUIRES_RECONCILIATION",
                "error": str(exc),
            })

            return None


    def failover(
        self,
        active_id: str,
        health_check: Callable[[SecurityComponent], bool],
    ) -> SecurityComponent:
        """Execute a generation-aware same-layer recovery.

        Capture detached recovery baselines and prepare
        isolated promotion and abort candidates.

        Publish component changes only after the recovery
        outcome has been validated and, when applicable,
        durably committed.

        The health callback receives a detached proposed
        replacement snapshot and must return literal True.
        """

        # Lock order:
        # ComponentManager recovery scope -> ASLFREngine
        # -> EventStore.
        #
        # IntegrationEngine coordination, when present,
        # is acquired before entering this method.
        #
        # The shared recovery scope holds the manager lock
        # and rejects nested recovery through any ASLFREngine
        # using the same ComponentManager.
        #
        # Health callbacks must not initiate nested recovery,
        # acquire higher-level coordination locks, or wait
        # for threads that require the manager lock.

        with self.component_manager._recovery_scope(), self._lock:

            if not callable(health_check):
                raise TypeError(
                    "health_check must be callable."
                )

            # Reject inconsistent persistence ownership
            # before creating a durable recovery intent.

            if (
                self.component_manager.event_store
                is not self.recovery_store
            ):
                raise ValueError(
                    "Recovery and component persistence "
                    "stores must be identical."
                )

            active, standby = (
                self._capture_recovery_baseline(
                    active_id
                )
            )

            # Reject new recovery operations involving either
            # locally restricted or durably unresolved components.
            #
            # Perform this check before creating our own PREPARED
            # recovery intent. Internal baseline revalidation must
            # not reject the recovery's own journal ownership.

            self.component_manager.assert_recovery_unrestricted(
                active.component_id,
                standby.component_id,
            )

            # Prepare both possible recovery outcomes
            # without modifying the original components.

            promotion_active, promotion_standby = (
                self._build_recovery_candidates(
                    active,
                    standby,
                    promote=True,
                )
            )

            abort_active, abort_standby = (
                self._build_recovery_candidates(
                    active,
                    standby,
                    promote=False,
                )
            )

            # Validate generation capacity before recording
            # recovery intent or invoking health verification.

            self._calculate_recovery_generations(
                active,
                standby,
                promotion_active,
                promotion_standby,
                promote=True,
            )

            self._calculate_recovery_generations(
                active,
                standby,
                abort_active,
                abort_standby,
                promote=False,
            )

            recovery_id = None

            # Persist recovery intent before attempting
            # replacement verification.

            if self.recovery_store is not None:

                recovery_id = str(uuid4())

                try:

                    stored = self.recovery_store.create_recovery_record(
                        recovery_id=recovery_id,
                        active_component_id=active.component_id,
                        standby_component_id=standby.component_id,
                        formation=active.formation.value,
                        layer_id=active.layer_id,
                        previous_status=active.status.value,
                        reason="ASLFR failover initiated.",
                        expected_snapshots=(
                            replace(active), replace(standby)
                        ),
                    )

                    if stored is not True:
                        raise RuntimeError(
                            "Failover aborted: recovery intent "
                            "was not durably persisted."
                        )

                except BaseException:

                    # Intent persistence may have succeeded
                    # without returning confirmation.
                    # Restrict both components before attempting
                    # durable reconciliation classification.

                    self._handle_uncertain_recovery(
                        recovery_id,
                        active,
                        standby,
                    )

                    raise

            # Health verification must not receive the
            # original standby or a commit candidate.

            health_candidate = replace(
                promotion_standby
            )

            try:

                verified = (
                    health_check(health_candidate)
                    is True
                )

            except Exception:
                verified = False

            except BaseException:
                self._handle_uncertain_recovery(
                    recovery_id, active, standby
                )
                raise

            # Select the authorized transition without
            # modifying live component objects.

            if verified:

                candidate_active = promotion_active
                candidate_standby = promotion_standby

                reason = (
                    "Replacement promoted and "
                    "health check passed."
                )

            else:

                candidate_active = abort_active
                candidate_standby = abort_standby

                reason = (
                    "Replacement failed its health check."
                )

            # Both successful and aborted recoveries use
            # the same validated commit mechanism.

            try:

                committed_active, committed_standby = (
                    self._commit_recovery_candidates(
                        recovery_id,
                        active,
                        standby,
                        candidate_active,
                        candidate_standby,
                        promote=verified,
                    )
                )

            except BaseException as exc:

                # Establish fail-closed restrictions and
                # attempt durable reconciliation classification
                # before reporting the unconfirmed outcome.
                #
                # Preserve confirmed terminal journal states.
                # Restrictions remain independent of committed
                # component status and generation.

                self._handle_uncertain_recovery(
                    recovery_id,
                    active,
                    standby,
                )

                # Do not perform a blind rollback or retry.
                # A durable transaction may have committed
                # even when confirmation or publication fails.

                if not isinstance(exc, Exception):
                    raise

                if recovery_id is not None:

                    failure_reason = (
                        "Recovery transition could not be "
                        "confirmed and published; "
                        "reconciliation is required."
                    )

                else:

                    failure_reason = (
                        "In-memory recovery transition "
                        "could not be committed."
                    )

                self._record_event(
                    active_id,
                    standby.component_id,
                    "FAILED",
                    failure_reason,
                )

                self._publish_security_event(
                    active_id,
                    standby.component_id,
                    "FAILED",
                    failure_reason,
                )

                raise RuntimeError(
                    failure_reason
                ) from exc

            # A failed health verification is reported only
            # after the authorized abort has been committed.

            if not verified:

                self._record_event(
                    active_id,
                    committed_standby.component_id,
                    "FAILED",
                    reason,
                )

                self._publish_security_event(
                    active_id,
                    committed_standby.component_id,
                    "FAILED",
                    reason,
                )

                raise RuntimeError(
                    "Failover aborted: replacement "
                    "health check failed."
                )

            # Report successful recovery only after
            # confirmed commit and registry publication.

            self._record_event(
                active_id,
                committed_standby.component_id,
                "SUCCESS",
                reason,
            )

            self._publish_security_event(
                active_id,
                committed_standby.component_id,
                "SUCCESS",
                reason,
            )

            return committed_standby
