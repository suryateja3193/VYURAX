
from contextlib import contextmanager as _recovery_contextmanager
from dataclasses import dataclass, replace
from enum import Enum
from threading import RLock
from types import MappingProxyType


MAX_COMPONENT_GENERATION = (1 << 63) - 1


class Formation(str, Enum):
    PRIMARY = "primary"
    SECONDARY = "secondary"


class ComponentRole(str, Enum):
    ACTIVE = "active"
    STANDBY = "standby"


class ComponentStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    SUSPECTED_COMPROMISE = "suspected_compromise"
    COMPROMISED = "compromised"
    FENCED = "fenced"



def validate_ordinary_status_transition(
    current_status: ComponentStatus,
    new_status: ComponentStatus,
) -> None:
    """Validate ordinary component status transitions.

    Security-compromised states cannot be cleared through
    ordinary status updates. Dedicated authorized recovery
    and remediation operations use separate contracts.
    """

    if not isinstance(current_status, ComponentStatus):
        raise ValueError("Invalid current component status.")

    if not isinstance(new_status, ComponentStatus):
        raise ValueError("Invalid component status.")

    restricted_transitions = {
        ComponentStatus.SUSPECTED_COMPROMISE: (
            ComponentStatus.SUSPECTED_COMPROMISE,
            ComponentStatus.COMPROMISED,
            ComponentStatus.FENCED,
        ),
        ComponentStatus.COMPROMISED: (
            ComponentStatus.COMPROMISED,
            ComponentStatus.FENCED,
        ),
        ComponentStatus.FENCED: (
            ComponentStatus.FENCED,
        ),
    }

    allowed = restricted_transitions.get(
        current_status
    )

    if allowed is not None and new_status not in allowed:
        raise ValueError(
            "Ordinary status updates cannot clear "
            "security compromise or fencing."
        )


@dataclass
class SecurityComponent:
    component_id: str
    layer_id: int
    formation: Formation
    function: str
    role: ComponentRole
    status: ComponentStatus
    standby_for: str | None = None
    config_verified: bool = False
    component_generation: int = 0


class ComponentManager:
    """
    Manage VYURAX security components.

    Supports optional durable component registration and restoration
    through EventStore while preserving in-memory operation.
    """

    def __init__(self, event_store=None):
        self._components: dict[str, SecurityComponent] = {}
        self.event_store = event_store
        self._lock = RLock()

        # Local fail-closed restrictions for uncertain
        # recovery outcomes or failed registry publication.
        # These do not represent committed component states.
        self._uncertain_recovery_components: set[str] = set()

        # Shared recovery execution guard.
        # Prevent nested recovery operations through any
        # ASLFREngine using this ComponentManager.
        self._recovery_in_progress = False

    @property
    def components(self) -> MappingProxyType:
        """Return a read-only mapping of detached component snapshots.

        The returned mapping is a point-in-time snapshot, not a
        live view of the internal registry. Its component values
        may be modified by callers without affecting manager state.
        """

        with self._lock:
            snapshots = {
                component_id: replace(component)
                for component_id, component
                in self._components.items()
            }

            return MappingProxyType(snapshots)

    @staticmethod
    def _require_canonical_component_text(
        value: str,
        field_name: str,
    ) -> None:
        """Validate canonical component identity and topology text."""

        if (
            type(value) is not str
            or not value.strip()
            or value != value.strip()
            or "\x00" in value
        ):
            raise ValueError(
                f"{field_name} must be a non-empty canonical string "
                "without surrounding whitespace or NUL characters."
            )

        try:
            value.encode("utf-8")

        except UnicodeEncodeError as exc:
            raise ValueError(
                f"{field_name} must be valid UTF-8 text."
            ) from exc

    @staticmethod
    def _validate_component(component: SecurityComponent) -> None:
        if not isinstance(component, SecurityComponent):
            raise TypeError("Expected a SecurityComponent instance.")

        if (
            not isinstance(component.component_id, str)
            or not component.component_id.strip()
            or component.component_id != component.component_id.strip()
        ):
            raise ValueError("Invalid component ID.")

        ComponentManager._require_canonical_component_text(
            component.component_id, "component_id"
        )

        if (
            type(component.layer_id) is not int
            or not 1 <= component.layer_id <= 8
        ):
            raise ValueError("Layer ID must be between 1 and 8.")

        if not isinstance(component.formation, Formation):
            raise ValueError("Invalid component formation.")

        if not isinstance(component.function, str) or not component.function.strip():
            raise ValueError("Component function cannot be empty.")

        ComponentManager._require_canonical_component_text(
            component.function, "function"
        )

        if not isinstance(component.role, ComponentRole):
            raise ValueError("Invalid component role.")

        if not isinstance(component.status, ComponentStatus):
            raise ValueError("Invalid component status.")

        if not isinstance(component.config_verified, bool):
            raise ValueError("config_verified must be a boolean.")

        if (
            type(component.component_generation) is not int
            or not 0 <= component.component_generation <= MAX_COMPONENT_GENERATION
        ):
            raise ValueError(
                "component_generation must be a non-negative "
                "SQLite-compatible integer."
            )

        if component.role == ComponentRole.ACTIVE:
            if component.standby_for is not None:
                raise ValueError(
                    "An active component cannot declare standby_for."
                )

        if component.role == ComponentRole.STANDBY:
            if (
                not isinstance(component.standby_for, str)
                or not component.standby_for.strip()
            ):
                raise ValueError(
                    "A standby must identify the component it replaces."
                )

            ComponentManager._require_canonical_component_text(
                component.standby_for, "standby_for"
            )

    @staticmethod
    def _prepare_registration_candidate(
        component: SecurityComponent,
    ) -> SecurityComponent:
        """Validate and normalize a detached initial component."""

        ComponentManager._validate_component(component)

        candidate = replace(component)

        ComponentManager._validate_component(candidate)

        if candidate.status in {
            ComponentStatus.SUSPECTED_COMPROMISE,
            ComponentStatus.COMPROMISED,
            ComponentStatus.FENCED,
        }:
            candidate.config_verified = False

        return candidate

    def register(self, component: SecurityComponent) -> None:
        """Register a uniquely identified security component."""

        with self._lock:
            component = self._prepare_registration_candidate(
                component
            )

            if component.component_generation != 0:
                raise ValueError(
                    "New components must start at generation zero."
                )

            if component.component_id in self._components:
                raise ValueError(
                    f"Component already registered: {component.component_id}"
                )

            # Persist before making the component available in memory.
            if self.event_store is not None:
                persisted = self.event_store.store_component(
                    component,
                    allow_update=False,
                )

                if persisted is not True:
                    raise RuntimeError(
                        "Component registration could not be persisted."
                    )

            self._components[component.component_id] = replace(component)

    def register_many(
        self,
        components: list[SecurityComponent] | tuple[SecurityComponent, ...],
    ) -> None:
        """
        Register multiple components atomically.

        Validates the entire batch before persistence and updates
        the in-memory registry only after durable persistence succeeds.
        """

        with self._lock:
            if not isinstance(components, (list, tuple)) or not components:
                raise ValueError(
                    "Components must be a non-empty list or tuple."
                )

            prepared = {}

            for component in components:
                component = self._prepare_registration_candidate(
                    component
                )

                if component.component_generation != 0:
                    raise ValueError(
                        "New components must start at generation zero."
                    )

                component_id = component.component_id

                if component_id in self._components:
                    raise ValueError(
                        f"Component already registered: {component_id}"
                    )

                if component_id in prepared:
                    raise ValueError(
                        f"Duplicate component ID in batch: {component_id}"
                    )

                prepared[component_id] = component

            if self.event_store is not None:
                persisted = self.event_store.store_components(
                    list(prepared.values()),
                    allow_update=False,
                )

                if persisted is not True:
                    raise RuntimeError(
                        "Component batch registration could not be persisted."
                    )

            self._components.update({
                component_id: replace(component)
                for component_id, component
                in prepared.items()
            })

    def load_persisted_components(self) -> int:
        """
        Restore component snapshots from EventStore.

        Existing in-memory components are not overwritten.
        Restoration is atomic with respect to the in-memory registry.
        Returns the number of restored components.
        """

        with self._lock:
            if self.event_store is None:
                raise RuntimeError(
                    "EventStore is required to restore components."
                )

            records = self.event_store.get_components()
            restored_components = {}

            for record in records:
                component_id = record["component_id"]

                if "component_generation" not in record:
                    raise ValueError(
                        "Persisted component_generation is missing."
                    )

                if (
                    component_id in self._components
                    or component_id in restored_components
                ):
                    raise ValueError(
                        f"Component already registered: {component_id}"
                    )

                component = SecurityComponent(
                    component_id=component_id,
                    layer_id=record["layer_id"],
                    formation=Formation(record["formation"]),
                    function=record["function"],
                    role=ComponentRole(record["role"]),
                    status=ComponentStatus(record["status"]),
                    standby_for=record["standby_for"],
                    config_verified=record["config_verified"],
                    component_generation=record["component_generation"],
                )

                self._validate_component(component)
                restored_components[component_id] = component

            self._components.update(restored_components)

            return len(restored_components)

    def get_component(
        self, component_id: str
    ) -> SecurityComponent:

        with self._lock:
            if component_id not in self._components:
                raise KeyError(
                    f"Unknown component: {component_id}"
                )

            component = self._components[component_id]
            self._validate_component(component)

            return replace(component)


    def get_component_snapshot(
        self,
        component_id: str,
    ) -> SecurityComponent:
        """Return a detached copy of the current component state."""

        with self._lock:
            component = self.get_component(component_id)

            self._validate_component(component)

            return replace(component)

    def _prepare_component_mutation(
        self,
        component_id: str,
        expected_generation: int,
    ) -> SecurityComponent:
        """Validate and detach the current state under the manager lock."""

        if (
            not isinstance(component_id, str)
            or not component_id.strip()
            or component_id != component_id.strip()
        ):
            raise ValueError("Invalid component ID.")

        self._require_canonical_component_text(
            component_id, "component_id"
        )

        if (
            type(expected_generation) is not int
            or not 0 <= expected_generation <= MAX_COMPONENT_GENERATION
        ):
            raise ValueError(
                "expected_generation must be a non-negative "
                "SQLite-compatible integer."
            )

        current = self.get_component_snapshot(component_id)

        if current.component_id != component_id:
            raise ValueError("Component identity mismatch.")

        if current.component_generation != expected_generation:
            raise ValueError(
                "Component generation mismatch: "
                f"expected {expected_generation}, "
                f"current {current.component_generation}."
            )

        return current

    def _commit_component_mutation(
        self,
        current: SecurityComponent,
        candidate: SecurityComponent,
        *,
        invalidate_trust: bool = False,
    ) -> SecurityComponent:
        """Persist a validated candidate before registry publication.

        The caller must hold the ComponentManager lock.
        """

        self._validate_component(current)
        self._validate_component(candidate)

        if not isinstance(invalidate_trust, bool):
            raise ValueError(
                "invalidate_trust must be a boolean."
            )

        if (
            candidate.component_id != current.component_id
            or candidate.layer_id != current.layer_id
            or candidate.formation != current.formation
            or candidate.function != current.function
            or candidate.role != current.role
            or candidate.standby_for != current.standby_for
        ):
            raise ValueError(
                "Ordinary mutation cannot change component "
                "identity, topology, role or standby ownership."
            )

        if (
            candidate.component_generation
            != current.component_generation
        ):
            raise ValueError(
                "Candidate generation must match current generation."
            )

        if (
            candidate.config_verified is True
            and current.config_verified is False
        ):
            raise ValueError(
                "Unauthorized configuration trust restoration."
            )

        unsafe_statuses = (
            ComponentStatus.SUSPECTED_COMPROMISE,
            ComponentStatus.COMPROMISED,
            ComponentStatus.FENCED,
        )

        if (
            invalidate_trust
            or current.status in unsafe_statuses
            or candidate.status in unsafe_statuses
        ):
            candidate.config_verified = False

        state_changed = (
            candidate.status != current.status
            or candidate.config_verified != current.config_verified
        )

        emergency = (
            invalidate_trust
            or candidate.status in unsafe_statuses
            or (
                candidate.status == current.status
                and current.config_verified
                and not candidate.config_verified
            )
        )

        if (
            state_changed
            and not emergency
            and current.component_id
            in self._uncertain_recovery_components
        ):
            raise PermissionError(
                "Ordinary mutation conflicts with recovery uncertainty."
            )

        if self.event_store is not None:
            expected_result = replace(
                candidate,
                component_generation=(
                    current.component_generation
                    + int(state_changed or invalidate_trust)
                ),
            )

            try:
                persisted = self.event_store.store_component(
                    candidate,
                    allow_update=True,
                    require_existing=True,
                    invalidate_trust=invalidate_trust,
                    expected_snapshot=current,
                )

                if persisted is not True:
                    raise RuntimeError(
                        "Component mutation could not be persisted."
                    )

                if candidate != expected_result:
                    raise RuntimeError(
                        "Committed component result mismatch."
                    )

                self._assert_current_durable_snapshot(candidate)

            except BaseException:
                # Preserve the original registry on uncertainty.
                # A confirmed unchanged durable snapshot is a
                # rollback control, not an invented fencing state.
                try:
                    self._assert_current_durable_snapshot(current)
                except BaseException:
                    self.mark_recovery_uncertain(
                        current.component_id
                    )
                raise

        else:
            state_changed = (
                candidate.status != current.status
                or candidate.config_verified != current.config_verified
            )

            if state_changed or invalidate_trust:
                if (
                    current.component_generation
                    == MAX_COMPONENT_GENERATION
                ):
                    raise OverflowError(
                        "Component generation has reached "
                        "its maximum value."
                    )

                candidate.component_generation = (
                    current.component_generation + 1
                )

        # Publish only after successful durable persistence
        # or successful in-memory generation calculation.
        if candidate != current:
            self._components[candidate.component_id] = replace(candidate)

        # Do not expose the newly published mutable registry object.
        return replace(candidate)

    def _publish_recovery_snapshots(
        self,
        baselines: tuple[SecurityComponent, SecurityComponent],
        results: tuple[SecurityComponent, SecurityComponent],
    ) -> None:
        """Publish ASLFR-validated recovery results internally.

        ASLFR must independently validate the recovery transition
        and confirm durable commitment before calling this helper.

        This helper verifies publication consistency. It does not
        independently authorize recovery or establish commitment.
        """

        with self._lock:

            if not self._recovery_in_progress:
                raise RuntimeError(
                    "Recovery publication requires an active "
                    "recovery execution scope."
                )

            if (
                type(baselines) is not tuple
                or type(results) is not tuple
                or len(baselines) != 2
                or len(results) != 2
            ):
                raise ValueError(
                    "Recovery publication requires two participants."
                )

            for component in (*baselines, *results):
                self._validate_component(component)

            if (
                baselines[0].component_id
                == baselines[1].component_id
            ):
                raise ValueError(
                    "Recovery participants must be distinct."
                )

            prepared = {}

            for baseline, result in zip(baselines, results):

                current = self._components.get(
                    baseline.component_id
                )

                if current is None or current != baseline:
                    raise ValueError(
                        "Recovery publication baseline mismatch."
                    )

                if (
                    result.component_id != baseline.component_id
                    or result.layer_id != baseline.layer_id
                    or result.formation != baseline.formation
                    or result.function != baseline.function
                ):
                    raise ValueError(
                        "Recovery publication cannot change "
                        "component identity or topology."
                    )

                if (
                    baseline.config_verified is False
                    and result.config_verified is True
                ):
                    raise ValueError(
                        "Recovery publication cannot restore trust."
                    )

                state_changed = (
                    replace(
                        result,
                        component_generation=(
                            baseline.component_generation
                        ),
                    )
                    != baseline
                )

                expected_generation = (
                    baseline.component_generation
                    + int(state_changed)
                )

                if (
                    result.component_generation
                    != expected_generation
                ):
                    raise ValueError(
                        "Recovery publication generation mismatch."
                    )

                if state_changed:
                    prepared[result.component_id] = replace(result)

            # All participant checks must complete before
            # either registry entry can be replaced.

            self._components.update(prepared)

    def update_component_status(
        self,
        component_id: str,
        new_status: ComponentStatus,
        *,
        expected_generation: int,
    ) -> SecurityComponent:
        """Perform a generation-aware ordinary status update."""

        if not isinstance(new_status, ComponentStatus):
            raise ValueError("Invalid component status.")

        with self._lock:
            current = self._prepare_component_mutation(
                component_id,
                expected_generation,
            )

            validate_ordinary_status_transition(
                current.status,
                new_status,
            )

            candidate = replace(
                current,
                status=new_status,
            )

            return self._commit_component_mutation(
                current,
                candidate,
            )

    def invalidate_component_trust(
        self,
        component_id: str,
        *,
        expected_generation: int,
    ) -> SecurityComponent:
        """Invalidate configuration trust and advance the generation.

        Preserve component status, identity, topology, role and
        standby ownership.

        Every successful explicit invalidation advances the
        generation, even when configuration trust is already false.
        """

        with self._lock:
            current = self._prepare_component_mutation(
                component_id,
                expected_generation,
            )

            candidate = replace(
                current,
                config_verified=False,
            )

            return self._commit_component_mutation(
                current,
                candidate,
                invalidate_trust=True,
            )

    def validate_standby_pair(
        self,
        active_id: str,
        standby_id: str
    ) -> bool:
        """
        Verify that a standby belongs to the same layer,
        formation and defensive function as its active component.
        """

        with self._lock:
            active = self.get_component(active_id)
            standby = self.get_component(standby_id)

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

            return True

    @staticmethod
    def _validate_recovery_restriction_ids(
        component_ids: tuple[str, ...],
    ) -> None:
        """Validate identifiers used by recovery restrictions."""

        if not component_ids:
            raise ValueError(
                "At least one component ID is required."
            )

        for component_id in component_ids:

            if (
                not isinstance(component_id, str)
                or not component_id.strip()
                or component_id != component_id.strip()
            ):
                raise ValueError("Invalid component ID.")

    def mark_recovery_uncertain(
        self,
        *component_ids: str,
    ) -> None:
        """Establish local fail-closed recovery restrictions.

        These restrictions do not modify component snapshots,
        advance generations, or represent committed fencing.

        Restrictions must not be cleared automatically.
        """

        self._validate_recovery_restriction_ids(
            component_ids
        )

        with self._lock:

            self._uncertain_recovery_components.update(
                component_ids
            )

    def _component_generation_exhausted(
        self,
        component_id: str,
        *,
        check_durable: bool = True,
    ) -> bool:
        """Check exhaustion without changing committed component state.

        The durable check detects an exhausted component even
        when this manager retains an older registry snapshot.

        This is an exhaustion check, not a complete authoritative
        snapshot comparison or an operation ownership reservation.
        """

        with self._lock:

            component = self.get_component_snapshot(component_id)

            if (
                component.component_generation
                == MAX_COMPONENT_GENERATION
            ):
                return True

            if not check_durable or self.event_store is None:
                return False

            try:
                rows = self.event_store.get_components(component_id)

                if (
                    not isinstance(rows, list)
                    or len(rows) != 1
                    or rows[0]["component_id"] != component_id
                ):
                    raise ValueError(
                        "Invalid durable component identity."
                    )

                generation = rows[0]["component_generation"]

                if (
                    type(generation) is not int
                    or not 0 <= generation <= MAX_COMPONENT_GENERATION
                ):
                    raise ValueError(
                        "Invalid durable component generation."
                    )

            except Exception as exc:
                raise PermissionError(
                    "Component generation authorization could not "
                    "be established from durable state."
                ) from exc

            return generation == MAX_COMPONENT_GENERATION


    def _assert_current_durable_snapshot(self, snapshot):
        """Reject authorization based on an obsolete snapshot."""
        if self.event_store is None:
            return

        expected = {
            "component_id": snapshot.component_id,
            "formation": snapshot.formation.value,
            "layer_id": snapshot.layer_id,
            "function": snapshot.function,
            "role": snapshot.role.value,
            "status": snapshot.status.value,
            "standby_for": snapshot.standby_for,
            "config_verified": snapshot.config_verified,
            "component_generation": snapshot.component_generation,
        }

        try:
            rows = self.event_store.get_components(
                snapshot.component_id
            )
            if len(rows) != 1:
                raise ValueError("Missing authoritative component.")
            row = rows[0]
            if any(
                type(row[key]) is not type(value)
                or row[key] != value
                for key, value in expected.items()
            ):
                raise ValueError("Persisted component snapshot mismatch.")
        except Exception as exc:
            raise PermissionError(
                "Current durable component authorization "
                "could not be established."
            ) from exc

    def assert_recovery_unrestricted(
        self,
        *component_ids: str,
    ) -> None:
        """Reject normal authorization for unresolved components.

        Check local uncertain-recovery restrictions,
        component generation exhaustion and authoritative
        unresolved recovery journal ownership.

        A failed journal read must not be interpreted as
        permission to authorize a component.

        This method does not reserve operation ownership.
        Callers still require appropriate synchronization
        and transactional validation.
        """

        self._validate_recovery_restriction_ids(
            component_ids
        )

        requested = set(component_ids)

        with self._lock:

            restricted = requested.intersection(
                self._uncertain_recovery_components
            )

            if restricted:
                raise PermissionError(
                    "Recovery reconciliation is required for "
                    "component(s): "
                    + ", ".join(sorted(restricted))
                )

            for component_id in sorted(requested):

                if self._component_generation_exhausted(
                    component_id
                ):
                    raise PermissionError(
                        "Component generation exhausted: "
                        f"{component_id}."
                    )

            for component_id in sorted(requested):
                self._assert_current_durable_snapshot(
                    self.get_component_snapshot(component_id)
                )

            if self.event_store is None:
                return

            try:

                records = (
                    self.event_store.get_recovery_records()
                )

                if not isinstance(records, list):
                    raise ValueError(
                        "Invalid recovery journal result."
                    )

                unresolved_states = {
                    "PREPARED",
                    "REQUIRES_RECONCILIATION",
                }

                valid_states = unresolved_states | {
                    "COMPLETED",
                    "ABORTED",
                }

                durable_restrictions = set()

                for record in records:

                    state = record["state"]

                    if state not in valid_states:
                        raise ValueError(
                            "Invalid recovery journal state."
                        )

                    if state not in unresolved_states:
                        continue

                    owners = (
                        record["active_component_id"],
                        record["standby_component_id"],
                    )

                    self._validate_recovery_restriction_ids(
                        owners
                    )

                    if owners[0] == owners[1]:
                        raise ValueError(
                            "Invalid recovery journal ownership."
                        )

                    durable_restrictions.update(
                        requested.intersection(owners)
                    )

                shared_restrictions = (
                    self.event_store.get_operation_restrictions(
                        *sorted(requested)
                    )
                )

                if (
                    type(shared_restrictions) is not set
                    or not shared_restrictions <= requested
                ):
                    raise ValueError("Invalid operation restrictions.")

                durable_restrictions.update(shared_restrictions)

            except Exception as exc:

                raise PermissionError(
                    "Recovery authorization could not be "
                    "established from the durable journal."
                ) from exc

            if durable_restrictions:
                raise PermissionError(
                    "Unresolved recovery ownership for "
                    "component(s): "
                    + ", ".join(
                        sorted(durable_restrictions)
                    )
                )


    @_recovery_contextmanager
    def _recovery_scope(self):
        """Serialize recovery and reject reentrant execution.

        The guard is shared by every recovery engine using
        this ComponentManager instance.

        Read-only reentrant manager access remains available.
        Nested recovery execution is not permitted.

        Health callbacks must not acquire higher-level
        coordination locks or wait for other threads that
        require the manager lock.

        This guard is process-local and does not replace
        durable operation ownership.

        It does not modify component state or generations.
        """

        with self._lock:

            if self._recovery_in_progress:

                raise RuntimeError(
                    "Reentrant recovery execution is not permitted."
                )

            self._recovery_in_progress = True

            try:

                yield

            finally:

                self._recovery_in_progress = False


    def get_authorized_standby(
        self, active_id: str
    ) -> SecurityComponent:
        """Select a standby with durable exhaustion checks."""

        return self._select_standby(
            active_id,
            check_durable_generation=True,
        )

    def _select_standby(
        self,
        active_id: str,
        *,
        check_durable_generation: bool,
        check_recovery_ownership: bool = True,
    ) -> SecurityComponent:
        """
        Return the eligible, same-layer standby.
        This method does not perform actual failover.
        """

        with self._lock:
            active = self.get_component(active_id)

            if active.role != ComponentRole.ACTIVE:
                raise ValueError("Source component is not active.")

            if self._component_generation_exhausted(
                active_id,
                check_durable=check_durable_generation,
            ):
                raise PermissionError(
                    f"Component generation exhausted: {active_id}."
                )

            if check_durable_generation:
                if active_id in self._uncertain_recovery_components:
                    raise PermissionError(
                        "Recovery reconciliation is required."
                    )
                if check_recovery_ownership:
                    self.assert_recovery_unrestricted(active_id)
                else:
                    self._assert_current_durable_snapshot(active)

            candidates = [
                component
                for component in self._components.values()
                if component.role == ComponentRole.STANDBY
                and component.standby_for == active_id
            ]

            eligible = []

            for standby in candidates:
                if standby.status != ComponentStatus.HEALTHY:
                    continue

                if not standby.config_verified:
                    continue

                if self._component_generation_exhausted(
                    standby.component_id,
                    check_durable=check_durable_generation,
                ):
                    continue

                if check_durable_generation:
                    if (
                        standby.component_id
                        in self._uncertain_recovery_components
                    ):
                        continue
                    if check_recovery_ownership:
                        self.assert_recovery_unrestricted(
                            standby.component_id
                        )
                    else:
                        self._assert_current_durable_snapshot(standby)

                try:
                    self.validate_standby_pair(
                        active_id, standby.component_id
                    )
                    eligible.append(standby)

                except ValueError:
                    continue

            if len(eligible) == 0:
                raise RuntimeError(
                    f"No eligible trusted standby for {active_id}"
                )

            if len(eligible) > 1:
                raise RuntimeError(
                    f"Multiple eligible standbys for {active_id}; "
                    "explicit selection is required."
                )

            return replace(eligible[0])
