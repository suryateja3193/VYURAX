"""Synthetic compromise injection for isolated demonstrations."""

from dataclasses import dataclass
from datetime import datetime, timezone
from threading import RLock
from backend.app.core.demo_journal import emit
from time import monotonic_ns
from uuid import uuid4

from backend.app.demo_runtime import DemonstrationRuntime
from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
)


@dataclass(frozen=True, slots=True)
class SyntheticCompromise:
    component_id: str
    formation: str
    layer_id: int
    previous_status: str
    current_status: str
    observed_at: str
    classification: str = "SYNTHETIC_LABORATORY"
    operational_authorization: bool = False


@dataclass(frozen=True, slots=True)
class AutomatedRecoveryResult:
    scenario_id: str
    formation: str
    layer_id: int
    affected_component_id: str
    replacement_component_id: str | None
    outcome: str
    recovery_id: str | None
    duration_ns: int
    affected_status: str
    replacement_status: str | None
    classification: str = "SYNTHETIC_LABORATORY"
    operational_authorization: bool = False
    trust_restored: bool = False


class DemonstrationService:
    """Operate only on an explicit demonstration session."""

    def __init__(self, demonstration):
        if not isinstance(
            demonstration,
            DemonstrationRuntime,
        ):
            raise TypeError(
                "Explicit demonstration runtime required."
            )

        if demonstration.classification != (
            "SYNTHETIC_LABORATORY"
        ):
            raise ValueError(
                "Invalid demonstration classification."
            )

        self._demonstration = demonstration
        self._lock = RLock()
        self._injection = None
        self._recovery_started = False
        self._recovery_result = None

    def inject_compromise(self, formation):
        """Inject one synthetic Layer 1 compromise.

        Does not execute ASLFR, CADR, or ACRR.
        """

        if type(formation) is not str or formation not in {
            "primary",
            "secondary",
        }:
            raise ValueError(
                "Unsupported demonstration formation."
            )

        with self._lock:
            if self._injection is not None:
                raise RuntimeError(
                    "A synthetic compromise already exists."
                )

            manager = (
                self._demonstration
                .runtime.component_manager
            )

            matches = [
                item
                for item in manager.components.values()
                if (
                    item.formation == Formation(formation)
                    and item.layer_id == 1
                    and item.role == ComponentRole.ACTIVE
                )
            ]

            if len(matches) != 1:
                raise RuntimeError(
                    "Invalid demonstration topology."
                )

            before = manager.get_component_snapshot(
                matches[0].component_id
            )

            if before.status != ComponentStatus.HEALTHY:
                raise RuntimeError(
                    "Demonstration target is not healthy."
                )

            # Use the existing generation-aware manager.
            # No SQL updates or recovery-policy bypasses.
            manager.update_component_status(
                before.component_id,
                ComponentStatus.COMPROMISED,
                expected_generation=(
                    before.component_generation
                ),
            )

            after = manager.get_component_snapshot(
                before.component_id
            )

            if (
                after.status != ComponentStatus.COMPROMISED
                or after.config_verified
                or after.role != ComponentRole.ACTIVE
            ):
                raise RuntimeError(
                    "Synthetic compromise validation failed."
                )

            self._injection = SyntheticCompromise(
                component_id=after.component_id,
                formation=formation,
                layer_id=1,
                previous_status=before.status.value,
                current_status=after.status.value,
                observed_at=datetime.now(
                    timezone.utc
                ).isoformat(),
            )

            emit("COMPROMISE_INJECTED", {
                "component_id": self._injection.component_id,
                "formation": formation,
            })
            return self._injection


    def run_recovery(self, formation):
        """Run one synthetic compromise and actual logical ASLFR.

        No operational network action or trust restoration is
        authorized by this demonstration.
        """

        if type(formation) is not str or formation not in {
            "primary",
            "secondary",
        }:
            raise ValueError(
                "Unsupported demonstration formation."
            )

        with self._lock:
            if (
                self._recovery_started
                or self._injection is not None
            ):
                raise RuntimeError(
                    "Demonstration scenario already started."
                )

            self._recovery_started = True

            scenario_id = uuid4().hex
            started = monotonic_ns()

            injection = self.inject_compromise(
                formation
            )

            runtime = self._demonstration.runtime
            manager = runtime.component_manager
            store = runtime.event_store

            affected_id = injection.component_id

            before_records = {
                record["recovery_id"]
                for record in store.get_recovery_records()
            }

            candidates = [
                item
                for item in manager.components.values()
                if (
                    item.formation == Formation(formation)
                    and item.layer_id == 1
                    and item.role == ComponentRole.STANDBY
                    and item.standby_for == affected_id
                )
            ]

            if len(candidates) != 1:
                raise RuntimeError(
                    "Unexpected standby topology."
                )

            standby_id = candidates[0].component_id

            standby_before = manager.get_component_snapshot(
                standby_id
            )

            def simulated_health_check(component):
                # Evaluate existing logical component health
                # and identity. This is not a live resource
                # assessment or operational attestation.
                return (
                    component.component_id == standby_id
                    and component.formation
                        == Formation(formation)
                    and component.layer_id == 1
                    and component.status
                        == ComponentStatus.HEALTHY
                    and component.config_verified is True
                )

            expected_eligible = (
                standby_before.status
                    == ComponentStatus.HEALTHY
                and standby_before.config_verified is True
            )

            failure = None

            try:
                runtime.integration_engine.request_failover(
                    affected_id,
                    simulated_health_check,
                )

            except Exception as error:
                failure = error

            affected = manager.get_component_snapshot(
                affected_id
            )

            replacement = manager.get_component_snapshot(
                standby_id
            )

            records = [
                record
                for record in store.get_recovery_records()
                if record["recovery_id"]
                    not in before_records
            ]

            if failure is not None:
                if expected_eligible:
                    raise RuntimeError(
                        "Unexpected logical recovery failure."
                    ) from failure

                if (
                    affected.status not in {
                        ComponentStatus.COMPROMISED,
                        ComponentStatus.FENCED,
                    }
                    or affected.config_verified
                    or replacement.role != ComponentRole.STANDBY
                    or any(
                        record["state"] == "COMPLETED"
                        for record in records
                    )
                ):
                    raise RuntimeError(
                        "Unsafe recovery rejection outcome."
                    ) from failure

                if any(
                    record["state"] not in {
                        "ABORTED",
                    }
                    for record in records
                ):
                    raise RuntimeError(
                        "Recovery requires reconciliation."
                    ) from failure

                outcome = "BLOCKED_NO_ELIGIBLE_STANDBY"

                recovery_id = None

            else:
                if not expected_eligible:
                    raise RuntimeError(
                        "Ineligible standby was promoted."
                    )

                if (
                    affected.status != ComponentStatus.FENCED
                    or affected.role != ComponentRole.STANDBY
                    or affected.config_verified
                    or affected.standby_for != standby_id
                    or replacement.role != ComponentRole.ACTIVE
                    or replacement.status
                        != ComponentStatus.HEALTHY
                    or not replacement.config_verified
                    or replacement.standby_for is not None
                ):
                    raise RuntimeError(
                        "Unexpected post-recovery component state."
                    )

                if (
                    len(records) != 1
                    or records[0]["state"] != "COMPLETED"
                    or records[0]["active_component_id"]
                        != affected_id
                    or records[0]["standby_component_id"]
                        != standby_id
                    or records[0]["layer_id"] != 1
                    or records[0]["formation"] != formation
                ):
                    raise RuntimeError(
                        "Durable recovery evidence is inconsistent."
                    )

                outcome = "FAILOVER_COMPLETED"

                recovery_id = records[0]["recovery_id"]

            self._recovery_result = AutomatedRecoveryResult(
                scenario_id=scenario_id,
                formation=formation,
                layer_id=1,
                affected_component_id=affected_id,
                replacement_component_id=standby_id,
                outcome=outcome,
                recovery_id=recovery_id,
                duration_ns=monotonic_ns() - started,
                affected_status=affected.status.value,
                replacement_status=replacement.status.value,
            )

            emit(outcome, {
                "affected_component_id": affected_id,
                "replacement_component_id": standby_id,
                "recovery_id": recovery_id,
                "duration_ns": self._recovery_result.duration_ns,
                "affected_status": affected.status.value,
            })
            return self._recovery_result


    def run_containment(self, formation):
        """Execute automatic failover and simulated containment."""

        from backend.app.core.demo_acrr import (
            execute_laboratory_quarantine,
        )

        with self._lock:
            recovery = self.run_recovery(formation)

            if recovery.outcome != "FAILOVER_COMPLETED":
                raise PermissionError(
                    "Containment requires successful failover."
                )

            result = execute_laboratory_quarantine(
                self._demonstration,
                recovery,
            )

            return result


    def run_remediation(self, formation):
        """Run failover, containment and synthetic remediation."""

        from backend.app.core.demo_remediation import (
            execute_laboratory_remediation,
        )

        with self._lock:
            recovery = self.run_recovery(formation)

            if recovery.outcome != "FAILOVER_COMPLETED":
                raise PermissionError(
                    "Remediation requires successful failover."
                )

            return execute_laboratory_remediation(
                self._demonstration,
                recovery,
            )


    def run_assessment(
        self,
        formation,
        *,
        simulate_verification_failure=False,
    ):
        """Execute recovery and authenticated laboratory assessment."""

        from backend.app.core.demo_assessment import (
            execute_laboratory_assessment,
        )

        if type(simulate_verification_failure) is not bool:
            raise ValueError("Invalid assessment scenario.")

        with self._lock:
            recovery = self.run_recovery(formation)

            if recovery.outcome != "FAILOVER_COMPLETED":
                raise PermissionError(
                    "Assessment requires successful failover."
                )

            return execute_laboratory_assessment(
                self._demonstration,
                recovery,
                simulate_verification_failure=(
                    simulate_verification_failure
                ),
            )


    def run_complete_recovery(
        self,
        formation,
        *,
        simulate_verification_failure=False,
    ):
        """Execute the complete controlled laboratory scenario."""

        from backend.app.core.demo_reintegration import (
            execute_complete_laboratory_recovery,
        )

        if type(simulate_verification_failure) is not bool:
            raise ValueError("Invalid recovery scenario.")

        with self._lock:
            recovery = self.run_recovery(formation)

            if recovery.outcome != "FAILOVER_COMPLETED":
                raise PermissionError(
                    "Complete recovery requires successful failover."
                )

            return execute_complete_laboratory_recovery(
                self._demonstration,
                recovery,
                simulate_verification_failure=(
                    simulate_verification_failure
                ),
            )
