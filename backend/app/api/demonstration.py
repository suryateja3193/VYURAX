"""Authenticated HTTP interface for synthetic demonstrations."""

from dataclasses import asdict, replace
from time import monotonic_ns

from backend.app.core.demo_journal import (
    DemonstrationJournal, bind, unbind, emit,
)
from backend.app.core.demo_rotation import execute_rotation
from backend.app.demo_runtime import create_demonstration_runtime
from hmac import compare_digest
from threading import Lock
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from backend.app.demo_runtime import (
    DemonstrationRuntime,
)

from backend.app.core.demo_service import (
    DemonstrationService,
)

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
)


class ScenarioRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    formation: Literal["primary", "secondary"]

    scenario: Literal[
        "successful_recovery",
        "verification_failure",
        "standby_unavailable",
        "cadr_success",
        "cadr_policy_rejection",
        "cadr_health_failure",
    ]


class ResetRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )


class DemonstrationController:
    """One isolated session and one scenario execution."""

    def __init__(self, demonstration):
        if type(demonstration) is not DemonstrationRuntime:
            raise TypeError("Explicit demonstration required.")

        if demonstration.classification != (
            "SYNTHETIC_LABORATORY"
        ):
            raise PermissionError("Invalid runtime classification.")

        self.demonstration = demonstration
        self.service = DemonstrationService(demonstration)
        self.execution_lock = Lock()
        self.state_lock = Lock()
        self.status = "READY"
        self.result = None
        self.scenario = None
        self.journal = DemonstrationJournal(
            demonstration.session_root
        )
        self.archived_sessions = []
        self.journal.append("SESSION_READY", {
            "component_count": 32,
        })

    def snapshot(self):
        with self.state_lock:
            state = self.status
            result = self.result
            scenario = self.scenario
            demonstration = self.demonstration
            journal = self.journal

        manager = (
            demonstration.runtime.component_manager
        )

        components = []

        for identity in sorted(manager.components):
            item = manager.get_component_snapshot(identity)

            components.append({
                "component_id": item.component_id,
                "formation": item.formation.value,
                "layer_id": item.layer_id,
                "role": item.role.value,
                "status": item.status.value,
                "config_verified": item.config_verified,
                "generation": item.component_generation,
                "standby_for": item.standby_for,
            })

        return {
            "classification": "SYNTHETIC_LABORATORY",
            "status": state,
            "scenario": scenario,
            "component_count": len(components),
            "formation_count": 2,
            "layer_count": 8,
            "components": components,
            "result": result,
            "operational_authorization": False,
            "operational_trust_restored": False,
            "snapshot_consistency": "BEST_EFFORT",
            "events": journal.events(),
            "session_id": demonstration.session_root.name,
        }

    def start(self, request):
        if not self.execution_lock.acquire(blocking=False):
            raise HTTPException(
                status_code=409,
                detail="Scenario already running.",
            )

        try:
            with self.state_lock:
                if self.status != "READY":
                    raise HTTPException(
                        status_code=409,
                        detail="Session already used.",
                    )

                self.status = "RUNNING"
                self.scenario = request.model_dump()

            token = bind(self.journal)
            started = monotonic_ns()

            try:
                emit("SCENARIO_STARTED", request.model_dump())

                if request.scenario.startswith("cadr_"):
                    result = execute_rotation(
                        self.demonstration,
                        request.formation,
                        request.scenario,
                    )
                    final_status = (
                        "COMPLETED"
                        if result.rotation_successful
                        else "BLOCKED"
                    )

                elif request.scenario == "standby_unavailable":
                    manager = (
                        self.demonstration
                        .runtime.component_manager
                    )

                    candidates = [
                        item for item in
                        manager.components.values()
                        if (
                            item.layer_id == 1
                            and item.formation
                                == Formation(request.formation)
                            and item.role == ComponentRole.STANDBY
                        )
                    ]

                    if len(candidates) != 1:
                        raise RuntimeError(
                            "Unexpected standby topology."
                        )

                    target = manager.get_component_snapshot(
                        candidates[0].component_id
                    )

                    manager.update_component_status(
                        target.component_id,
                        ComponentStatus.UNAVAILABLE,
                        expected_generation=(
                            target.component_generation
                        ),
                    )

                    result = self.service.run_recovery(
                        request.formation
                    )

                    if result.outcome != (
                        "BLOCKED_NO_ELIGIBLE_STANDBY"
                    ):
                        raise RuntimeError(
                            "Unexpected standby outcome."
                        )

                    final_status = "BLOCKED"

                else:
                    result = self.service.run_complete_recovery(
                        request.formation,
                        simulate_verification_failure=(
                            request.scenario
                            == "verification_failure"
                        ),
                    )

                    if result.laboratory_reintegration_validated:
                        final_status = "COMPLETED"
                    else:
                        final_status = "BLOCKED"

                payload = asdict(result)
                payload["total_execution_ns"] = (
                    monotonic_ns() - started
                )

                self.journal.finish(final_status, payload)

                with self.state_lock:
                    self.result = payload
                    self.status = final_status

                return self.snapshot()

            except Exception:
                # Never report successful completion after an
                # exception. Preserve available execution evidence.
                try:
                    if self.journal.result() is None:
                        self.journal.finish("ERROR", None)
                except Exception:
                    # Journal failure must not permit another
                    # execution against the affected runtime.
                    pass

                with self.state_lock:
                    self.status = "ERROR"
                    self.result = None

                raise HTTPException(
                    status_code=500,
                    detail=(
                        "Scenario stopped. "
                        "Session is not reusable."
                    ),
                ) from None

            finally:
                unbind(token)

        finally:
            self.execution_lock.release()

    def reset(self):
        if not self.execution_lock.acquire(blocking=False):
            raise HTTPException(
                status_code=409,
                detail="Cannot reset an executing scenario.",
            )

        try:
            fresh = create_demonstration_runtime()

            # Keep the current application credential so
            # an authenticated browser can continue using it.
            fresh = replace(
                fresh,
                monitoring_key=self.demonstration.monitoring_key,
            )

            journal = DemonstrationJournal(fresh.session_root)

            journal.append("SESSION_READY", {
                "component_count": 32,
                "reset": True,
            })

            service = DemonstrationService(fresh)

            with self.state_lock:
                self.archived_sessions.append(
                    self.demonstration.session_root.name
                )
                self.demonstration = fresh
                self.service = service
                self.journal = journal
                self.status = "READY"
                self.result = None
                self.scenario = None

            return self.snapshot()

        finally:
            self.execution_lock.release()

    def history(self):
        with self.state_lock:
            names = tuple(self.archived_sessions)

        root = self.demonstration.session_root.parent
        results = []

        for name in names:
            journal = DemonstrationJournal(
                root / name, create=False
            )

            results.append({
                "session_id": name,
                "result": journal.result(),
                "events": journal.events(),
            })

        return results


def install_demonstration_api(
    app: FastAPI,
    controller: DemonstrationController,
):
    """Install only the explicitly supported simulation routes."""

    def authenticate(request):
        supplied = request.headers.getlist("x-api-key")

        if len(supplied) != 1:
            raise HTTPException(
                status_code=401,
                detail="Demonstration authentication required.",
            )

        expected = (
            controller.demonstration.monitoring_key
        )

        if not compare_digest(
            supplied[0].encode("utf-8"),
            expected.encode("utf-8"),
        ):
            raise HTTPException(
                status_code=401,
                detail="Invalid demonstration credential.",
            )

    @app.get("/api/v1/demo/state")
    def read_state(request: Request):
        authenticate(request)
        return controller.snapshot()

    @app.post("/api/v1/demo/start")
    def start_scenario(
        request: Request,
        scenario: ScenarioRequest,
    ):
        authenticate(request)
        return controller.start(scenario)


    @app.get("/api/v1/demo/events")
    def read_events(request: Request):
        authenticate(request)
        return controller.journal.events()

    @app.get("/api/v1/demo/history")
    def read_history(request: Request):
        authenticate(request)
        return controller.history()

    @app.post("/api/v1/demo/reset")
    def reset_session(
        request: Request,
        reset_request: ResetRequest,
    ):
        authenticate(request)
        return controller.reset()
