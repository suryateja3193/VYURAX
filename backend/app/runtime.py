"""Explicit runtime bootstrap for the VYURAX monitoring application."""

import os
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from backend.app.core.acrr_monitoring import (
    ACRRMonitoringReader,
)
from backend.app.core.aslfr_engine import ASLFREngine
from backend.app.core.cadr_engine import CADREngine
from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
)
from backend.app.core.deployment_manager import DeploymentManager
from backend.app.core.event_exchange import EventExchange
from backend.app.core.event_manager import EventManager
from backend.app.core.event_store import EventStore
from backend.app.core.integration_engine import IntegrationEngine
from backend.app.core.monitoring_service import MonitoringService
from backend.app.core.policy_validator import PolicyValidator
from backend.app.core.rotation_coordinator import RotationCoordinator
from backend.app.main import create_app


@dataclass
class VYURAXRuntime:
    """References to the shared runtime dependencies."""

    event_store: EventStore
    component_manager: ComponentManager
    deployment_manager: DeploymentManager
    primary_event_manager: EventManager
    secondary_event_manager: EventManager
    event_exchange: EventExchange
    policy_validator: PolicyValidator
    cadr_engine: CADREngine
    rotation_coordinator: RotationCoordinator
    aslfr_engine: ASLFREngine
    integration_engine: IntegrationEngine
    monitoring_service: MonitoringService


def _resolve_database_path(value: str | Path | None) -> Path:
    configured = (
        value
        if value is not None
        else os.environ.get("VYURAX_EVENT_STORE_PATH")
    )

    if not isinstance(configured, (str, Path)) or not str(configured).strip():
        raise RuntimeError(
            "VYURAX_EVENT_STORE_PATH must specify a persistent database path."
        )

    raw_path = str(configured).strip()

    if raw_path == ":memory:":
        raise RuntimeError(
            "The runtime requires persistent SQLite storage."
        )

    path = Path(raw_path).expanduser()

    if not path.is_absolute():
        raise RuntimeError(
            "VYURAX_EVENT_STORE_PATH must be an absolute path."
        )

    return path


def _resolve_event_secret(value: bytes | None) -> bytes:
    if value is not None:
        secret = value
    else:
        encoded = os.environ.get("VYURAX_EVENT_SHARED_SECRET", "")

        try:
            secret = bytes.fromhex(encoded)
        except ValueError as exc:
            raise RuntimeError(
                "VYURAX_EVENT_SHARED_SECRET must be a hexadecimal secret."
            ) from exc

    if not isinstance(secret, bytes) or len(secret) < 32:
        raise RuntimeError(
            "The event-exchange secret must contain at least 32 bytes."
        )

    return secret


def _resolve_monitoring_api_key(value: str | None) -> str:
    key = (
        value
        if value is not None
        else os.environ.get("VYURAX_MONITORING_API_KEY")
    )

    if not isinstance(key, str) or not key.strip():
        raise RuntimeError(
            "VYURAX_MONITORING_API_KEY must be configured."
        )

    return key


def _validate_deployment_topology(
    component_manager: ComponentManager,
    expected_plan,
) -> None:
    """Validate persisted topology without resetting operational state."""

    expected_by_id = {
        component.component_id: component
        for component in expected_plan
    }
    actual = component_manager.components

    if len(actual) != 32 or set(actual) != set(expected_by_id):
        raise RuntimeError(
            "Runtime deployment must contain exactly the expected "
            "32 component IDs."
        )

    for component_id, expected in expected_by_id.items():
        component = actual[component_id]

        if (
            component.layer_id != expected.layer_id
            or component.formation != expected.formation
            or component.function != expected.function
        ):
            raise RuntimeError(
                f"Persisted component topology is inconsistent: "
                f"{component_id}."
            )

    for formation in ("PRIMARY", "SECONDARY"):
        for layer_id in range(1, 9):
            active_id = f"L{layer_id}-{formation}-ACTIVE"
            standby_id = f"L{layer_id}-{formation}-STANDBY"

            pair_roles = {
                actual[active_id].role,
                actual[standby_id].role,
            }

            if pair_roles != {
                ComponentRole.ACTIVE,
                ComponentRole.STANDBY,
            }:
                raise RuntimeError(
                    f"Layer {layer_id} in {formation.lower()} "
                    "must have exactly one active and one standby."
                )

            pair = (actual[active_id], actual[standby_id])
            active_component = next(
                component
                for component in pair
                if component.role == ComponentRole.ACTIVE
            )
            standby_component = next(
                component
                for component in pair
                if component.role == ComponentRole.STANDBY
            )

            if (
                standby_component.standby_for
                != active_component.component_id
            ):
                raise RuntimeError(
                    f"Layer {layer_id} in {formation.lower()} "
                    "has an invalid standby ownership relationship."
                )


def _build_runtime(
    database_path: Path,
    event_shared_secret: bytes,
) -> VYURAXRuntime:
    """Construct the complete shared runtime without executing defenses."""

    event_store = EventStore(database_path)

    component_manager = ComponentManager(event_store=event_store)
    deployment_manager = DeploymentManager(component_manager)

    expected_plan = deployment_manager.build_deployment_plan()
    expected_component_ids = {
        component.component_id for component in expected_plan
    }

    persisted_components = event_store.get_components()

    if not persisted_components:
        deployment_manager.deploy()
    else:
        component_manager.load_persisted_components()

        actual_component_ids = set(component_manager.components)

        if (
            len(component_manager.components) != 32
            or actual_component_ids != expected_component_ids
        ):
            raise RuntimeError(
                "Persisted deployment is incomplete or inconsistent. "
                "Startup was stopped without modifying existing components."
            )

    _validate_deployment_topology(
        component_manager,
        expected_plan,
    )

    primary_event_manager = EventManager(
        local_formation="primary",
        shared_secret=event_shared_secret,
        event_store=event_store,
    )

    secondary_event_manager = EventManager(
        local_formation="secondary",
        shared_secret=event_shared_secret,
        event_store=event_store,
    )

    event_exchange = EventExchange(
        primary_event_manager=primary_event_manager,
        secondary_event_manager=secondary_event_manager,
    )

    policy_validator = PolicyValidator(rules=[])
    cadr_engine = CADREngine(policy_validator=policy_validator)
    rotation_coordinator = RotationCoordinator()

    aslfr_engine = ASLFREngine(
        component_manager=component_manager,
        event_manager=primary_event_manager,
        recovery_store=event_store,
    )

    integration_engine = IntegrationEngine(
        component_manager=component_manager,
        aslfr_engine=aslfr_engine,
        rotation_coordinator=rotation_coordinator,
        event_manager=primary_event_manager,
        secondary_event_manager=secondary_event_manager,
        event_exchange=event_exchange,
        cadr_engine=cadr_engine,
        policy_validator=policy_validator,
        outbox_store=event_store,
    )

    try:

        acrr_reader = ACRRMonitoringReader(event_store)

    except (OSError, ValueError):

        # An unavailable monitoring reader must not
        # prevent otherwise valid runtime startup.

        acrr_reader = None

    monitoring_service = MonitoringService(
        component_manager=component_manager,
        aslfr_engine=aslfr_engine,
        rotation_coordinator=rotation_coordinator,
        cadr_engine=cadr_engine,
        integration_engine=integration_engine,
        firewall_audit_store=event_store,
        acrr_reader=acrr_reader,
    )

    return VYURAXRuntime(
        event_store=event_store,
        component_manager=component_manager,
        deployment_manager=deployment_manager,
        primary_event_manager=primary_event_manager,
        secondary_event_manager=secondary_event_manager,
        event_exchange=event_exchange,
        policy_validator=policy_validator,
        cadr_engine=cadr_engine,
        rotation_coordinator=rotation_coordinator,
        aslfr_engine=aslfr_engine,
        integration_engine=integration_engine,
        monitoring_service=monitoring_service,
    )


def create_runtime_app(
    database_path: str | Path | None = None,
    event_shared_secret: bytes | None = None,
    monitoring_api_key: str | None = None,
):
    """Create an application whose runtime is assembled during startup."""

    @asynccontextmanager
    async def lifespan(application):
        runtime = None

        try:
            configured_key = _resolve_monitoring_api_key(
                monitoring_api_key
            )
            configured_path = _resolve_database_path(database_path)
            configured_secret = _resolve_event_secret(
                event_shared_secret
            )

            runtime = _build_runtime(
                database_path=configured_path,
                event_shared_secret=configured_secret,
            )

            application.state.monitoring_api_key = configured_key
            application.state.monitoring_service = (
                runtime.monitoring_service
            )
            application.state.runtime = runtime

            yield

        finally:
            application.state.monitoring_service = None
            application.state.runtime = None
            application.state.monitoring_api_key = None

    return create_app(lifespan=lifespan)
