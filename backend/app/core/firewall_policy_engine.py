import ipaddress
import json
from threading import RLock

from backend.app.core.cadr_engine import (
    DefensiveStrategy,
    RotationStatus,
)
from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
)


class FirewallPolicyEngine:
    """
    Policy-controlled, dry-run-only Layer 1 firewall action engine.

    All firewall actions are simulated. No host firewall commands
    are executed by this class.
    """

    LAYER_ID = 1
    LAYER_FUNCTION = "external_perimeter_defense"

    BLOCK_METHOD = "firewall_host_block"
    REMOVE_METHOD = "firewall_managed_block_remove"

    ACTION_METHODS = {
        "BLOCK_HOST": BLOCK_METHOD,
        "REMOVE_BLOCK": REMOVE_METHOD,
    }

    def __init__(
        self,
        policy_validator,
        component_manager,
        event_store,
    ):
        if not callable(getattr(policy_validator, "validate", None)):
            raise ValueError("A valid policy validator is required.")

        if not callable(
            getattr(component_manager, "get_component", None)
        ):
            raise ValueError("A valid component manager is required.")


        for method in (
            "get_component_snapshot",
            "assert_recovery_unrestricted",
        ):
            if not callable(getattr(component_manager, method, None)):
                raise ValueError("Invalid component manager dependency.")

        manager_lock = getattr(component_manager, "_lock", None)
        if (
            not callable(getattr(manager_lock, "__enter__", None))
            or not callable(getattr(manager_lock, "__exit__", None))
        ):
            raise ValueError("Invalid component manager synchronization.")

        manager_store = getattr(component_manager, "event_store", None)
        if manager_store is not None and manager_store is not event_store:
            raise ValueError("Component persistence store mismatch.")

        required_store_methods = (
            "create_firewall_action_record",
            "append_firewall_action_transition",
            "get_firewall_action_history",
            "get_firewall_action_records",
        )

        for method in required_store_methods:
            if not callable(getattr(event_store, method, None)):
                raise ValueError("A valid firewall audit store is required.")

        self.policy_validator = policy_validator
        self.component_manager = component_manager
        self.event_store = event_store
        self._lock = RLock()

    @staticmethod
    def _validate_identifier(value, field_name):
        if (
            not isinstance(value, str)
            or not value
            or value != value.strip()
        ):
            raise ValueError(f"Invalid {field_name}.")

        return value

    @staticmethod
    def _require_audit_write(result, operation):
        if result is not True:
            raise RuntimeError(
                f"Firewall audit persistence failed during {operation}."
            )

    @staticmethod
    def _canonical_host_ip(target_ip):
        if (
            not isinstance(target_ip, str)
            or not target_ip
            or target_ip != target_ip.strip()
        ):
            raise ValueError("Invalid target IP address.")

        try:
            return str(ipaddress.ip_address(target_ip))
        except ValueError as exc:
            raise ValueError(
                "Only individual IPv4 or IPv6 host addresses are allowed."
            ) from exc

    def _authorize_component(self, strategy, component_id):
        self._validate_identifier(component_id, "component ID")

        if strategy.layer_id != self.LAYER_ID:
            raise ValueError("Firewall actions are restricted to Layer 1.")

        if strategy.status != RotationStatus.ACTIVE:
            raise PermissionError("Strategy is not active.")

        if strategy.verified is not True:
            raise PermissionError("Strategy is not verified.")

        if strategy.formation not in ("primary", "secondary"):
            raise PermissionError("Invalid strategy formation.")

        return FirewallPolicyEngine._authorize_component_identity(
            self, strategy.formation, component_id
        )

    def _authorize_component_identity(self, formation, component_id):
        """Check current component eligibility independently of strategy."""
        self._validate_identifier(component_id, "component ID")

        if formation not in ("primary", "secondary"):
            raise PermissionError("Invalid component formation.")

        # Check recovery restrictions and capture the component
        # snapshot under the same manager synchronization boundary.

        with self.component_manager._lock:

            self.component_manager.assert_recovery_unrestricted(
                component_id
            )

            component = (
                self.component_manager.get_component_snapshot(
                    component_id
                )
            )

        expected_formation = Formation(formation)

        if component.layer_id != self.LAYER_ID:
            raise PermissionError("Component does not belong to Layer 1.")

        if component.formation != expected_formation:
            raise PermissionError("Component formation does not match strategy.")

        if component.function != self.LAYER_FUNCTION:
            raise PermissionError("Component function is not Layer 1 perimeter defense.")

        if component.role != ComponentRole.ACTIVE:
            raise PermissionError("Only an active component may authorize an action.")

        if component.status != ComponentStatus.HEALTHY:
            raise PermissionError("Component is not healthy.")

        if component.config_verified is not True:
            raise PermissionError("Component configuration is not verified.")

        return component

    def _validate_strategy(
        self,
        strategy,
        action,
        target_ip,
        policy_id,
    ):
        if not isinstance(strategy, DefensiveStrategy):
            raise ValueError("Invalid defensive strategy object.")

        expected_method = self.ACTION_METHODS[action]

        if strategy.enforcement_method != expected_method:
            raise PermissionError(
                "Strategy enforcement method does not match the action."
            )

        if not isinstance(strategy.parameters, dict):
            raise ValueError("Strategy parameters must be a dictionary.")

        if strategy.parameters.get("policy_id") != policy_id:
            raise PermissionError("Strategy policy ID does not match proposal.")

        if strategy.parameters.get("target_ip") != target_ip:
            raise PermissionError("Strategy target IP does not match proposal.")

        if action == "REMOVE_BLOCK":
            if not isinstance(
                strategy.parameters.get("action_id"), str
            ):
                raise ValueError(
                    "Removal strategy must identify the original block action."
                )

        result = self.policy_validator.validate(strategy)

        if not result.valid:
            raise PermissionError(
                "Firewall policy validation failed: "
                + "; ".join(result.errors)
            )

    def _validate_managed_block(
        self,
        original_action_id,
        target_ip,
        formation,
        component_id,
    ):
        self._validate_identifier(
            original_action_id,
            "original firewall action ID",
        )

        history = self.event_store.get_firewall_action_history(
            original_action_id
        )

        if not history:
            raise PermissionError("Original VYURAX block action was not found.")

        original = history[0]

        if original["action"] != "BLOCK_HOST":
            raise PermissionError("Original action is not a host block.")

        if original["target_ip"] != target_ip:
            raise PermissionError("Original block target does not match.")

        if original["formation"] != formation:
            raise PermissionError("Original block formation does not match.")

        if original["component_id"] != component_id:
            raise PermissionError("Original block component does not match.")

        if history[-1]["state"] != "APPLIED":
            raise PermissionError("Original block is not currently active.")

        records = self.event_store.get_firewall_action_records()

        for record in records:
            if record["action"] != "REMOVE_BLOCK":
                continue

            try:
                details = json.loads(record.get("details") or "{}")
            except (TypeError, ValueError):
                continue

            if (
                not isinstance(details, dict)
                or details.get("source_action_id") != original_action_id
            ):
                continue

            removal_history = self.event_store.get_firewall_action_history(
                record["action_id"]
            )

            if not removal_history:
                continue

            latest_state = removal_history[-1]["state"]

            if latest_state in {"PROPOSED", "APPROVED", "APPLIED"}:
                raise PermissionError(
                    "A removal for this managed block is already pending "
                    "or has already been applied."
                )

    def propose_action(
        self,
        action_id,
        action,
        target_ip,
        formation,
        component_id,
        policy_id,
        strategy,
    ):
        """
        Validate and durably record a firewall action proposal.

        No firewall operation is performed.
        """

        with self.component_manager._lock, self._lock:
            self._validate_identifier(action_id, "action ID")
            self._validate_identifier(policy_id, "policy ID")
            self._validate_identifier(component_id, "component ID")

            if action not in self.ACTION_METHODS:
                raise ValueError("Unsupported firewall action.")

            if formation not in ("primary", "secondary"):
                raise ValueError("Invalid firewall formation.")

            canonical_ip = self._canonical_host_ip(target_ip)

            if not isinstance(strategy, DefensiveStrategy):
                raise ValueError("Invalid defensive strategy object.")

            if strategy.formation != formation:
                raise PermissionError("Formation does not match strategy.")

            self._authorize_component(strategy, component_id)

            self._validate_strategy(
                strategy,
                action,
                canonical_ip,
                policy_id,
            )

            if action == "REMOVE_BLOCK":
                original_action_id = strategy.parameters.get("action_id")

                self._validate_managed_block(
                    original_action_id,
                    canonical_ip,
                    formation,
                    component_id,
                )

            audit_written = self.event_store.create_firewall_action_record(
                action_id=action_id,
                action=action,
                target_ip=canonical_ip,
                formation=formation,
                component_id=component_id,
                policy_id=policy_id,
                details=json.dumps({
                    "message": "Policy validated; awaiting human approval. "
                               "Dry-run mode only.",
                    "source_action_id": (
                        strategy.parameters.get("action_id")
                        if action == "REMOVE_BLOCK"
                        else None
                    ),
                }),
            )
            self._require_audit_write(audit_written, "proposal creation")

            return {
                "action_id": action_id,
                "state": "PROPOSED",
                "action": action,
                "target_ip": canonical_ip,
                "dry_run": True,
                "host_firewall_modified": False,
            }

    def approve_action(self, action_id, operator_id):
        """Record explicit human approval."""

        with self.component_manager._lock, self._lock:
            self._validate_identifier(action_id, "action ID")
            self._validate_identifier(operator_id, "operator ID")

            history = self.event_store.get_firewall_action_history(
                action_id
            )

            if not history:
                raise ValueError("Firewall action proposal does not exist.")

            if history[-1]["state"] != "PROPOSED":
                raise ValueError("Only proposed actions can be approved.")

            self._authorize_component_identity(
                history[-1]["formation"],
                history[-1]["component_id"],
            )

            audit_written = self.event_store.append_firewall_action_transition(
                action_id,
                "APPROVED",
                operator_id=operator_id,
                details="Explicit human approval recorded.",
            )
            self._require_audit_write(audit_written, "approval")

            return {
                "action_id": action_id,
                "state": "APPROVED",
                "operator_id": operator_id,
                "dry_run": True,
            }

    def apply_action(self, action_id):
        """
        Record simulated application after human approval.

        This method deliberately does not execute host firewall commands.
        """

        with self.component_manager._lock, self._lock:
            self._validate_identifier(action_id, "action ID")

            history = self.event_store.get_firewall_action_history(
                action_id
            )

            if not history:
                raise ValueError("Firewall action proposal does not exist.")

            if history[-1]["state"] != "APPROVED":
                raise PermissionError(
                    "Human approval is required before application."
                )

            self._authorize_component_identity(
                history[-1]["formation"],
                history[-1]["component_id"],
            )

            audit_written = self.event_store.append_firewall_action_transition(
                action_id,
                "APPLIED",
                details=(
                    "Simulated application only. "
                    "No host firewall rules were changed."
                ),
            )
            self._require_audit_write(audit_written, "simulated application")

            return {
                "action_id": action_id,
                "state": "APPLIED",
                "dry_run": True,
                "host_firewall_modified": False,
            }

    def get_action_history(self, action_id):
        """Return the complete append-only audit history."""

        self._validate_identifier(action_id, "action ID")

        return self.event_store.get_firewall_action_history(action_id)
