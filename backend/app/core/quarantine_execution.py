"""Simulation-only quarantine execution for VYURAX ACRR.

This adapter applies abstract restrictions to an explicitly
provisioned in-memory resource inventory.

It does not modify operating-system resources, establish durable
operation ownership, independently verify containment, persist
execution results, or advance the remediation lifecycle.

Trusted callers must establish administrative authority and
current durable security state before operational integration.
"""

import hashlib
import json

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from threading import RLock

from backend.app.core.quarantine_policy import (
    IsolationMode,
    IsolationRestriction,
    QuarantinePlan,
    QuarantinePolicy,
    QuarantineResourceBinding,
    REQUIRED_RESTRICTIONS,
    validate_quarantine_plan,
)


RECEIPT_DOMAIN = (
    b"VYURAX:ACRR:QUARANTINE:RECEIPT:V1\x00"
)


def _identifier(value, name):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
    ):
        raise ValueError(
            f"Invalid canonical identifier: {name}."
        )

    try:

        value.encode("utf-8")

    except UnicodeEncodeError as exc:

        raise ValueError(
            f"Invalid UTF-8 identifier: {name}."
        ) from exc

    return value


def _digest(value, name):

    if (
        type(value) is not str
        or len(value) != 64
        or any(
            character not in "0123456789abcdef"
            for character in value
        )
    ):
        raise ValueError(
            f"Invalid SHA-256 digest: {name}."
        )

    return value


def _timestamp(value):

    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError(
            "Expected an exact UTC datetime."
        )

    return value.isoformat(
        timespec="microseconds"
    )


def _restriction_set(values):

    if (
        type(values) is not frozenset
        or any(
            type(value) is not IsolationRestriction
            for value in values
        )
    ):
        raise ValueError(
            "Invalid simulated restriction inventory."
        )


@dataclass(frozen=True, slots=True)
class SimulatedResourceState:
    """Detached snapshot of a simulated resource."""

    resource_id: str

    restrictions: frozenset[IsolationRestriction] = (
        frozenset()
    )

    quarantine_plan_id: str | None = None

    def __post_init__(self):

        _identifier(
            self.resource_id,
            "resource_id",
        )

        _restriction_set(
            self.restrictions
        )

        if self.quarantine_plan_id is None:

            if self.restrictions:
                raise ValueError(
                    "Restricted resource requires a plan."
                )

        else:

            _digest(
                self.quarantine_plan_id,
                "quarantine_plan_id",
            )

            if self.restrictions != REQUIRED_RESTRICTIONS:
                raise ValueError(
                    "Incomplete simulated quarantine."
                )


@dataclass(frozen=True, slots=True)
class QuarantineExecutionReceipt:
    """Immutable receipt of simulated restriction application.

    A receipt is not an authenticated isolation attestation.
    Its digest is a content identifier, not a signature.
    """

    plan_id: str

    deployment_id: str

    remediation_id: str

    target: QuarantineResourceBinding

    active_partner: QuarantineResourceBinding

    policy_digest: str

    restrictions: frozenset[IsolationRestriction]

    executed_at: datetime

    mode: IsolationMode

    def __post_init__(self):

        _digest(
            self.plan_id,
            "plan_id",
        )

        _digest(
            self.policy_digest,
            "policy_digest",
        )

        _identifier(
            self.deployment_id,
            "deployment_id",
        )

        _identifier(
            self.remediation_id,
            "remediation_id",
        )

        _timestamp(
            self.executed_at
        )

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Actual enforcement receipts are unsupported."
            )

        for name in (
            "target",
            "active_partner",
        ):

            binding = getattr(self, name)

            if type(binding) is not QuarantineResourceBinding:
                raise ValueError(
                    "Invalid receipt resource binding."
                )

            binding = replace(binding)

            if binding.deployment_id != self.deployment_id:
                raise ValueError(
                    "Receipt deployment mismatch."
                )

            if binding.mode is not self.mode:
                raise ValueError(
                    "Receipt isolation mode mismatch."
                )

            object.__setattr__(
                self,
                name,
                binding,
            )

        if (
            self.target.component_id
            == self.active_partner.component_id
            or self.target.resource_id
            == self.active_partner.resource_id
        ):
            raise PermissionError(
                "Receipt target and partner must be distinct."
            )

        for name in (
            "formation",
            "layer_id",
            "function",
        ):

            if (
                getattr(self.target, name)
                != getattr(self.active_partner, name)
            ):
                raise ValueError(
                    "Receipt topology mismatch."
                )

        _restriction_set(
            self.restrictions
        )

        if self.restrictions != REQUIRED_RESTRICTIONS:
            raise ValueError(
                "Incomplete execution receipt."
            )

    @property
    def receipt_id(self):

        def resource_payload(binding):

            return {
                "deployment_id": binding.deployment_id,
                "component_id": binding.component_id,
                "resource_id": binding.resource_id,
                "formation": binding.formation,
                "layer_id": binding.layer_id,
                "function": binding.function,
                "component_generation": (
                    binding.component_generation
                ),
                "mode": binding.mode.value,
            }

        payload = {
            "plan_id": self.plan_id,
            "deployment_id": self.deployment_id,
            "remediation_id": self.remediation_id,
            "target": resource_payload(self.target),
            "active_partner": resource_payload(
                self.active_partner
            ),
            "policy_digest": self.policy_digest,
            "restrictions": sorted(
                value.value
                for value in self.restrictions
            ),
            "executed_at": _timestamp(
                self.executed_at
            ),
            "mode": self.mode.value,
        }

        encoded = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

        return hashlib.sha256(
            RECEIPT_DOMAIN + encoded
        ).hexdigest()


def validate_execution_receipt(
    receipt: QuarantineExecutionReceipt,
    plan: QuarantinePlan,
) -> QuarantineExecutionReceipt:
    """Validate receipt structure and supplied plan binding.

    This does not authenticate the receipt or establish
    that the restrictions were actually applied.
    """

    if type(receipt) is not QuarantineExecutionReceipt:
        raise ValueError(
            "Expected QuarantineExecutionReceipt."
        )

    if type(plan) is not QuarantinePlan:
        raise ValueError(
            "Expected QuarantinePlan."
        )

    receipt = replace(receipt)
    plan = replace(plan)

    if (
        receipt.plan_id != plan.plan_id
        or receipt.deployment_id != plan.deployment_id
        or receipt.remediation_id != plan.remediation_id
        or receipt.target != plan.target
        or receipt.active_partner != plan.active_partner
        or receipt.policy_digest != plan.policy_digest
        or receipt.restrictions != plan.restrictions
        or receipt.mode is not plan.mode
    ):
        raise PermissionError(
            "Execution receipt plan binding mismatch."
        )

    if receipt.executed_at < plan.prepared_at:
        raise PermissionError(
            "Execution receipt predates preparation."
        )

    return receipt


class SimulatedIsolationAdapter:
    """Serialized simulation-only containment adapter.

    State is process-local and intentionally non-durable.

    Public methods never release containment or interact with
    host networking, processes, files, or firewall rules.
    """

    __slots__ = (
        "_deployment_id",
        "_bindings",
        "_protected_resource_ids",
        "_states",
        "_receipts",
        "_lock",
    )

    def __init__(
        self,
        *,
        deployment_id: str,
        bindings: tuple[QuarantineResourceBinding, ...],
        protected_resource_ids: frozenset[str],
    ):

        self._deployment_id = _identifier(
            deployment_id,
            "deployment_id",
        )

        if (
            type(bindings) is not tuple
            or not bindings
        ):
            raise ValueError(
                "Immutable nonempty resource bindings required."
            )

        if (
            type(protected_resource_ids) is not frozenset
            or not protected_resource_ids
        ):
            raise ValueError(
                "Immutable protected resource inventory required."
            )

        for resource_id in protected_resource_ids:

            _identifier(
                resource_id,
                "protected_resource_id",
            )

        components = {}

        resources = set()

        for binding in bindings:

            if type(binding) is not QuarantineResourceBinding:
                raise ValueError(
                    "Invalid adapter resource binding."
                )

            binding = replace(binding)

            if binding.deployment_id != deployment_id:
                raise ValueError(
                    "Adapter resource deployment mismatch."
                )

            if binding.mode is not IsolationMode.SIMULATION:
                raise PermissionError(
                    "Actual enforcement resources are unsupported."
                )

            if binding.component_id in components:
                raise ValueError(
                    "Duplicate adapter component identity."
                )

            if binding.resource_id in resources:
                raise ValueError(
                    "Duplicate adapter resource identity."
                )

            components[binding.component_id] = binding

            resources.add(
                binding.resource_id
            )

        self._bindings = components

        self._protected_resource_ids = frozenset(
            protected_resource_ids
        )

        self._states = {
            resource_id: SimulatedResourceState(
                resource_id=resource_id,
            )
            for resource_id in (
                resources
                | self._protected_resource_ids
            )
        }

        self._receipts = {}

        self._lock = RLock()

    @property
    def mode(self):

        return IsolationMode.SIMULATION

    def observe(self, resource_id):

        """Return a detached simulated resource observation."""

        _identifier(
            resource_id,
            "resource_id",
        )

        with self._lock:

            state = self._states.get(
                resource_id
            )

            if state is None:
                raise PermissionError(
                    "Unknown simulated resource."
                )

            return replace(state)

    def snapshot(self):

        """Return an immutable, canonically ordered inventory."""

        with self._lock:

            return tuple(
                replace(self._states[identity])
                for identity in sorted(self._states)
            )

    def get_receipt(self, plan_id):

        """Return a detached execution receipt, if available."""

        _digest(
            plan_id,
            "plan_id",
        )

        with self._lock:

            receipt = self._receipts.get(
                plan_id
            )

            if receipt is None:
                return None

            return replace(receipt)

    def execute(
        self,
        plan,
        *,
        policy,
        record,
        context,
        lifecycle_sequence,
    ):
        """Apply one authorized plan to the simulated target.

        Revalidation uses supplied trusted snapshots.

        Durable ownership and current administrative
        authority remain caller responsibilities.

        No component lifecycle or trust status is changed.
        """

        with self._lock:

            plan = validate_quarantine_plan(
                plan,
                policy,
                record,
                context,
                lifecycle_sequence=lifecycle_sequence,
            )

            if plan.mode is not IsolationMode.SIMULATION:
                raise PermissionError(
                    "Actual isolation is not enabled."
                )

            if plan.deployment_id != self._deployment_id:
                raise PermissionError(
                    "Adapter deployment mismatch."
                )

            # The execution adapter has its own immutable
            # administrative provisioning snapshot.

            if (
                plan.protected_resource_ids
                != self._protected_resource_ids
            ):
                raise PermissionError(
                    "Adapter protected inventory mismatch."
                )

            if type(policy) is not QuarantinePolicy:
                raise ValueError(
                    "Invalid quarantine policy."
                )

            policy = replace(policy)

            policy_bindings = {
                item.component_id: item
                for item in policy.bindings
            }

            if policy_bindings != self._bindings:
                raise PermissionError(
                    "Adapter resource inventory mismatch."
                )

            for binding in (
                plan.target,
                plan.active_partner,
            ):

                if (
                    self._bindings.get(binding.component_id)
                    != binding
                ):
                    raise PermissionError(
                        "Adapter resource binding mismatch."
                    )

            target_id = plan.target.resource_id

            active_id = plan.active_partner.resource_id

            if (
                target_id == active_id
                or target_id in self._protected_resource_ids
                or active_id not in self._protected_resource_ids
            ):
                raise PermissionError(
                    "Protected resource isolation violation."
                )

            for identity in self._protected_resource_ids:

                protected = self._states.get(identity)

                if (
                    protected is None
                    or protected.restrictions
                    or protected.quarantine_plan_id is not None
                ):
                    raise PermissionError(
                        "Protected resource state is invalid."
                    )

            current = self._states.get(
                target_id
            )

            if current is None:
                raise PermissionError(
                    "Unknown quarantine target resource."
                )

            plan_id = plan.plan_id

            existing = self._receipts.get(
                plan_id
            )

            if existing is not None:

                existing = validate_execution_receipt(
                    existing,
                    plan,
                )

                if (
                    current.quarantine_plan_id != plan_id
                    or current.restrictions != plan.restrictions
                ):
                    raise RuntimeError(
                        "Execution receipt and resource state disagree."
                    )

                return replace(existing)

            if (
                current.quarantine_plan_id is not None
                or current.restrictions
            ):
                raise PermissionError(
                    "Resource already has a quarantine operation."
                )

            executed_at = datetime.now(
                timezone.utc
            )

            if executed_at < plan.prepared_at:
                raise PermissionError(
                    "Quarantine execution predates preparation."
                )

            proposed_state = SimulatedResourceState(
                resource_id=target_id,
                restrictions=plan.restrictions,
                quarantine_plan_id=plan_id,
            )

            receipt = QuarantineExecutionReceipt(
                plan_id=plan_id,
                deployment_id=plan.deployment_id,
                remediation_id=plan.remediation_id,
                target=plan.target,
                active_partner=plan.active_partner,
                policy_digest=plan.policy_digest,
                restrictions=plan.restrictions,
                executed_at=executed_at,
                mode=IsolationMode.SIMULATION,
            )

            validate_execution_receipt(
                receipt,
                plan,
            )

            # Complete all validation before publication.
            # Copy-on-write preserves non-target resource state.

            next_states = dict(
                self._states
            )

            next_states[target_id] = proposed_state

            next_receipts = dict(
                self._receipts
            )

            next_receipts[plan_id] = receipt

            for identity, state in self._states.items():

                if (
                    identity != target_id
                    and next_states[identity] != state
                ):
                    raise RuntimeError(
                        "Unexpected non-target resource mutation."
                    )

            self._states = next_states

            self._receipts = next_receipts

            return replace(receipt)
