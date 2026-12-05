"""Read-only quarantine authorization contracts for VYURAX ACRR.

Resource bindings and quarantine policies must originate from
an independently trusted administrative provisioning boundary.

This module constructs simulation-only quarantine plans.
It does not authenticate operators, prove durable operation
ownership, execute isolation, change component state, or grant
permission to modify operating-system resources.
"""

import hashlib
import json

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import Enum

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)


QUARANTINE_PLAN_DOMAIN = (
    b"VYURAX:ACRR:QUARANTINE:PLAN:V1\x00"
)

MAX_SEQUENCE = (1 << 63) - 1


class IsolationMode(str, Enum):
    """Distinguish simulated containment from actual enforcement."""

    SIMULATION = "SIMULATION"

    ENFORCEMENT = "ENFORCEMENT"


class IsolationRestriction(str, Enum):
    """Abstract restrictions, not executable host commands."""

    DENY_OPERATIONAL_INGRESS = (
        "DENY_OPERATIONAL_INGRESS"
    )

    DENY_OPERATIONAL_EGRESS = (
        "DENY_OPERATIONAL_EGRESS"
    )

    DENY_PEER_ACCESS = (
        "DENY_PEER_ACCESS"
    )

    DENY_PROTECTED_RESOURCE_ACCESS = (
        "DENY_PROTECTED_RESOURCE_ACCESS"
    )

    DENY_OPERATIONAL_PARTICIPATION = (
        "DENY_OPERATIONAL_PARTICIPATION"
    )


REQUIRED_RESTRICTIONS = frozenset(
    IsolationRestriction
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


def _identity_set(values, name, *, required=False):

    if type(values) is not frozenset:
        raise ValueError(
            f"{name} must be an immutable frozenset."
        )

    if required and not values:
        raise ValueError(
            f"{name} cannot be empty."
        )

    for value in values:

        _identifier(value, name)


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


def _generation(value, name):

    if (
        type(value) is not int
        or not 0 <= value <= MAX_SEQUENCE
    ):
        raise ValueError(
            f"Invalid generation: {name}."
        )


def _sequence(value):

    if (
        type(value) is not int
        or not 1 <= value <= MAX_SEQUENCE
    ):
        raise ValueError(
            "Invalid lifecycle sequence."
        )


def _timestamp(value, name):

    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError(
            f"Invalid UTC timestamp: {name}."
        )

    return value.isoformat(
        timespec="microseconds"
    )


def _restrictions(values):

    if (
        type(values) is not frozenset
        or any(
            type(value) is not IsolationRestriction
            for value in values
        )
    ):
        raise ValueError(
            "Invalid isolation restriction inventory."
        )

    if values != REQUIRED_RESTRICTIONS:
        raise ValueError(
            "Complete quarantine restrictions required."
        )


def _canonical_json(payload):

    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True, slots=True)
class QuarantineResourceBinding:
    """Trusted logical component-to-resource association.

    resource_id is an opaque identity, not a command, path,
    process identifier, IP address, or operating-system handle.

    Administrative provisioning must independently establish
    that distinct resource identities cannot alias the same
    underlying resource.
    """

    deployment_id: str

    component_id: str

    resource_id: str

    formation: str

    layer_id: int

    function: str

    component_generation: int

    mode: IsolationMode

    def __post_init__(self):

        for name in (
            "deployment_id",
            "component_id",
            "resource_id",
            "function",
        ):

            _identifier(
                getattr(self, name),
                name,
            )

        if (
            type(self.formation) is not str
            or self.formation not in (
                "primary",
                "secondary",
            )
        ):
            raise ValueError(
                "Invalid resource formation."
            )

        if (
            type(self.layer_id) is not int
            or not 1 <= self.layer_id <= 8
        ):
            raise ValueError(
                "Invalid resource layer."
            )

        _generation(
            self.component_generation,
            "component_generation",
        )

        if type(self.mode) is not IsolationMode:
            raise ValueError(
                "Invalid resource isolation mode."
            )


@dataclass(frozen=True, slots=True)
class QuarantinePolicy:
    """Immutable administratively provisioned policy snapshot."""

    deployment_id: str

    policy_version: str

    bindings: tuple[QuarantineResourceBinding, ...]

    permitted_target_ids: frozenset[str]

    protected_resource_ids: frozenset[str]

    restrictions: frozenset[IsolationRestriction]

    enabled: bool = True

    def __post_init__(self):

        _identifier(
            self.deployment_id,
            "deployment_id",
        )

        _identifier(
            self.policy_version,
            "policy_version",
        )

        if type(self.enabled) is not bool:
            raise ValueError(
                "Invalid quarantine policy enabled state."
            )

        _identity_set(
            self.permitted_target_ids,
            "permitted_target_ids",
        )

        _identity_set(
            self.protected_resource_ids,
            "protected_resource_ids",
            required=True,
        )

        _restrictions(self.restrictions)

        if type(self.bindings) is not tuple:
            raise ValueError(
                "Resource bindings must be immutable."
            )

        components = {}

        resources = set()

        for binding in self.bindings:

            if type(binding) is not QuarantineResourceBinding:
                raise ValueError(
                    "Invalid quarantine resource binding."
                )

            binding = replace(binding)

            if binding.deployment_id != self.deployment_id:
                raise ValueError(
                    "Resource deployment mismatch."
                )

            if binding.component_id in components:
                raise ValueError(
                    "Duplicate component resource binding."
                )

            if binding.resource_id in resources:
                raise ValueError(
                    "Ambiguous resource ownership."
                )

            components[binding.component_id] = binding

            resources.add(binding.resource_id)

        if not self.permitted_target_ids <= components.keys():
            raise ValueError(
                "Unbound permitted quarantine target."
            )

        for identity in self.permitted_target_ids:

            if (
                components[identity].resource_id
                in self.protected_resource_ids
            ):
                raise ValueError(
                    "Permitted target is a protected resource."
                )

        object.__setattr__(
            self,
            "bindings",
            tuple(
                components[identity]
                for identity in sorted(components)
            ),
        )


def _binding_payload(binding):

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


def _policy_digest(policy):

    payload = {
        "deployment_id": policy.deployment_id,
        "policy_version": policy.policy_version,
        "enabled": policy.enabled,
        "bindings": [
            _binding_payload(binding)
            for binding in policy.bindings
        ],
        "permitted_target_ids": sorted(
            policy.permitted_target_ids
        ),
        "protected_resource_ids": sorted(
            policy.protected_resource_ids
        ),
        "restrictions": sorted(
            value.value
            for value in policy.restrictions
        ),
    }

    return hashlib.sha256(
        b"VYURAX:ACRR:QUARANTINE:POLICY:V1\x00"
        + _canonical_json(payload)
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class QuarantinePlan:
    """Immutable simulation-only containment plan.

    The plan digest provides deterministic content binding.
    It is not a signature or proof of trusted authorization.
    """

    deployment_id: str

    remediation_id: str

    recovery_id: str

    target: QuarantineResourceBinding

    active_partner: QuarantineResourceBinding

    lifecycle_sequence: int

    strategy_generation: int

    active_strategy_id: str

    strategy_configuration_digest: str

    policy_version: str

    policy_digest: str

    prepared_at: datetime

    restrictions: frozenset[IsolationRestriction]

    protected_resource_ids: frozenset[str]

    mode: IsolationMode

    def __post_init__(self):

        for name in (
            "deployment_id",
            "remediation_id",
            "recovery_id",
            "active_strategy_id",
            "policy_version",
        ):

            _identifier(
                getattr(self, name),
                name,
            )

        _sequence(self.lifecycle_sequence)

        _generation(
            self.strategy_generation,
            "strategy_generation",
        )

        if self.strategy_generation in (
            0,
            MAX_SEQUENCE,
        ):
            raise ValueError(
                "Unusable strategy generation."
            )

        _digest(
            self.strategy_configuration_digest,
            "strategy_configuration_digest",
        )

        _digest(
            self.policy_digest,
            "policy_digest",
        )

        _timestamp(
            self.prepared_at,
            "prepared_at",
        )

        _restrictions(self.restrictions)

        _identity_set(
            self.protected_resource_ids,
            "protected_resource_ids",
            required=True,
        )

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Actual enforcement is not enabled."
            )

        for binding in (
            self.target,
            self.active_partner,
        ):

            if type(binding) is not QuarantineResourceBinding:
                raise ValueError(
                    "Invalid plan resource binding."
                )

            replace(binding)

            if binding.deployment_id != self.deployment_id:
                raise ValueError(
                    "Plan resource deployment mismatch."
                )

            if binding.mode is not self.mode:
                raise ValueError(
                    "Plan resource mode mismatch."
                )

            if binding.component_generation == MAX_SEQUENCE:
                raise PermissionError(
                    "Component generation exhausted."
                )

        if (
            self.target.component_id
            == self.active_partner.component_id
            or self.target.resource_id
            == self.active_partner.resource_id
        ):
            raise PermissionError(
                "Target and active partner must be distinct."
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
                    f"Plan topology mismatch: {name}."
                )

        if (
            self.active_partner.resource_id
            not in self.protected_resource_ids
        ):
            raise PermissionError(
                "Active partner is not protected."
            )

        if (
            self.target.resource_id
            in self.protected_resource_ids
        ):
            raise PermissionError(
                "Quarantine target is protected."
            )

    @property
    def plan_id(self):

        payload = {
            "deployment_id": self.deployment_id,
            "remediation_id": self.remediation_id,
            "recovery_id": self.recovery_id,
            "target": _binding_payload(self.target),
            "active_partner": _binding_payload(
                self.active_partner
            ),
            "lifecycle_sequence": self.lifecycle_sequence,
            "strategy_generation": self.strategy_generation,
            "active_strategy_id": self.active_strategy_id,
            "strategy_configuration_digest": (
                self.strategy_configuration_digest
            ),
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "prepared_at": _timestamp(
                self.prepared_at,
                "prepared_at",
            ),
            "restrictions": sorted(
                value.value
                for value in self.restrictions
            ),
            "protected_resource_ids": sorted(
                self.protected_resource_ids
            ),
            "mode": self.mode.value,
        }

        return hashlib.sha256(
            QUARANTINE_PLAN_DOMAIN
            + _canonical_json(payload)
        ).hexdigest()


def build_quarantine_plan(
    policy: QuarantinePolicy,
    record: RemediationRecord,
    context: TrustGenerationContext,
    *,
    lifecycle_sequence: int,
    requested_resource_id: str,
    requested_mode: IsolationMode,
) -> QuarantinePlan:
    """Validate supplied snapshots and construct a quarantine plan.

    Durable ownership, actual resource mapping, current component
    status, policy provenance and execution authority must be
    established independently by the operational integration.
    """

    if type(policy) is not QuarantinePolicy:
        raise ValueError(
            "Expected QuarantinePolicy."
        )

    if type(record) is not RemediationRecord:
        raise ValueError(
            "Expected RemediationRecord."
        )

    if type(context) is not TrustGenerationContext:
        raise ValueError(
            "Expected TrustGenerationContext."
        )

    policy = replace(policy)
    record = replace(record)
    context = replace(context)

    _sequence(lifecycle_sequence)

    # A PREPARED operation has exactly one initial history
    # record under the accepted lifecycle contract.

    if lifecycle_sequence != 1:
        raise PermissionError(
            "Invalid PREPARED lifecycle sequence."
        )

    _identifier(
        requested_resource_id,
        "requested_resource_id",
    )

    _identifier(
        record.recovery_id,
        "recovery_id",
    )

    if type(requested_mode) is not IsolationMode:
        raise ValueError(
            "Invalid requested isolation mode."
        )

    if requested_mode is not IsolationMode.SIMULATION:
        raise PermissionError(
            "Actual enforcement is not enabled."
        )

    if not policy.enabled:
        raise PermissionError(
            "Quarantine policy is disabled."
        )

    if record.state is not RemediationState.PREPARED:
        raise PermissionError(
            "Quarantine planning requires PREPARED state."
        )

    validate_remediation_generation(
        record,
        context,
    )

    require_operational_generation_capacity(
        context
    )

    _timestamp(
        record.created_at,
        "created_at",
    )

    _timestamp(
        record.updated_at,
        "updated_at",
    )

    if record.created_at != record.updated_at:
        raise PermissionError(
            "Unexpected PREPARED lifecycle interval."
        )

    if policy.policy_version != record.policy_version:
        raise PermissionError(
            "Quarantine policy version mismatch."
        )

    bindings = {
        binding.component_id: binding
        for binding in policy.bindings
    }

    if record.component_id not in policy.permitted_target_ids:
        raise PermissionError(
            "Quarantine target is not authorized."
        )

    target = bindings.get(
        record.component_id
    )

    partner = bindings.get(
        record.active_component_id
    )

    if target is None or partner is None:
        raise PermissionError(
            "Required component resource binding is missing."
        )

    if (
        record.active_component_id
        in policy.permitted_target_ids
    ):
        raise PermissionError(
            "Active partner is a permitted quarantine target."
        )

    if target.resource_id != requested_resource_id:
        raise PermissionError(
            "Requested resource does not belong to target."
        )

    if (
        target.resource_id
        in policy.protected_resource_ids
    ):
        raise PermissionError(
            "Target resource is protected."
        )

    if (
        partner.resource_id
        not in policy.protected_resource_ids
    ):
        raise PermissionError(
            "Active partner resource must be protected."
        )

    for binding, generation in (
        (
            target,
            record.component_generation,
        ),
        (
            partner,
            record.active_component_generation,
        ),
    ):

        if binding.mode is not requested_mode:
            raise PermissionError(
                "Resource isolation mode mismatch."
            )

        for name in (
            "formation",
            "layer_id",
            "function",
        ):

            if getattr(binding, name) != getattr(record, name):
                raise PermissionError(
                    f"Resource topology mismatch: {name}."
                )

        if binding.component_generation != generation:
            raise PermissionError(
                "Resource generation mismatch."
            )

    return QuarantinePlan(
        deployment_id=policy.deployment_id,
        remediation_id=record.remediation_id,
        recovery_id=record.recovery_id,
        target=replace(target),
        active_partner=replace(partner),
        lifecycle_sequence=lifecycle_sequence,
        strategy_generation=context.strategy_generation,
        active_strategy_id=context.active_strategy_id,
        strategy_configuration_digest=(
            context.strategy_configuration_digest
        ),
        policy_version=policy.policy_version,
        policy_digest=_policy_digest(policy),
        prepared_at=record.updated_at,
        restrictions=policy.restrictions,
        protected_resource_ids=(
            policy.protected_resource_ids
        ),
        mode=requested_mode,
    )


def validate_quarantine_plan(
    plan: QuarantinePlan,
    policy: QuarantinePolicy,
    record: RemediationRecord,
    context: TrustGenerationContext,
    *,
    lifecycle_sequence: int,
) -> QuarantinePlan:
    """Reconstruct and compare a supplied plan without execution."""

    if type(plan) is not QuarantinePlan:
        raise ValueError(
            "Expected QuarantinePlan."
        )

    plan = replace(plan)

    expected = build_quarantine_plan(
        policy,
        record,
        context,
        lifecycle_sequence=lifecycle_sequence,
        requested_resource_id=plan.target.resource_id,
        requested_mode=plan.mode,
    )

    if (
        plan != expected
        or plan.plan_id != expected.plan_id
    ):
        raise PermissionError(
            "Quarantine plan binding mismatch."
        )

    return expected
