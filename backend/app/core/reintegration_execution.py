"""Authenticated simulation-only reintegration for VYURAX.

This module operates on detached synthetic resource snapshots.

It does not change actual component state, clear real isolation
restrictions, consume operational approvals, release durable
ownership, write to EventStore or authorize operational trust.

Approval credentials and registry snapshots must be supplied
by a trusted caller. Process-local execution is not durable
authorization consumption or persistent replay protection.
"""

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from threading import RLock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
)

from backend.app.core.quarantine_policy import IsolationMode

from backend.app.core.reintegration_policy import (
    LaboratoryComponentSnapshot,
    LaboratoryReintegrationPlan,
    _canonical_hash,
    _digest,
    _identifier,
    _timestamp,
    validate_declared_approval_scope,
    validate_laboratory_reintegration_plan,
)

from backend.app.models.acrr_models import ApprovalDecision


APPROVAL_DOMAIN = (
    b"VYURAX:LAB:REINTEGRATION:APPROVAL:V1\x00"
)

AUTHORIZATION_DOMAIN = (
    b"VYURAX:LAB:REINTEGRATION:AUTHORIZATION-ID:V1\x00"
)

INVENTORY_DOMAIN = (
    b"VYURAX:LAB:REINTEGRATION:INVENTORY:V1\x00"
)

RECEIPT_DOMAIN = (
    b"VYURAX:LAB:REINTEGRATION:RECEIPT:V1\x00"
)

MAX_RESOURCES = 1024


@dataclass(frozen=True, slots=True)
class LaboratoryReintegrationAuthorization:
    """Signed decision restricted to one laboratory plan."""

    plan_id: str
    operator_id: str
    principal_id: str
    key_id: str

    decision: ApprovalDecision

    signed_at: datetime
    expires_at: datetime

    signature: bytes

    mode: IsolationMode = IsolationMode.SIMULATION

    def __post_init__(self):

        _digest(self.plan_id, "plan_id")

        for name in (
            "operator_id",
            "principal_id",
            "key_id",
        ):
            _identifier(getattr(self, name), name)

        if type(self.decision) is not ApprovalDecision:
            raise ValueError("Invalid approval decision.")

        _timestamp(self.signed_at)
        _timestamp(self.expires_at)

        if self.signed_at >= self.expires_at:
            raise ValueError("Invalid authorization interval.")

        if (
            type(self.signature) is not bytes
            or len(self.signature) != 64
        ):
            raise ValueError(
                "Exact Ed25519 signature bytes required."
            )

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational authorization is unsupported."
            )

    @property
    def authorization_id(self):

        return _canonical_hash(
            AUTHORIZATION_DOMAIN,
            {
                "payload": (
                    canonical_reintegration_authorization_payload(
                        self
                    ).hex()
                ),
                "signature": self.signature.hex(),
            },
        )


def canonical_reintegration_authorization_payload(
    authorization,
):
    """Produce a domain-separated laboratory signing payload."""

    if type(authorization) is not LaboratoryReintegrationAuthorization:
        raise ValueError(
            "Expected laboratory authorization."
        )

    authorization = replace(authorization)

    payload = {
        "classification": "LABORATORY_ONLY",
        "plan_id": authorization.plan_id,
        "operator_id": authorization.operator_id,
        "principal_id": authorization.principal_id,
        "key_id": authorization.key_id,
        "decision": authorization.decision.value,
        "signed_at": _timestamp(authorization.signed_at),
        "expires_at": _timestamp(authorization.expires_at),
        "mode": authorization.mode.value,
    }

    return APPROVAL_DOMAIN + bytes.fromhex(
        _canonical_hash(APPROVAL_DOMAIN, payload)
    )


def authenticate_reintegration_authorization(
    authorization,
    plan,
    **arguments,
):
    """Revalidate current prerequisites and authenticate approval."""

    if type(authorization) is not LaboratoryReintegrationAuthorization:
        raise ValueError(
            "Expected laboratory authorization."
        )

    if type(plan) is not LaboratoryReintegrationPlan:
        raise ValueError(
            "Expected laboratory reintegration plan."
        )

    authorization = replace(authorization)
    plan = replace(plan)

    now = arguments["assessment_time"]

    _timestamp(now)

    validate_laboratory_reintegration_plan(
        plan,
        **arguments,
    )

    if (
        authorization.plan_id != plan.plan_id
        or authorization.operator_id != plan.operator_id
        or authorization.principal_id
        != plan.operator_principal_id
    ):
        raise PermissionError(
            "Authorization identity does not match plan."
        )

    if authorization.decision is not ApprovalDecision.APPROVED:
        raise PermissionError(
            "Explicit approval is required."
        )

    if not (
        plan.prepared_at
        <= authorization.signed_at
        <= now
        < authorization.expires_at
        <= plan.expires_at
    ):
        raise PermissionError(
            "Authorization outside permitted interval."
        )

    registry = arguments["approval_registry"]

    operator = validate_declared_approval_scope(
        arguments["policy"],
        arguments["record"],
        operator_id=authorization.operator_id,
        approval_registry=registry,
        verification_registry=arguments["verification_registry"],
    )

    if operator.principal_id != authorization.principal_id:
        raise PermissionError(
            "Approval principal substitution."
        )

    credential = next(
        (
            item
            for item in registry.credentials
            if item.key_id == authorization.key_id
        ),
        None,
    )

    if (
        credential is None
        or credential.operator_id != operator.operator_id
    ):
        raise PermissionError(
            "Unknown or incorrectly assigned approval credential."
        )

    if not (
        credential.valid_from
        <= authorization.signed_at
        <= now
        < credential.expires_at
    ):
        raise PermissionError(
            "Approval credential outside validity interval."
        )

    if authorization.expires_at > credential.expires_at:
        raise PermissionError(
            "Authorization exceeds credential validity."
        )

    if (
        credential.revoked_at is not None
        and credential.revoked_at <= now
    ):
        raise PermissionError(
            "Approval credential revoked."
        )

    try:

        Ed25519PublicKey.from_public_bytes(
            credential.public_key
        ).verify(
            authorization.signature,
            canonical_reintegration_authorization_payload(
                authorization
            ),
        )

    except (InvalidSignature, ValueError) as exc:

        raise PermissionError(
            "Invalid laboratory approval signature."
        ) from exc

    return authorization


@dataclass(frozen=True, slots=True)
class SimulatedReintegrationResource:
    """One synthetic resource and optional component snapshot."""

    resource_id: str
    configuration_digest: str

    component: LaboratoryComponentSnapshot | None = None

    def __post_init__(self):

        _identifier(self.resource_id, "resource_id")

        _digest(
            self.configuration_digest,
            "configuration_digest",
        )

        if self.component is not None:

            if type(self.component) is not LaboratoryComponentSnapshot:
                raise ValueError(
                    "Invalid detached component snapshot."
                )

            object.__setattr__(
                self,
                "component",
                replace(self.component),
            )


def _inventory(resources):

    if (
        type(resources) is not tuple
        or not 1 <= len(resources) <= MAX_RESOURCES
    ):
        raise ValueError(
            "Bounded immutable resource inventory required."
        )

    result = {}

    component_ids = set()

    for resource in resources:

        if type(resource) is not SimulatedReintegrationResource:
            raise ValueError(
                "Invalid simulated resource."
            )

        resource = replace(resource)

        if resource.resource_id in result:
            raise ValueError(
                "Duplicate resource identity."
            )

        if resource.component is not None:

            identity = resource.component.component_id

            if identity in component_ids:
                raise ValueError(
                    "Duplicate component identity."
                )

            component_ids.add(identity)

        result[resource.resource_id] = resource

    return result


def _snapshot(resources):

    return tuple(
        replace(resources[key])
        for key in sorted(resources)
    )


def inventory_digest(resources):

    validated = _inventory(resources)

    return _canonical_hash(
        INVENTORY_DOMAIN,
        {
            "classification": "LABORATORY_ONLY",
            "resources": [
                asdict(item)
                for item in _snapshot(validated)
            ],
        },
    )


@dataclass(frozen=True, slots=True)
class LaboratoryReintegrationReceipt:

    plan_id: str
    authorization_id: str
    remediation_id: str
    resource_id: str

    before_inventory_digest: str
    after_inventory_digest: str

    previous_generation: int
    resulting_generation: int

    executed_at: datetime

    mode: IsolationMode = IsolationMode.SIMULATION

    def __post_init__(self):

        for name in (
            "plan_id",
            "authorization_id",
            "before_inventory_digest",
            "after_inventory_digest",
        ):
            _digest(getattr(self, name), name)

        _identifier(self.remediation_id, "remediation_id")
        _identifier(self.resource_id, "resource_id")

        if self.before_inventory_digest == self.after_inventory_digest:
            raise ValueError(
                "Transition must change the simulated inventory."
            )

        if (
            type(self.previous_generation) is not int
            or type(self.resulting_generation) is not int
            or not 0 <= self.previous_generation < (1 << 63) - 1
            or self.resulting_generation
            != self.previous_generation + 1
        ):
            raise ValueError(
                "Invalid simulated generation transition."
            )

        _timestamp(self.executed_at)

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational receipt is unsupported."
            )

    @property
    def receipt_id(self):

        payload = asdict(self)

        payload["executed_at"] = _timestamp(
            self.executed_at
        )

        payload["classification"] = "LABORATORY_ONLY"

        return _canonical_hash(
            RECEIPT_DOMAIN,
            payload,
        )


class SimulatedReintegrationAdapter:
    """Process-local copy-on-write trust-state simulation.

    A receipt is not an operational approval or proof that
    a real resource has been securely reintegrated.
    """

    def __init__(self, resources):

        self._lock = RLock()

        self._state = (
            _inventory(resources),
            {},
        )

    def snapshot(self):

        with self._lock:

            resources, _ = self._state

            return _snapshot(resources)

    def get_receipt(self, plan_id):

        _digest(plan_id, "plan_id")

        with self._lock:

            _, receipts = self._state

            receipt = receipts.get(plan_id)

            return (
                replace(receipt)
                if receipt is not None
                else None
            )

    def execute(
        self,
        plan,
        authorization,
        **arguments,
    ):

        with self._lock:

            validated = (
                authenticate_reintegration_authorization(
                    authorization,
                    plan,
                    **arguments,
                )
            )

            resources, receipts = self._state

            before_digest = inventory_digest(
                _snapshot(resources)
            )

            existing = receipts.get(plan.plan_id)

            if existing is not None:

                if (
                    existing.authorization_id
                    != validated.authorization_id
                    or existing.after_inventory_digest
                    != before_digest
                ):
                    raise PermissionError(
                        "Conflicting repeated reintegration."
                    )

                return replace(existing)

            policy = arguments["policy"]

            required = (
                policy.protected_resource_ids
                | {
                    plan.target_resource_id,
                    plan.active_resource_id,
                }
            )

            if not required <= resources.keys():
                raise PermissionError(
                    "Required resource inventory is incomplete."
                )

            target = resources[plan.target_resource_id]

            active = resources[plan.active_resource_id]

            if (
                target.component != plan.target
                or active.component != plan.active_partner
            ):
                raise PermissionError(
                    "Simulated component baseline changed."
                )

            if (
                target.configuration_digest
                != plan.configuration_digest
            ):
                raise PermissionError(
                    "Target configuration digest mismatch."
                )

            restored = replace(
                plan.target,
                role=ComponentRole.STANDBY,
                status=ComponentStatus.HEALTHY,
                config_verified=True,
                component_generation=(
                    plan.proposed_target_generation
                ),
            )

            proposed = dict(resources)

            proposed[plan.target_resource_id] = replace(
                target,
                component=restored,
            )

            if set(proposed) != set(resources):
                raise RuntimeError(
                    "Resource inventory changed unexpectedly."
                )

            for identity in resources:

                if identity == plan.target_resource_id:
                    continue

                if resources[identity] != proposed[identity]:
                    raise RuntimeError(
                        "Protected resource mutation detected."
                    )

            after = _snapshot(proposed)

            after_digest = inventory_digest(after)

            # Validate again before publication. This uses the
            # same trusted caller context; it is not an atomic
            # transaction across the registry and EventStore.

            authenticate_reintegration_authorization(
                validated,
                plan,
                **arguments,
            )

            receipt = LaboratoryReintegrationReceipt(
                plan_id=plan.plan_id,
                authorization_id=validated.authorization_id,
                remediation_id=plan.remediation_id,
                resource_id=plan.target_resource_id,
                before_inventory_digest=before_digest,
                after_inventory_digest=after_digest,
                previous_generation=(
                    plan.target.component_generation
                ),
                resulting_generation=(
                    plan.proposed_target_generation
                ),
                executed_at=arguments["assessment_time"],
            )

            proposed_receipts = dict(receipts)

            proposed_receipts[plan.plan_id] = receipt

            # Publish both resource and receipt inventories
            # through one process-local state assignment.

            self._state = (
                proposed,
                proposed_receipts,
            )

            return replace(receipt)


def authorize_operational_reintegration_execution(value):
    """Reject every laboratory execution artifact."""

    if type(value) not in (
        LaboratoryReintegrationAuthorization,
        LaboratoryReintegrationReceipt,
    ):
        raise ValueError(
            "Expected laboratory execution artifact."
        )

    replace(value)

    raise PermissionError(
        "Laboratory execution cannot authorize operational trust."
    )
