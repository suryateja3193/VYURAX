"""Controlled simulation-only remediation for VYURAX ACRR.

This module restores an approved synthetic configuration digest
within an explicitly provisioned in-memory resource inventory.

It does not execute system commands, modify real configurations,
remove isolation restrictions, authenticate execution actors,
prove operational quarantine, change the durable ACRR lifecycle,
or restore component trust.

Trusted policy provisioning, evidence provenance, current durable
ownership and actor authentication remain external requirements.
"""

import hashlib
import hmac
import json

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from enum import Enum
from threading import RLock

from backend.app.core.forensic_evidence import (
    EvidenceCategory,
    ForensicEvidencePolicy,
    LaboratoryEvidenceRepository,
    validate_artifact_content,
    validate_custody_chain,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
    QuarantineResourceBinding,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)


class RemediationAction(str, Enum):

    RESTORE_APPROVED_CONFIGURATION = (
        "RESTORE_APPROVED_CONFIGURATION"
    )


REQUIRED_EVIDENCE = frozenset({
    EvidenceCategory.CONFIGURATION_SNAPSHOT,
    EvidenceCategory.SECURITY_EVENT_SAMPLE,
})


def _identifier(value, name):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
        or len(value) > 256
    ):
        raise ValueError(
            f"Invalid identifier: {name}."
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
            char not in "0123456789abcdef"
            for char in value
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
            "Exact UTC datetime required."
        )

    return value.isoformat(
        timespec="microseconds"
    )


def _hash(domain, payload):

    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(
        domain + encoded
    ).hexdigest()


def _binding_payload(binding):

    payload = asdict(binding)

    payload["mode"] = binding.mode.value

    return payload


def _validate_pair(target, partner, deployment_id):

    for binding in (target, partner):

        if type(binding) is not QuarantineResourceBinding:
            raise ValueError(
                "Expected resource binding."
            )

        replace(binding)

        if binding.deployment_id != deployment_id:
            raise ValueError(
                "Resource deployment mismatch."
            )

        if binding.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Actual remediation is unsupported."
            )

    if (
        target.component_id == partner.component_id
        or target.resource_id == partner.resource_id
    ):
        raise PermissionError(
            "Target and partner must differ."
        )

    for field in ("formation", "layer_id", "function"):

        if (
            getattr(target, field)
            != getattr(partner, field)
        ):
            raise ValueError(
                "Resource topology mismatch."
            )


def _protected_inventory(values, target, partner):

    if type(values) is not frozenset or not values:
        raise ValueError(
            "Immutable protected inventory required."
        )

    for identity in values:

        _identifier(identity, "protected_resource")

    if (
        target.resource_id in values
        or partner.resource_id not in values
    ):
        raise PermissionError(
            "Protected resource boundary violation."
        )


@dataclass(frozen=True, slots=True)
class EvidenceCheckpoint:

    artifact_id: str
    custody_head: str

    def __post_init__(self):

        _digest(self.artifact_id, "artifact_id")
        _digest(self.custody_head, "custody_head")


def _checkpoints(values):

    if (
        type(values) is not tuple
        or len(values) != len(REQUIRED_EVIDENCE)
    ):
        raise ValueError(
            "Complete immutable evidence checkpoints required."
        )

    identities = set()

    for checkpoint in values:

        if type(checkpoint) is not EvidenceCheckpoint:
            raise ValueError(
                "Invalid evidence checkpoint."
            )

        replace(checkpoint)

        if checkpoint.artifact_id in identities:
            raise ValueError(
                "Duplicate evidence checkpoint."
            )

        identities.add(checkpoint.artifact_id)

    return tuple(
        sorted(
            values,
            key=lambda item: item.artifact_id,
        )
    )


@dataclass(frozen=True, slots=True)
class RemediationPolicy:

    deployment_id: str
    policy_version: str

    target: QuarantineResourceBinding
    active_partner: QuarantineResourceBinding

    protected_resource_ids: frozenset[str]

    executor_ids: frozenset[str]

    evidence_policy_digest: str

    approved_configuration_digest: str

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

        _validate_pair(
            self.target,
            self.active_partner,
            self.deployment_id,
        )

        _protected_inventory(
            self.protected_resource_ids,
            self.target,
            self.active_partner,
        )

        if (
            type(self.executor_ids) is not frozenset
            or not self.executor_ids
        ):
            raise ValueError(
                "Immutable executor inventory required."
            )

        for executor in self.executor_ids:

            _identifier(executor, "executor_id")

        _digest(
            self.evidence_policy_digest,
            "evidence_policy_digest",
        )

        _digest(
            self.approved_configuration_digest,
            "approved_configuration_digest",
        )

        if type(self.enabled) is not bool:
            raise ValueError(
                "Invalid enabled state."
            )

    @property
    def policy_digest(self):

        return _hash(
            b"VYURAX:REMEDIATION:POLICY:V1\x00",
            {
                "deployment_id": self.deployment_id,
                "policy_version": self.policy_version,
                "target": _binding_payload(self.target),
                "active_partner": _binding_payload(
                    self.active_partner
                ),
                "protected_resource_ids": sorted(
                    self.protected_resource_ids
                ),
                "executor_ids": sorted(self.executor_ids),
                "evidence_policy_digest": (
                    self.evidence_policy_digest
                ),
                "approved_configuration_digest": (
                    self.approved_configuration_digest
                ),
                "action": (
                    RemediationAction
                    .RESTORE_APPROVED_CONFIGURATION.value
                ),
                "mode": IsolationMode.SIMULATION.value,
                "enabled": self.enabled,
            },
        )


@dataclass(frozen=True, slots=True)
class RemediationPlan:

    deployment_id: str
    remediation_id: str
    recovery_id: str

    target: QuarantineResourceBinding
    active_partner: QuarantineResourceBinding

    protected_resource_ids: frozenset[str]

    executor_id: str

    lifecycle_sequence: int

    strategy_generation: int
    active_strategy_id: str
    strategy_configuration_digest: str

    policy_version: str
    policy_digest: str

    evidence_checkpoints: tuple[EvidenceCheckpoint, ...]

    original_configuration_digest: str
    approved_configuration_digest: str

    prepared_at: datetime

    action: RemediationAction
    mode: IsolationMode

    def __post_init__(self):

        for name in (
            "deployment_id",
            "remediation_id",
            "recovery_id",
            "executor_id",
            "active_strategy_id",
            "policy_version",
        ):
            _identifier(getattr(self, name), name)

        _validate_pair(
            self.target,
            self.active_partner,
            self.deployment_id,
        )

        _protected_inventory(
            self.protected_resource_ids,
            self.target,
            self.active_partner,
        )

        if (
            type(self.lifecycle_sequence) is not int
            or self.lifecycle_sequence != 3
        ):
            raise ValueError(
                "Initial evidence-preserved sequence required."
            )

        if (
            type(self.strategy_generation) is not int
            or not 1 <= self.strategy_generation
            <= (1 << 63) - 2
        ):
            raise ValueError(
                "Invalid strategy generation."
            )

        for name in (
            "strategy_configuration_digest",
            "policy_digest",
            "original_configuration_digest",
            "approved_configuration_digest",
        ):

            _digest(getattr(self, name), name)

        if (
            self.original_configuration_digest
            == self.approved_configuration_digest
        ):
            raise PermissionError(
                "Configuration restoration is unnecessary."
            )

        object.__setattr__(
            self,
            "evidence_checkpoints",
            _checkpoints(self.evidence_checkpoints),
        )

        _timestamp(self.prepared_at)

        if (
            self.action is not
            RemediationAction.RESTORE_APPROVED_CONFIGURATION
        ):
            raise PermissionError(
                "Unsupported remediation action."
            )

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Actual remediation is unsupported."
            )

    @property
    def plan_id(self):

        payload = asdict(self)

        payload["target"] = _binding_payload(
            self.target
        )

        payload["active_partner"] = _binding_payload(
            self.active_partner
        )

        payload["protected_resource_ids"] = sorted(
            self.protected_resource_ids
        )

        payload["prepared_at"] = _timestamp(
            self.prepared_at
        )

        payload["action"] = self.action.value
        payload["mode"] = self.mode.value

        return _hash(
            b"VYURAX:REMEDIATION:PLAN:V1\x00",
            payload,
        )


def build_remediation_plan(
    policy,
    evidence_policy,
    repository,
    record,
    context,
    *,
    lifecycle_sequence,
    checkpoints,
    executor_id,
    requested_resource_id,
    requested_action,
    requested_mode,
):
    """Construct a simulation plan from supplied laboratory snapshots.

    Evidence checkpoint values must be provided by a trusted caller.
    A matching checkpoint is not proof of authenticated provenance.

    This function does not authorize an operational state transition.
    """

    if type(policy) is not RemediationPolicy:
        raise ValueError(
            "Expected remediation policy."
        )

    if type(evidence_policy) is not ForensicEvidencePolicy:
        raise ValueError(
            "Expected forensic evidence policy."
        )

    if type(repository) is not LaboratoryEvidenceRepository:
        raise ValueError(
            "Expected laboratory evidence repository."
        )

    if type(record) is not RemediationRecord:
        raise ValueError(
            "Expected remediation record."
        )

    if type(context) is not TrustGenerationContext:
        raise ValueError(
            "Expected generation context."
        )

    policy = replace(policy)
    evidence_policy = replace(evidence_policy)
    record = replace(record)
    context = replace(context)

    if not policy.enabled or not evidence_policy.enabled:
        raise PermissionError(
            "Required policy disabled."
        )

    if record.state is not RemediationState.EVIDENCE_PRESERVED:
        raise PermissionError(
            "Laboratory EVIDENCE_PRESERVED snapshot required."
        )

    if (
        type(lifecycle_sequence) is not int
        or lifecycle_sequence != 3
    ):
        raise ValueError(
            "Initial evidence-preserved sequence required."
        )

    validate_remediation_generation(
        record,
        context,
    )

    require_operational_generation_capacity(
        context
    )

    _identifier(executor_id, "executor_id")
    _identifier(
        requested_resource_id,
        "requested_resource_id",
    )

    if executor_id not in policy.executor_ids:
        raise PermissionError(
            "Executor unauthorized."
        )

    if requested_resource_id != policy.target.resource_id:
        raise PermissionError(
            "Requested resource is not the authorized target."
        )

    if (
        requested_action is not
        RemediationAction.RESTORE_APPROVED_CONFIGURATION
    ):
        raise PermissionError(
            "Requested action unauthorized."
        )

    if requested_mode is not IsolationMode.SIMULATION:
        raise PermissionError(
            "Actual remediation is unsupported."
        )

    if (
        policy.policy_version != record.policy_version
        or evidence_policy.policy_version
        != record.policy_version
        or evidence_policy.deployment_id
        != policy.deployment_id
        or evidence_policy.policy_digest
        != policy.evidence_policy_digest
    ):
        raise PermissionError(
            "Evidence or remediation policy binding mismatch."
        )

    for binding, identity, generation in (
        (
            policy.target,
            record.component_id,
            record.component_generation,
        ),
        (
            policy.active_partner,
            record.active_component_id,
            record.active_component_generation,
        ),
    ):

        if (
            binding.component_id != identity
            or binding.component_generation != generation
        ):
            raise PermissionError(
                "Resource identity or generation mismatch."
            )

        for field in (
            "formation",
            "layer_id",
            "function",
        ):

            if (
                getattr(binding, field)
                != getattr(record, field)
            ):
                raise PermissionError(
                    "Resource topology mismatch."
                )

    checkpoints = _checkpoints(checkpoints)

    evidence_by_category = {}

    for checkpoint in checkpoints:

        evidence = repository.read(
            checkpoint.artifact_id,
            expected_head=checkpoint.custody_head,
        )

        if evidence is None:
            raise PermissionError(
                "Required evidence unavailable."
            )

        artifact = validate_artifact_content(
            evidence.artifact,
            evidence.content,
        )

        validate_custody_chain(
            artifact,
            evidence.custody,
            expected_head=checkpoint.custody_head,
        )

        if artifact.artifact_id != checkpoint.artifact_id:
            raise PermissionError(
                "Evidence identity mismatch."
            )

        for field in (
            "remediation_id",
            "recovery_id",
            "component_id",
            "active_component_id",
            "formation",
            "layer_id",
            "function",
            "component_generation",
            "active_component_generation",
            "strategy_generation",
            "policy_version",
        ):

            if getattr(artifact, field) != getattr(record, field):
                raise PermissionError(
                    f"Evidence operation binding mismatch: {field}."
                )

        if (
            artifact.deployment_id != policy.deployment_id
            or artifact.policy_digest
            != evidence_policy.policy_digest
            or artifact.active_strategy_id
            != context.active_strategy_id
            or artifact.strategy_configuration_digest
            != context.strategy_configuration_digest
        ):
            raise PermissionError(
                "Evidence policy or strategy binding mismatch."
            )

        if not (
            record.created_at
            <= artifact.collected_at
            <= evidence.custody[0].occurred_at
            <= record.updated_at
        ):
            raise PermissionError(
                "Evidence was not preserved before remediation."
            )

        if evidence.custody[-1].occurred_at > datetime.now(
            timezone.utc
        ):
            raise PermissionError(
                "Future custody timestamp."
            )

        if (
            artifact.category not in REQUIRED_EVIDENCE
            or artifact.category in evidence_by_category
        ):
            raise PermissionError(
                "Invalid required evidence category inventory."
            )

        evidence_by_category[artifact.category] = artifact

    if set(evidence_by_category) != REQUIRED_EVIDENCE:
        raise PermissionError(
            "Incomplete forensic evidence."
        )

    original = evidence_by_category[
        EvidenceCategory.CONFIGURATION_SNAPSHOT
    ].content_digest

    return RemediationPlan(
        deployment_id=policy.deployment_id,
        remediation_id=record.remediation_id,
        recovery_id=record.recovery_id,
        target=policy.target,
        active_partner=policy.active_partner,
        protected_resource_ids=(
            policy.protected_resource_ids
        ),
        executor_id=executor_id,
        lifecycle_sequence=lifecycle_sequence,
        strategy_generation=context.strategy_generation,
        active_strategy_id=context.active_strategy_id,
        strategy_configuration_digest=(
            context.strategy_configuration_digest
        ),
        policy_version=policy.policy_version,
        policy_digest=policy.policy_digest,
        evidence_checkpoints=checkpoints,
        original_configuration_digest=original,
        approved_configuration_digest=(
            policy.approved_configuration_digest
        ),
        prepared_at=record.updated_at,
        action=requested_action,
        mode=requested_mode,
    )


def validate_remediation_plan(
    plan,
    policy,
    evidence_policy,
    repository,
    record,
    context,
    *,
    lifecycle_sequence,
):

    if type(plan) is not RemediationPlan:
        raise ValueError(
            "Expected remediation plan."
        )

    plan = replace(plan)

    expected = build_remediation_plan(
        policy,
        evidence_policy,
        repository,
        record,
        context,
        lifecycle_sequence=lifecycle_sequence,
        checkpoints=plan.evidence_checkpoints,
        executor_id=plan.executor_id,
        requested_resource_id=plan.target.resource_id,
        requested_action=plan.action,
        requested_mode=plan.mode,
    )

    if (
        plan != expected
        or not hmac.compare_digest(
            plan.plan_id,
            expected.plan_id,
        )
    ):
        raise PermissionError(
            "Remediation plan binding mismatch."
        )

    return expected


@dataclass(frozen=True, slots=True)
class SimulatedConfigurationState:

    resource_id: str
    configuration_digest: str
    applied_plan_id: str | None = None

    def __post_init__(self):

        _identifier(
            self.resource_id,
            "resource_id",
        )

        _digest(
            self.configuration_digest,
            "configuration_digest",
        )

        if self.applied_plan_id is not None:

            _digest(
                self.applied_plan_id,
                "applied_plan_id",
            )


@dataclass(frozen=True, slots=True)
class RemediationExecutionReceipt:

    plan_id: str
    remediation_id: str
    resource_id: str
    executor_id: str

    before_digest: str
    after_digest: str

    executed_at: datetime

    mode: IsolationMode

    def __post_init__(self):

        for field in (
            "plan_id",
            "before_digest",
            "after_digest",
        ):

            _digest(getattr(self, field), field)

        for field in (
            "remediation_id",
            "resource_id",
            "executor_id",
        ):

            _identifier(getattr(self, field), field)

        if self.before_digest == self.after_digest:
            raise ValueError(
                "Receipt does not describe restoration."
            )

        _timestamp(self.executed_at)

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational receipts unsupported."
            )

    @property
    def receipt_id(self):

        payload = asdict(self)

        payload["executed_at"] = _timestamp(
            self.executed_at
        )

        payload["mode"] = self.mode.value

        return _hash(
            b"VYURAX:REMEDIATION:RECEIPT:V1\x00",
            payload,
        )


def validate_remediation_receipt(receipt, plan):

    if type(receipt) is not RemediationExecutionReceipt:
        raise ValueError(
            "Expected remediation receipt."
        )

    if type(plan) is not RemediationPlan:
        raise ValueError(
            "Expected remediation plan."
        )

    receipt = replace(receipt)
    plan = replace(plan)

    if (
        receipt.plan_id != plan.plan_id
        or receipt.remediation_id != plan.remediation_id
        or receipt.resource_id != plan.target.resource_id
        or receipt.executor_id != plan.executor_id
        or receipt.before_digest
        != plan.original_configuration_digest
        or receipt.after_digest
        != plan.approved_configuration_digest
        or receipt.mode is not plan.mode
        or receipt.executed_at < plan.prepared_at
    ):
        raise PermissionError(
            "Remediation receipt binding mismatch."
        )

    return receipt


class SimulatedRemediationAdapter:
    """Process-local configuration digest simulation.

    The adapter does not access actual configuration files or
    interact with the operating system's security controls.
    """

    __slots__ = (
        "_policy",
        "_inventory",
        "_lock",
    )

    def __init__(self, policy, states):

        if type(policy) is not RemediationPolicy:
            raise ValueError(
                "Expected remediation policy."
            )

        self._policy = replace(policy)

        if type(states) is not tuple or not states:
            raise ValueError(
                "Immutable resource inventory required."
            )

        inventory = {}

        for state in states:

            if type(state) is not SimulatedConfigurationState:
                raise ValueError(
                    "Invalid simulated resource state."
                )

            state = replace(state)

            if (
                state.resource_id in inventory
                or state.applied_plan_id is not None
            ):
                raise ValueError(
                    "Invalid initial resource inventory."
                )

            inventory[state.resource_id] = state

        required = (
            policy.protected_resource_ids
            | {policy.target.resource_id}
        )

        if not required <= inventory.keys():
            raise PermissionError(
                "Required simulated resources unavailable."
            )

        self._inventory = (inventory, {})

        self._lock = RLock()

    def snapshot(self):

        with self._lock:

            states, _ = self._inventory

            return tuple(
                replace(states[key])
                for key in sorted(states)
            )

    def get_receipt(self, plan_id):

        _digest(plan_id, "plan_id")

        with self._lock:

            _, receipts = self._inventory

            result = receipts.get(plan_id)

            return (
                None if result is None
                else replace(result)
            )

    def execute(
        self,
        plan,
        *,
        policy,
        evidence_policy,
        repository,
        record,
        context,
        lifecycle_sequence,
    ):

        with self._lock:

            if (
                type(policy) is not RemediationPolicy
                or replace(policy) != self._policy
            ):
                raise PermissionError(
                    "Adapter policy provisioning mismatch."
                )

            plan = validate_remediation_plan(
                plan,
                self._policy,
                evidence_policy,
                repository,
                record,
                context,
                lifecycle_sequence=lifecycle_sequence,
            )

            states, receipts = self._inventory

            target = plan.target.resource_id

            current = states.get(target)

            if (
                current is None
                or target in self._policy.protected_resource_ids
            ):
                raise PermissionError(
                    "Protected target violation."
                )

            previous = receipts.get(plan.plan_id)

            if previous is not None:

                validate_remediation_receipt(
                    previous,
                    plan,
                )

                if (
                    current.applied_plan_id != plan.plan_id
                    or current.configuration_digest
                    != plan.approved_configuration_digest
                ):
                    raise RuntimeError(
                        "Receipt and configuration disagree."
                    )

                return replace(previous)

            if current.applied_plan_id is not None:
                raise PermissionError(
                    "Conflicting remediation operation."
                )

            if (
                current.configuration_digest
                != plan.original_configuration_digest
            ):
                raise PermissionError(
                    "Current configuration differs from preserved evidence."
                )

            now = datetime.now(timezone.utc)

            if now < plan.prepared_at:
                raise PermissionError(
                    "Execution predates preparation."
                )

            receipt = RemediationExecutionReceipt(
                plan_id=plan.plan_id,
                remediation_id=plan.remediation_id,
                resource_id=target,
                executor_id=plan.executor_id,
                before_digest=current.configuration_digest,
                after_digest=plan.approved_configuration_digest,
                executed_at=now,
                mode=IsolationMode.SIMULATION,
            )

            validate_remediation_receipt(
                receipt,
                plan,
            )

            next_states = dict(states)

            next_states[target] = SimulatedConfigurationState(
                resource_id=target,
                configuration_digest=(
                    plan.approved_configuration_digest
                ),
                applied_plan_id=plan.plan_id,
            )

            next_receipts = dict(receipts)

            next_receipts[plan.plan_id] = receipt

            for key, value in states.items():

                if (
                    key != target
                    and next_states[key] != value
                ):
                    raise RuntimeError(
                        "Non-target resource mutation."
                    )

            # Recheck current evidence checkpoints immediately
            # before publication. The separate SQLite repository
            # and this in-memory adapter do not share a transaction.

            validate_remediation_plan(
                plan,
                self._policy,
                evidence_policy,
                repository,
                record,
                context,
                lifecycle_sequence=lifecycle_sequence,
            )

            self._inventory = (
                next_states,
                next_receipts,
            )

            return replace(receipt)


def authorize_operational_remediation(receipt):

    if type(receipt) is not RemediationExecutionReceipt:
        raise ValueError(
            "Expected remediation execution receipt."
        )

    replace(receipt)

    raise PermissionError(
        "Simulation cannot authorize operational remediation."
    )
