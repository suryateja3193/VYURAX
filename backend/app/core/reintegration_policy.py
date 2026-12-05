"""Laboratory reintegration policy and trust-state contracts.

These contracts validate supplied synthetic component snapshots,
authenticated laboratory assessments and declared approval scope.

They do not authenticate an approval decision, consume an approval,
establish durable ownership, execute reintegration, publish component
state, clear fencing or authorize operational trust restoration.

All authoritative resource mappings, identity provisioning, current
registry snapshots and assessment provenance remain external trust
dependencies.
"""

import hashlib
import json

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone

from backend.app.core.approval_authority import (
    ApprovalAuthorityRegistry,
    TrustedApprovalOperator,
)

from backend.app.core.assessment_policy import (
    LaboratoryAssessmentPolicy,
)

from backend.app.core.assessment_integration import (
    validate_complete_laboratory_assessment,
)

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
    QuarantineResourceBinding,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    require_operational_generation_capacity,
    validate_remediation_generation,
)

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
)

from backend.app.models.acrr_models import (
    ApprovalDecision,
    RemediationRecord,
    RemediationState,
)


POLICY_DOMAIN = (
    b"VYURAX:LAB:REINTEGRATION:POLICY:V1\x00"
)

PLAN_DOMAIN = (
    b"VYURAX:LAB:REINTEGRATION:PLAN:V1\x00"
)

MAX_GENERATION = (1 << 63) - 1

MAX_PLAN_SECONDS = 300


def _identifier(value, name):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
        or len(value) > 256
    ):
        raise ValueError(
            f"Invalid canonical identifier: {name}."
        )

    value.encode("utf-8")

    return value


def _digest(value, name):

    if (
        type(value) is not str
        or len(value) != 64
        or any(
            item not in "0123456789abcdef"
            for item in value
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
        raise ValueError("Exact UTC datetime required.")

    return value.isoformat(
        timespec="microseconds"
    )


def _generation(value):

    if (
        type(value) is not int
        or not 0 <= value <= MAX_GENERATION
    ):
        raise ValueError(
            "Invalid component generation."
        )

    return value


def _identities(value, name):

    if (
        type(value) is not frozenset
        or not 1 <= len(value) <= 256
    ):
        raise ValueError(
            f"Bounded immutable identity set required: {name}."
        )

    for item in value:
        _identifier(item, name)

    return value


def _canonical_hash(domain, payload):

    return hashlib.sha256(
        domain
        + json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class LaboratoryComponentSnapshot:
    """Detached immutable component metadata."""

    component_id: str
    formation: Formation
    layer_id: int
    function: str

    role: ComponentRole
    status: ComponentStatus

    standby_for: str | None

    config_verified: bool
    component_generation: int

    def __post_init__(self):

        _identifier(
            self.component_id,
            "component_id",
        )

        _identifier(
            self.function,
            "function",
        )

        if type(self.formation) is not Formation:
            raise ValueError("Invalid formation.")

        if (
            type(self.layer_id) is not int
            or not 1 <= self.layer_id <= 8
        ):
            raise ValueError("Invalid layer.")

        if type(self.role) is not ComponentRole:
            raise ValueError("Invalid component role.")

        if type(self.status) is not ComponentStatus:
            raise ValueError("Invalid component status.")

        if type(self.config_verified) is not bool:
            raise ValueError("Invalid verification flag.")

        _generation(
            self.component_generation
        )

        if self.role is ComponentRole.ACTIVE:

            if self.standby_for is not None:
                raise ValueError(
                    "Active component cannot be a standby."
                )

        else:

            _identifier(
                self.standby_for,
                "standby_for",
            )

            if self.standby_for == self.component_id:
                raise ValueError(
                    "Component cannot back up itself."
                )

    @classmethod
    def from_component(cls, component):

        if type(component) is not SecurityComponent:
            raise ValueError(
                "Expected SecurityComponent snapshot."
            )

        return cls(
            component_id=component.component_id,
            formation=component.formation,
            layer_id=component.layer_id,
            function=component.function,
            role=component.role,
            status=component.status,
            standby_for=component.standby_for,
            config_verified=component.config_verified,
            component_generation=(
                component.component_generation
            ),
        )


def _resource(value):

    if type(value) is not QuarantineResourceBinding:
        raise ValueError(
            "Expected quarantine resource binding."
        )

    value = replace(value)

    if value.mode is not IsolationMode.SIMULATION:
        raise PermissionError(
            "Operational reintegration is unsupported."
        )

    return value


@dataclass(frozen=True, slots=True)
class LaboratoryReintegrationPolicy:

    assessment_policy: LaboratoryAssessmentPolicy

    target: QuarantineResourceBinding
    active_partner: QuarantineResourceBinding

    protected_resource_ids: frozenset[str]

    permitted_operator_ids: frozenset[str]

    conflicting_principal_ids: frozenset[str]

    max_plan_age_seconds: int = 120

    enabled: bool = True

    def __post_init__(self):

        if (
            type(self.assessment_policy)
            is not LaboratoryAssessmentPolicy
        ):
            raise ValueError(
                "Expected laboratory assessment policy."
            )

        assessment = replace(
            self.assessment_policy
        )

        target = _resource(self.target)
        partner = _resource(self.active_partner)

        if target != assessment.target:
            raise PermissionError(
                "Reintegration target differs from assessment target."
            )

        if (
            target.component_id == partner.component_id
            or target.resource_id == partner.resource_id
        ):
            raise PermissionError(
                "Target and active partner must be distinct."
            )

        for name in (
            "deployment_id",
            "formation",
            "layer_id",
            "function",
        ):

            if getattr(target, name) != getattr(partner, name):
                raise PermissionError(
                    "Reintegration topology mismatch."
                )

        for name in (
            "protected_resource_ids",
            "permitted_operator_ids",
            "conflicting_principal_ids",
        ):
            _identities(
                getattr(self, name),
                name,
            )

        if (
            partner.resource_id
            not in self.protected_resource_ids
            or target.resource_id
            in self.protected_resource_ids
        ):
            raise PermissionError(
                "Invalid protected resource boundary."
            )

        if not (
            assessment.binding.conflicting_principal_ids
            <= self.conflicting_principal_ids
        ):
            raise PermissionError(
                "Assessment exclusions must be preserved."
            )

        if (
            self.permitted_operator_ids
            & self.conflicting_principal_ids
        ):
            raise PermissionError(
                "Conflicting approval operator."
            )

        if (
            type(self.max_plan_age_seconds) is not int
            or not 1 <= self.max_plan_age_seconds
            <= MAX_PLAN_SECONDS
        ):
            raise ValueError(
                "Invalid reintegration plan validity."
            )

        if type(self.enabled) is not bool:
            raise ValueError("Invalid policy enabled state.")

        object.__setattr__(
            self,
            "assessment_policy",
            assessment,
        )

        object.__setattr__(
            self,
            "target",
            target,
        )

        object.__setattr__(
            self,
            "active_partner",
            partner,
        )

    @property
    def policy_digest(self):

        return _canonical_hash(
            POLICY_DOMAIN,
            {
                "classification": "LABORATORY_ONLY",
                "assessment_policy_digest": (
                    self.assessment_policy.policy_digest
                ),
                "target": asdict(self.target),
                "active_partner": asdict(
                    self.active_partner
                ),
                "protected_resource_ids": sorted(
                    self.protected_resource_ids
                ),
                "permitted_operator_ids": sorted(
                    self.permitted_operator_ids
                ),
                "conflicting_principal_ids": sorted(
                    self.conflicting_principal_ids
                ),
                "max_plan_age_seconds": (
                    self.max_plan_age_seconds
                ),
                "enabled": self.enabled,
            },
        )


def validate_reintegration_pair(
    policy,
    record,
    context,
    *,
    target,
    active_partner,
):

    if type(policy) is not LaboratoryReintegrationPolicy:
        raise ValueError(
            "Expected reintegration policy."
        )

    if type(record) is not RemediationRecord:
        raise ValueError(
            "Expected remediation snapshot."
        )

    if type(context) is not TrustGenerationContext:
        raise ValueError(
            "Expected trust-generation context."
        )

    if (
        type(target) is not LaboratoryComponentSnapshot
        or type(active_partner)
        is not LaboratoryComponentSnapshot
    ):
        raise ValueError(
            "Immutable component snapshots required."
        )

    policy = replace(policy)
    record = replace(record)
    context = replace(context)

    target = replace(target)
    active_partner = replace(active_partner)

    if (
        not policy.enabled
        or not policy.assessment_policy.enabled
    ):
        raise PermissionError(
            "Reintegration or assessment policy disabled."
        )

    validate_remediation_generation(
        record,
        context,
    )

    require_operational_generation_capacity(
        context
    )

    if (
        target.component_id != record.component_id
        or active_partner.component_id
        != record.active_component_id
        or target.component_id == active_partner.component_id
    ):
        raise PermissionError(
            "Component identity mismatch."
        )

    for snapshot, resource, generation in (
        (
            target,
            policy.target,
            record.component_generation,
        ),
        (
            active_partner,
            policy.active_partner,
            record.active_component_generation,
        ),
    ):

        if (
            snapshot.component_id != resource.component_id
            or snapshot.formation.value != record.formation
            or snapshot.layer_id != record.layer_id
            or snapshot.function != record.function
            or snapshot.formation.value != resource.formation
            or snapshot.layer_id != resource.layer_id
            or snapshot.function != resource.function
            or snapshot.component_generation != generation
            or resource.component_generation != generation
        ):
            raise PermissionError(
                "Component topology or generation mismatch."
            )

    if (
        target.role is not ComponentRole.STANDBY
        or target.status is not ComponentStatus.FENCED
        or target.config_verified
        or target.standby_for != active_partner.component_id
    ):
        raise PermissionError(
            "Target must remain fenced and unverified standby."
        )

    if (
        active_partner.role is not ComponentRole.ACTIVE
        or active_partner.status is not ComponentStatus.HEALTHY
        or not active_partner.config_verified
        or active_partner.standby_for is not None
    ):
        raise PermissionError(
            "Active partner must remain healthy and verified."
        )

    if (
        policy.assessment_policy.binding.policy_version
        != record.policy_version
    ):
        raise PermissionError(
            "Reintegration policy version mismatch."
        )

    return target, active_partner


def validate_declared_approval_scope(
    policy,
    record,
    *,
    operator_id,
    approval_registry,
    verification_registry,
):

    if type(policy) is not LaboratoryReintegrationPolicy:
        raise ValueError(
            "Expected reintegration policy."
        )

    if type(record) is not RemediationRecord:
        raise ValueError(
            "Expected remediation record."
        )

    if type(approval_registry) is not ApprovalAuthorityRegistry:
        raise ValueError(
            "Expected approval authority registry."
        )

    if (
        type(verification_registry)
        is not VerificationAuthorityRegistry
    ):
        raise ValueError(
            "Expected verification authority registry."
        )

    _identifier(operator_id, "operator_id")

    policy = replace(policy)
    record = replace(record)

    approval_registry = replace(
        approval_registry
    )

    verification_registry = replace(
        verification_registry
    )

    if (
        not policy.enabled
        or not policy.assessment_policy.enabled
    ):
        raise PermissionError(
            "Reintegration policy disabled."
        )

    if operator_id not in policy.permitted_operator_ids:
        raise PermissionError(
            "Operator outside permitted policy scope."
        )

    operator = next(
        (
            item
            for item in approval_registry.operators
            if item.operator_id == operator_id
        ),
        None,
    )

    if operator is None or not operator.enabled:
        raise PermissionError(
            "Unprovisioned or disabled operator."
        )

    if type(operator) is not TrustedApprovalOperator:
        raise ValueError(
            "Invalid approval operator."
        )

    identities = {
        operator.operator_id,
        operator.principal_id,
    }

    verifier_identities = {
        identity
        for verifier in verification_registry.verifiers
        for identity in (
            verifier.verifier_id,
            verifier.principal_id,
        )
    }

    if identities & (
        policy.conflicting_principal_ids
        | verifier_identities
    ):
        raise PermissionError(
            "Approval identity is not independent."
        )

    if {
        record.component_id,
        record.active_component_id,
    } & operator.controlled_component_ids:
        raise PermissionError(
            "Approval operator controls a protected component."
        )

    if (
        policy.target.deployment_id
        not in operator.allowed_deployments
        or record.formation
        not in operator.allowed_formations
        or record.layer_id
        not in operator.allowed_layers
        or record.policy_version
        not in operator.allowed_policy_versions
        or ApprovalDecision.APPROVED
        not in operator.allowed_decisions
    ):
        raise PermissionError(
            "Approval operator scope mismatch."
        )

    approval_keys = {
        item.public_key
        for item in approval_registry.credentials
    }

    verification_keys = {
        item.public_key
        for item in verification_registry.credentials
    }

    approval_key_ids = {
        item.key_id
        for item in approval_registry.credentials
    }

    verification_key_ids = {
        item.key_id
        for item in verification_registry.credentials
    }

    if (
        approval_keys & verification_keys
        or approval_key_ids & verification_key_ids
    ):
        raise PermissionError(
            "Approval and verification credentials overlap."
        )

    return replace(operator)


@dataclass(frozen=True, slots=True)
class LaboratoryReintegrationPlan:
    """A proposed transition, not permission to execute it."""

    policy_digest: str

    assessment_id: str
    assessment_result_ids: tuple[str, ...]

    remediation_id: str
    recovery_id: str

    target_resource_id: str
    active_resource_id: str

    target: LaboratoryComponentSnapshot
    active_partner: LaboratoryComponentSnapshot

    operator_id: str
    operator_principal_id: str

    strategy_generation: int
    active_strategy_id: str
    strategy_configuration_digest: str

    policy_version: str
    configuration_digest: str

    proposed_target_generation: int

    prepared_at: datetime
    expires_at: datetime

    mode: IsolationMode = IsolationMode.SIMULATION

    def __post_init__(self):

        for name in (
            "policy_digest",
            "assessment_id",
            "strategy_configuration_digest",
            "configuration_digest",
        ):
            _digest(getattr(self, name), name)

        for name in (
            "remediation_id",
            "recovery_id",
            "target_resource_id",
            "active_resource_id",
            "operator_id",
            "operator_principal_id",
            "active_strategy_id",
            "policy_version",
        ):
            _identifier(getattr(self, name), name)

        if self.target_resource_id == self.active_resource_id:
            raise PermissionError(
                "Resource identities must differ."
            )

        if (
            type(self.assessment_result_ids) is not tuple
            or len(self.assessment_result_ids) != 6
        ):
            raise ValueError(
                "Exactly six immutable result identities required."
            )

        for identity in self.assessment_result_ids:
            _digest(identity, "assessment_result_id")

        if len(set(self.assessment_result_ids)) != 6:
            raise ValueError(
                "Duplicate assessment result identity."
            )

        object.__setattr__(
            self,
            "assessment_result_ids",
            tuple(sorted(self.assessment_result_ids)),
        )

        for name in ("target", "active_partner"):

            value = getattr(self, name)

            if type(value) is not LaboratoryComponentSnapshot:
                raise ValueError(
                    "Invalid component snapshot."
                )

            object.__setattr__(
                self,
                name,
                replace(value),
            )

        if (
            self.target.component_id
            == self.active_partner.component_id
            or self.target.formation
            is not self.active_partner.formation
            or self.target.layer_id
            != self.active_partner.layer_id
            or self.target.function
            != self.active_partner.function
        ):
            raise PermissionError(
                "Invalid reintegration pair."
            )

        if (
            self.target.role is not ComponentRole.STANDBY
            or self.target.status is not ComponentStatus.FENCED
            or self.target.config_verified
            or self.target.standby_for
            != self.active_partner.component_id
            or self.active_partner.role
            is not ComponentRole.ACTIVE
            or self.active_partner.status
            is not ComponentStatus.HEALTHY
            or not self.active_partner.config_verified
        ):
            raise PermissionError(
                "Invalid proposed reintegration baseline."
            )

        _generation(self.strategy_generation)

        if self.strategy_generation == 0:
            raise ValueError(
                "Established strategy generation required."
            )

        _generation(
            self.proposed_target_generation
        )

        if (
            self.proposed_target_generation
            != self.target.component_generation + 1
        ):
            raise PermissionError(
                "Proposed target generation must increment once."
            )

        _timestamp(self.prepared_at)
        _timestamp(self.expires_at)

        if not (
            timedelta(0)
            < self.expires_at - self.prepared_at
            <= timedelta(seconds=MAX_PLAN_SECONDS)
        ):
            raise ValueError(
                "Invalid proposed reintegration interval."
            )

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational reintegration is unsupported."
            )

    @property
    def plan_id(self):

        payload = asdict(self)

        payload["prepared_at"] = _timestamp(
            self.prepared_at
        )

        payload["expires_at"] = _timestamp(
            self.expires_at
        )

        payload["classification"] = "LABORATORY_ONLY"

        return _canonical_hash(
            PLAN_DOMAIN,
            payload,
        )


def build_laboratory_reintegration_plan(
    policy,
    record,
    context,
    *,
    target,
    active_partner,
    assessment,
    submissions,
    remediation_plan,
    remediation_observation,
    verification_registry,
    approval_registry,
    operator_id,
    lifecycle_sequence,
    assessment_time,
):
    """Validate laboratory prerequisites and propose a plan.

    The initial VERIFYING interval is used to bind the existing
    assessment without creating an operational approval interval.

    Approval scope validation does not authenticate a decision.
    No approval has been issued or consumed by this function.
    """

    _timestamp(assessment_time)

    target, active_partner = validate_reintegration_pair(
        policy,
        record,
        context,
        target=target,
        active_partner=active_partner,
    )

    if record.state is not RemediationState.VERIFYING:
        raise PermissionError(
            "Initial laboratory VERIFYING snapshot required."
        )

    if (
        type(lifecycle_sequence) is not int
        or lifecycle_sequence != 5
    ):
        raise ValueError(
            "Initial verification sequence required."
        )

    policy = replace(policy)

    if (
        remediation_plan.target != policy.target
        or remediation_plan.active_partner
        != policy.active_partner
        or remediation_plan.protected_resource_ids
        != policy.protected_resource_ids
    ):
        raise PermissionError(
            "Remediation and reintegration resource boundaries differ."
        )

    run = validate_complete_laboratory_assessment(
        submissions,
        assessment,
        registry=verification_registry,
        policy=policy.assessment_policy,
        record=record,
        context=context,
        remediation_plan=remediation_plan,
        remediation_observation=remediation_observation,
        lifecycle_sequence=lifecycle_sequence,
        assessment_time=assessment_time,
    )

    operator = validate_declared_approval_scope(
        policy,
        record,
        operator_id=operator_id,
        approval_registry=approval_registry,
        verification_registry=verification_registry,
    )

    participating_keys = {
        item.attestation.key_id
        for item in submissions
    }

    verifier_expirations = tuple(
        item.expires_at
        for item in verification_registry.credentials
        if item.key_id in participating_keys
    )

    operator_credentials = tuple(
        item
        for item in approval_registry.credentials
        if item.operator_id == operator.operator_id
        and item.valid_from <= assessment_time < item.expires_at
        and (
            item.revoked_at is None
            or assessment_time < item.revoked_at
        )
    )

    if not operator_credentials:
        raise PermissionError(
            "No currently valid approval credential."
        )

    expires_at = min(
        run.expires_at,
        *verifier_expirations,
        max(
            item.expires_at
            for item in operator_credentials
        ),
        assessment_time + timedelta(
            seconds=policy.max_plan_age_seconds
        ),
    )

    if assessment_time >= expires_at:
        raise PermissionError(
            "Reintegration prerequisites expired."
        )

    return LaboratoryReintegrationPlan(
        policy_digest=policy.policy_digest,
        assessment_id=run.assessment_id,
        assessment_result_ids=run.result_ids,
        remediation_id=record.remediation_id,
        recovery_id=record.recovery_id,
        target_resource_id=policy.target.resource_id,
        active_resource_id=policy.active_partner.resource_id,
        target=target,
        active_partner=active_partner,
        operator_id=operator.operator_id,
        operator_principal_id=operator.principal_id,
        strategy_generation=context.strategy_generation,
        active_strategy_id=context.active_strategy_id,
        strategy_configuration_digest=(
            context.strategy_configuration_digest
        ),
        policy_version=record.policy_version,
        configuration_digest=(
            policy.assessment_policy.binding.configuration_digest
        ),
        proposed_target_generation=(
            target.component_generation + 1
        ),
        prepared_at=assessment_time,
        expires_at=expires_at,
    )


def validate_laboratory_reintegration_plan(
    plan,
    policy,
    record,
    context,
    **arguments,
):
    """Recompute the original plan and recheck current prerequisites."""

    if type(plan) is not LaboratoryReintegrationPlan:
        raise ValueError(
            "Expected laboratory reintegration plan."
        )

    plan = replace(plan)

    current_time = arguments["assessment_time"]

    _timestamp(current_time)

    if not (
        plan.prepared_at
        <= current_time
        < plan.expires_at
    ):
        raise PermissionError(
            "Reintegration plan is not current."
        )

    current = build_laboratory_reintegration_plan(
        policy,
        record,
        context,
        **arguments,
    )

    historical = build_laboratory_reintegration_plan(
        policy,
        record,
        context,
        **dict(
            arguments,
            assessment_time=plan.prepared_at,
        ),
    )

    if (
        historical != plan
        or current.assessment_result_ids
        != plan.assessment_result_ids
        or current.expires_at < plan.expires_at
    ):
        raise PermissionError(
            "Reintegration plan substitution or validity change."
        )

    return historical


def authorize_operational_reintegration(plan):
    """Laboratory plans never authorize real trust restoration."""

    if type(plan) is not LaboratoryReintegrationPlan:
        raise ValueError(
            "Expected laboratory reintegration plan."
        )

    replace(plan)

    raise PermissionError(
        "Laboratory plan cannot authorize operational reintegration."
    )
