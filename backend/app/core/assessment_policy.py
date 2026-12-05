"""Independent laboratory assessment policy contracts for VYURAX.

These contracts describe synthetic assessment requirements.
They do not perform assessments, inspect real credentials, authenticate
assessment actors, establish operational remediation, authorize
operational verification, or restore component trust.

Existing operational verification evidence and laboratory assessment
identities remain separate. Policy provisioning and authoritative
principal mappings remain trusted external responsibilities.
"""

import hashlib
import json

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone

from backend.app.core.quarantine_policy import (
    IsolationMode,
    IsolationRestriction,
    REQUIRED_RESTRICTIONS,
    QuarantineResourceBinding,
)

from backend.app.core.remediation_execution import (
    RemediationPlan,
)

from backend.app.core.remediation_integration import (
    SimulatedRemediationObservation,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.core.verification_authority import (
    TrustedVerifier,
)

from backend.app.core.verification_binding import (
    VerificationPolicyBinding,
    derive_verification_run_id,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
    VerificationType,
)


ASSESSMENT_DOMAIN = b"VYURAX:LAB:ASSESSMENT:V1\x00"
POLICY_DOMAIN = b"VYURAX:LAB:ASSESSMENT:POLICY:V1\x00"
AUTHORIZATION_DOMAIN = b"VYURAX:LAB:ASSESSMENT:SCOPE:V1\x00"

REQUIRED_CATEGORIES = frozenset(VerificationType)

MAX_REFERENCE_ITEMS = 256
MAX_IDENTIFIER_LENGTH = 256
MAX_ASSESSMENT_SECONDS = 900


def _identifier(value, name):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
        or len(value) > MAX_IDENTIFIER_LENGTH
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
            "Exact UTC datetime required."
        )

    return value.isoformat(
        timespec="microseconds"
    )


def _integer(value, name, minimum, maximum):

    if (
        type(value) is not int
        or not minimum <= value <= maximum
    ):
        raise ValueError(
            f"Invalid integer: {name}."
        )

    return value


def _identity_set(values, name):

    if (
        type(values) is not frozenset
        or not 1 <= len(values) <= MAX_REFERENCE_ITEMS
    ):
        raise ValueError(
            f"Bounded immutable identity set required: {name}."
        )

    for value in values:
        _identifier(value, name)

    return values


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


@dataclass(frozen=True, slots=True)
class SoftwareReference:
    """Approved identity and content digest of a synthetic artifact."""

    software_id: str
    content_digest: str

    def __post_init__(self):

        _identifier(
            self.software_id,
            "software_id",
        )

        _digest(
            self.content_digest,
            "software content_digest",
        )


def _software_inventory(values):

    if (
        type(values) is not tuple
        or not 1 <= len(values) <= MAX_REFERENCE_ITEMS
    ):
        raise ValueError(
            "Bounded immutable software inventory required."
        )

    result = {}

    for item in values:

        if type(item) is not SoftwareReference:
            raise ValueError(
                "Invalid software reference."
            )

        item = replace(item)

        if item.software_id in result:
            raise ValueError(
                "Duplicate software reference."
            )

        result[item.software_id] = item

    return tuple(
        result[key]
        for key in sorted(result)
    )


@dataclass(frozen=True, slots=True)
class LaboratoryAssessmentPolicy:
    """Immutable assessment criteria scoped to one simulated target."""

    binding: VerificationPolicyBinding

    target: QuarantineResourceBinding

    software_references: tuple[SoftwareReference, ...]

    required_credential_ids: frozenset[str]

    required_health_checks: frozenset[str]

    required_security_checks: frozenset[str]

    remediation_actor_ids: frozenset[str]

    required_categories: frozenset[VerificationType] = (
        REQUIRED_CATEGORIES
    )

    required_isolation: frozenset[IsolationRestriction] = (
        REQUIRED_RESTRICTIONS
    )

    max_assessment_age_seconds: int = 300

    enabled: bool = True

    def __post_init__(self):

        if type(self.binding) is not VerificationPolicyBinding:
            raise ValueError(
                "Expected existing verification policy binding."
            )

        binding = replace(self.binding)

        if type(self.target) is not QuarantineResourceBinding:
            raise ValueError(
                "Expected quarantine resource binding."
            )

        target = replace(self.target)

        if target.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational assessment is unsupported."
            )

        if (
            target.deployment_id != binding.deployment_id
            or target.component_id != binding.component_id
        ):
            raise PermissionError(
                "Assessment target and policy scope mismatch."
            )

        object.__setattr__(self, "binding", binding)
        object.__setattr__(self, "target", target)

        object.__setattr__(
            self,
            "software_references",
            _software_inventory(
                self.software_references
            ),
        )

        for field in (
            "required_credential_ids",
            "required_health_checks",
            "required_security_checks",
            "remediation_actor_ids",
        ):
            _identity_set(
                getattr(self, field),
                field,
            )

        if not self.remediation_actor_ids <= (
            binding.conflicting_principal_ids
        ):
            raise PermissionError(
                "Remediation actors must be excluded by policy."
            )

        if (
            type(self.required_categories) is not frozenset
            or any(
                type(item) is not VerificationType
                for item in self.required_categories
            )
            or self.required_categories != REQUIRED_CATEGORIES
        ):
            raise ValueError(
                "All six verification categories are required."
            )

        if (
            type(self.required_isolation) is not frozenset
            or any(
                type(item) is not IsolationRestriction
                for item in self.required_isolation
            )
            or self.required_isolation != REQUIRED_RESTRICTIONS
        ):
            raise ValueError(
                "All required isolation restrictions must remain."
            )

        _integer(
            self.max_assessment_age_seconds,
            "max_assessment_age_seconds",
            1,
            MAX_ASSESSMENT_SECONDS,
        )

        if type(self.enabled) is not bool:
            raise ValueError(
                "Invalid policy enabled state."
            )

    @property
    def policy_digest(self):

        return _hash(
            POLICY_DOMAIN,
            {
                "deployment_id": self.binding.deployment_id,
                "policy_version": self.binding.policy_version,
                "component_id": self.binding.component_id,
                "configuration_digest": (
                    self.binding.configuration_digest
                ),
                "conflicting_principal_ids": sorted(
                    self.binding.conflicting_principal_ids
                ),
                "target": {
                    "deployment_id": self.target.deployment_id,
                    "component_id": self.target.component_id,
                    "resource_id": self.target.resource_id,
                    "formation": self.target.formation,
                    "layer_id": self.target.layer_id,
                    "function": self.target.function,
                    "generation": self.target.component_generation,
                    "mode": self.target.mode.value,
                },
                "software_references": [
                    {
                        "software_id": item.software_id,
                        "content_digest": item.content_digest,
                    }
                    for item in self.software_references
                ],
                "required_credential_ids": sorted(
                    self.required_credential_ids
                ),
                "required_health_checks": sorted(
                    self.required_health_checks
                ),
                "required_security_checks": sorted(
                    self.required_security_checks
                ),
                "remediation_actor_ids": sorted(
                    self.remediation_actor_ids
                ),
                "required_categories": sorted(
                    item.value
                    for item in self.required_categories
                ),
                "required_isolation": sorted(
                    item.value
                    for item in self.required_isolation
                ),
                "max_assessment_age_seconds": (
                    self.max_assessment_age_seconds
                ),
                "enabled": self.enabled,
                "classification": "LABORATORY_ONLY",
            },
        )


@dataclass(frozen=True, slots=True)
class LaboratoryAssessmentContext:
    """A non-operational assessment interval identity."""

    policy_digest: str

    remediation_id: str
    recovery_id: str

    component_id: str
    active_component_id: str
    resource_id: str

    component_generation: int
    active_component_generation: int
    strategy_generation: int

    active_strategy_id: str
    strategy_configuration_digest: str

    configuration_digest: str
    policy_version: str

    remediation_plan_id: str
    remediation_observation_id: str

    lifecycle_sequence: int

    prepared_at: datetime
    expires_at: datetime

    mode: IsolationMode = IsolationMode.SIMULATION

    def __post_init__(self):

        for name in (
            "policy_digest",
            "strategy_configuration_digest",
            "configuration_digest",
            "remediation_plan_id",
            "remediation_observation_id",
        ):
            _digest(
                getattr(self, name),
                name,
            )

        for name in (
            "remediation_id",
            "recovery_id",
            "component_id",
            "active_component_id",
            "resource_id",
            "active_strategy_id",
            "policy_version",
        ):
            _identifier(
                getattr(self, name),
                name,
            )

        if self.component_id == self.active_component_id:
            raise ValueError(
                "Target and active partner must differ."
            )

        for name in (
            "component_generation",
            "active_component_generation",
            "strategy_generation",
        ):
            _integer(
                getattr(self, name),
                name,
                1 if name == "strategy_generation" else 0,
                (1 << 63) - 2,
            )

        _integer(
            self.lifecycle_sequence,
            "lifecycle_sequence",
            5,
            5,
        )

        _timestamp(self.prepared_at)
        _timestamp(self.expires_at)

        validity = (
            self.expires_at - self.prepared_at
        ).total_seconds()

        if not 0 < validity <= MAX_ASSESSMENT_SECONDS:
            raise ValueError(
                "Invalid assessment validity interval."
            )

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational assessment is unsupported."
            )

    @property
    def assessment_id(self):

        return _hash(
            ASSESSMENT_DOMAIN,
            {
                "policy_digest": self.policy_digest,
                "remediation_id": self.remediation_id,
                "recovery_id": self.recovery_id,
                "component_id": self.component_id,
                "active_component_id": (
                    self.active_component_id
                ),
                "resource_id": self.resource_id,
                "component_generation": (
                    self.component_generation
                ),
                "active_component_generation": (
                    self.active_component_generation
                ),
                "strategy_generation": (
                    self.strategy_generation
                ),
                "active_strategy_id": (
                    self.active_strategy_id
                ),
                "strategy_configuration_digest": (
                    self.strategy_configuration_digest
                ),
                "configuration_digest": (
                    self.configuration_digest
                ),
                "policy_version": self.policy_version,
                "remediation_plan_id": (
                    self.remediation_plan_id
                ),
                "remediation_observation_id": (
                    self.remediation_observation_id
                ),
                "lifecycle_sequence": (
                    self.lifecycle_sequence
                ),
                "prepared_at": _timestamp(
                    self.prepared_at
                ),
                "expires_at": _timestamp(
                    self.expires_at
                ),
                "classification": "LABORATORY_ONLY",
            },
        )


def build_assessment_context(
    policy,
    record,
    context,
    remediation_plan,
    observation,
    *,
    lifecycle_sequence,
    assessment_time,
):
    """Bind a synthetic assessment to supplied laboratory snapshots.

    The initial VERIFYING interval is a fixture prerequisite only.
    The observation must be independently validated by the caller.

    This function neither reads durable state nor authenticates the
    supplied observation. It never grants operational verification.
    """

    expected_types = (
        (policy, LaboratoryAssessmentPolicy),
        (record, RemediationRecord),
        (context, TrustGenerationContext),
        (remediation_plan, RemediationPlan),
        (observation, SimulatedRemediationObservation),
    )

    for value, expected in expected_types:

        if type(value) is not expected:
            raise ValueError(
                f"Expected {expected.__name__}."
            )

    policy = replace(policy)
    record = replace(record)
    context = replace(context)
    remediation_plan = replace(remediation_plan)
    observation = replace(observation)

    _timestamp(assessment_time)

    if not policy.enabled:
        raise PermissionError(
            "Assessment policy disabled."
        )

    if record.state is not RemediationState.VERIFYING:
        raise PermissionError(
            "Laboratory VERIFYING snapshot required."
        )

    _integer(
        lifecycle_sequence,
        "lifecycle_sequence",
        5,
        5,
    )

    validate_remediation_generation(
        record,
        context,
    )

    require_operational_generation_capacity(
        context
    )

    # Reuse existing policy scope and generation contracts.
    # The operational run identifier is not returned, signed,
    # persisted, or treated as laboratory authorization.

    derive_verification_run_id(
        policy.binding,
        record,
        context,
        lifecycle_sequence=lifecycle_sequence,
    )

    if (
        policy.target != remediation_plan.target
        or policy.target.component_id != record.component_id
        or policy.target.component_generation
        != record.component_generation
        or policy.target.formation != record.formation
        or policy.target.layer_id != record.layer_id
        or policy.target.function != record.function
    ):
        raise PermissionError(
            "Assessment target binding mismatch."
        )

    if (
        remediation_plan.remediation_id != record.remediation_id
        or remediation_plan.recovery_id != record.recovery_id
        or remediation_plan.active_partner.component_id
        != record.active_component_id
        or remediation_plan.active_partner.component_generation
        != record.active_component_generation
        or remediation_plan.strategy_generation
        != record.strategy_generation
        or remediation_plan.active_strategy_id
        != context.active_strategy_id
        or remediation_plan.strategy_configuration_digest
        != context.strategy_configuration_digest
        or remediation_plan.policy_version != record.policy_version
    ):
        raise PermissionError(
            "Remediation plan and assessment context mismatch."
        )

    if (
        observation.plan_id != remediation_plan.plan_id
        or observation.remediation_id != record.remediation_id
        or observation.resource_id != policy.target.resource_id
        or observation.executor_id != remediation_plan.executor_id
        or observation.before_digest
        != remediation_plan.original_configuration_digest
        or observation.after_digest
        != remediation_plan.approved_configuration_digest
        or observation.after_digest
        != policy.binding.configuration_digest
    ):
        raise PermissionError(
            "Remediation observation binding mismatch."
        )

    if not {
        observation.executor_id,
        observation.observer_id,
    } <= policy.remediation_actor_ids:
        raise PermissionError(
            "Known remediation actors must be excluded."
        )

    if not (
        record.created_at
        <= remediation_plan.prepared_at
        <= observation.observed_at
        <= record.updated_at
        <= assessment_time
    ):
        raise PermissionError(
            "Assessment prerequisite chronology mismatch."
        )

    expires_at = (
        record.updated_at
        + timedelta(
            seconds=policy.max_assessment_age_seconds
        )
    )

    if (
        assessment_time >= expires_at
        or assessment_time - observation.observed_at
        > timedelta(
            seconds=policy.max_assessment_age_seconds
        )
    ):
        raise PermissionError(
            "Assessment prerequisite expired."
        )

    return LaboratoryAssessmentContext(
        policy_digest=policy.policy_digest,
        remediation_id=record.remediation_id,
        recovery_id=record.recovery_id,
        component_id=record.component_id,
        active_component_id=record.active_component_id,
        resource_id=policy.target.resource_id,
        component_generation=record.component_generation,
        active_component_generation=(
            record.active_component_generation
        ),
        strategy_generation=record.strategy_generation,
        active_strategy_id=context.active_strategy_id,
        strategy_configuration_digest=(
            context.strategy_configuration_digest
        ),
        configuration_digest=(
            policy.binding.configuration_digest
        ),
        policy_version=record.policy_version,
        remediation_plan_id=remediation_plan.plan_id,
        remediation_observation_id=(
            observation.observation_id
        ),
        lifecycle_sequence=lifecycle_sequence,
        prepared_at=record.updated_at,
        expires_at=expires_at,
    )


def validate_assessment_context(
    assessment,
    policy,
    record,
    context,
    remediation_plan,
    observation,
    *,
    lifecycle_sequence,
    assessment_time,
):

    if type(assessment) is not LaboratoryAssessmentContext:
        raise ValueError(
            "Expected laboratory assessment context."
        )

    assessment = replace(assessment)

    expected = build_assessment_context(
        policy,
        record,
        context,
        remediation_plan,
        observation,
        lifecycle_sequence=lifecycle_sequence,
        assessment_time=assessment_time,
    )

    if assessment != expected:
        raise PermissionError(
            "Assessment context binding mismatch."
        )

    return expected


@dataclass(frozen=True, slots=True)
class LaboratoryAssessmentScope:
    """Structural assessment scope, not authenticated authority."""

    assessment_id: str
    policy_digest: str

    verifier_id: str
    principal_id: str

    category: VerificationType

    authorized_at: datetime
    expires_at: datetime

    def __post_init__(self):

        _digest(
            self.assessment_id,
            "assessment_id",
        )

        _digest(
            self.policy_digest,
            "policy_digest",
        )

        _identifier(
            self.verifier_id,
            "verifier_id",
        )

        _identifier(
            self.principal_id,
            "principal_id",
        )

        if type(self.category) is not VerificationType:
            raise ValueError(
                "Invalid assessment category."
            )

        _timestamp(self.authorized_at)
        _timestamp(self.expires_at)

        if not (
            timedelta(0)
            < self.expires_at - self.authorized_at
            <= timedelta(seconds=MAX_ASSESSMENT_SECONDS)
        ):
            raise ValueError(
                "Invalid assessment scope validity."
            )

    @property
    def scope_id(self):

        return _hash(
            AUTHORIZATION_DOMAIN,
            {
                "assessment_id": self.assessment_id,
                "policy_digest": self.policy_digest,
                "verifier_id": self.verifier_id,
                "principal_id": self.principal_id,
                "category": self.category.value,
                "authorized_at": _timestamp(
                    self.authorized_at
                ),
                "expires_at": _timestamp(
                    self.expires_at
                ),
                "classification": "LABORATORY_ONLY",
            },
        )


def authorize_laboratory_assessment_scope(
    assessment,
    policy,
    verifier,
    *,
    category,
    assessment_time,
):
    """Check declared verifier scope against provisioned policy.

    This structural check does not authenticate a verifier or prove
    that the supplied verifier belongs to a current authority registry.
    Existing credential and attestation checks remain mandatory in
    subsequent authenticated integration.
    """

    if type(assessment) is not LaboratoryAssessmentContext:
        raise ValueError(
            "Expected laboratory assessment context."
        )

    if type(policy) is not LaboratoryAssessmentPolicy:
        raise ValueError(
            "Expected laboratory assessment policy."
        )

    if type(verifier) is not TrustedVerifier:
        raise ValueError(
            "Expected existing trusted verifier model."
        )

    assessment = replace(assessment)
    policy = replace(policy)
    verifier = replace(verifier)

    _timestamp(assessment_time)

    if not policy.enabled or not verifier.enabled:
        raise PermissionError(
            "Assessment policy or verifier disabled."
        )

    if (
        assessment.policy_digest != policy.policy_digest
        or assessment.component_id != policy.target.component_id
        or assessment.resource_id != policy.target.resource_id
        or assessment.component_generation
        != policy.target.component_generation
        or assessment.policy_version
        != policy.binding.policy_version
        or assessment.configuration_digest
        != policy.binding.configuration_digest
    ):
        raise PermissionError(
            "Assessment scope and policy mismatch."
        )

    if not (
        assessment.prepared_at
        <= assessment_time
        < assessment.expires_at
    ):
        raise PermissionError(
            "Assessment context not current."
        )

    if (
        type(category) is not VerificationType
        or category not in policy.required_categories
        or category not in verifier.allowed_categories
    ):
        raise PermissionError(
            "Verification category unauthorized."
        )

    if (
        verifier.verifier_id
        in policy.binding.conflicting_principal_ids
        or verifier.principal_id
        in policy.binding.conflicting_principal_ids
    ):
        raise PermissionError(
            "Conflicting verifier identity."
        )

    if {
        assessment.component_id,
        assessment.active_component_id,
    } & verifier.controlled_component_ids:
        raise PermissionError(
            "Verifier controls a protected component."
        )

    if (
        policy.target.formation
        not in verifier.allowed_formations
        or policy.target.layer_id
        not in verifier.allowed_layers
    ):
        raise PermissionError(
            "Verifier topology scope mismatch."
        )

    return LaboratoryAssessmentScope(
        assessment_id=assessment.assessment_id,
        policy_digest=policy.policy_digest,
        verifier_id=verifier.verifier_id,
        principal_id=verifier.principal_id,
        category=category,
        authorized_at=assessment_time,
        expires_at=assessment.expires_at,
    )


def authorize_operational_assessment(value):
    """Laboratory contracts cannot grant operational authorization."""

    if type(value) not in (
        LaboratoryAssessmentContext,
        LaboratoryAssessmentScope,
    ):
        raise ValueError(
            "Expected laboratory assessment contract."
        )

    replace(value)

    raise PermissionError(
        "Laboratory assessment cannot authorize operational verification."
    )
