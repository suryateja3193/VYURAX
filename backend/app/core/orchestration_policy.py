"""Immutable laboratory ACRR orchestration contracts.

This module selects proposed laboratory actions. It does not
authenticate callers, acquire durable ownership, execute actions,
persist lifecycle transitions or authorize operational trust.

An intent is not an execution receipt or an authorization token.
Restart decisions deliberately fail closed when prior execution
may have occurred.

Current policy provisioning, durable record provenance, caller
authentication and trusted time remain external responsibilities.
"""

import hashlib
import json

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from types import MappingProxyType

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.core.quarantine_policy import IsolationMode

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)


POLICY_DOMAIN = b"VYURAX:LAB:ORCHESTRATION:POLICY:V1\x00"
REQUEST_DOMAIN = b"VYURAX:LAB:ORCHESTRATION:REQUEST:V1\x00"
INTENT_DOMAIN = b"VYURAX:LAB:ORCHESTRATION:INTENT:V1\x00"
CONTEXT_DOMAIN = b"VYURAX:LAB:ORCHESTRATION:CONTEXT:V1\x00"

MAX_SEQUENCE = (1 << 63) - 1
MAX_REQUEST_SECONDS = 300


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


def _sequence(value):

    if (
        type(value) is not int
        or not 1 <= value <= MAX_SEQUENCE
    ):
        raise ValueError(
            "Invalid lifecycle sequence."
        )

    return value


def _hash(domain, payload):

    return hashlib.sha256(
        domain + json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


class OrchestrationAction(str, Enum):

    ASSESS_QUARANTINE = "ASSESS_QUARANTINE"

    ASSESS_EVIDENCE_PRESERVATION = (
        "ASSESS_EVIDENCE_PRESERVATION"
    )

    ASSESS_REMEDIATION = "ASSESS_REMEDIATION"

    VALIDATE_REMEDIATION_RESULT = (
        "VALIDATE_REMEDIATION_RESULT"
    )

    ASSESS_INDEPENDENT_VERIFICATION = (
        "ASSESS_INDEPENDENT_VERIFICATION"
    )

    ASSESS_INDEPENDENT_APPROVAL = (
        "ASSESS_INDEPENDENT_APPROVAL"
    )

    VALIDATE_REINTEGRATION_RESULT = (
        "VALIDATE_REINTEGRATION_RESULT"
    )


class RestartDisposition(str, Enum):

    VALIDATE_CURRENT_CONTEXT = (
        "VALIDATE_CURRENT_CONTEXT"
    )

    REQUIRE_RECONCILIATION = (
        "REQUIRE_RECONCILIATION"
    )

    NO_EXECUTION = "NO_EXECUTION"


class PriorExecutionKnowledge(str, Enum):
    """Declared knowledge, not independently proven execution history."""

    UNKNOWN = "UNKNOWN"

    NO_EXECUTION_ESTABLISHED = (
        "NO_EXECUTION_ESTABLISHED"
    )

    EXECUTION_MAY_HAVE_OCCURRED = (
        "EXECUTION_MAY_HAVE_OCCURRED"
    )

    RECEIPT_AVAILABLE = "RECEIPT_AVAILABLE"


ACTION_BY_STATE = MappingProxyType({
    RemediationState.PREPARED:
        OrchestrationAction.ASSESS_QUARANTINE,

    RemediationState.QUARANTINED:
        OrchestrationAction.ASSESS_EVIDENCE_PRESERVATION,

    RemediationState.EVIDENCE_PRESERVED:
        OrchestrationAction.ASSESS_REMEDIATION,

    RemediationState.REMEDIATING:
        OrchestrationAction.VALIDATE_REMEDIATION_RESULT,

    RemediationState.VERIFYING:
        OrchestrationAction.ASSESS_INDEPENDENT_VERIFICATION,

    RemediationState.AWAITING_APPROVAL:
        OrchestrationAction.ASSESS_INDEPENDENT_APPROVAL,

    RemediationState.REINTEGRATING:
        OrchestrationAction.VALIDATE_REINTEGRATION_RESULT,
})


TERMINAL_STATES = frozenset({
    RemediationState.COMPLETED,
    RemediationState.FAILED,
})


def select_orchestration_action(state):

    if type(state) is not RemediationState:
        raise ValueError(
            "Expected exact remediation state."
        )

    action = ACTION_BY_STATE.get(state)

    if action is None:
        raise PermissionError(
            "State does not permit an orchestration action."
        )

    return action


@dataclass(frozen=True, slots=True)
class LaboratoryOrchestrationPolicy:

    deployment_id: str

    policy_version: str

    permitted_actor_ids: frozenset[str]

    permitted_formations: frozenset[str]

    permitted_layers: frozenset[int]

    permitted_actions: frozenset[OrchestrationAction]

    max_request_age_seconds: int = 120

    enabled: bool = True

    mode: IsolationMode = IsolationMode.SIMULATION

    def __post_init__(self):

        _identifier(
            self.deployment_id,
            "deployment_id",
        )

        _identifier(
            self.policy_version,
            "policy_version",
        )

        actors = self.permitted_actor_ids

        if (
            type(actors) is not frozenset
            or not 1 <= len(actors) <= 256
        ):
            raise ValueError(
                "Bounded immutable actor set required."
            )

        for actor in actors:

            _identifier(actor, "actor_id")

        formations = self.permitted_formations

        if (
            type(formations) is not frozenset
            or not formations
            or any(
                type(item) is not str
                or item not in ("primary", "secondary")
                for item in formations
            )
        ):
            raise ValueError(
                "Invalid permitted formations."
            )

        layers = self.permitted_layers

        if (
            type(layers) is not frozenset
            or not layers
            or any(
                type(item) is not int
                or not 1 <= item <= 8
                for item in layers
            )
        ):
            raise ValueError(
                "Invalid permitted layers."
            )

        actions = self.permitted_actions

        if (
            type(actions) is not frozenset
            or not actions
            or any(
                type(item) is not OrchestrationAction
                for item in actions
            )
        ):
            raise ValueError(
                "Invalid permitted actions."
            )

        if (
            type(self.max_request_age_seconds) is not int
            or not 1 <= self.max_request_age_seconds
            <= MAX_REQUEST_SECONDS
        ):
            raise ValueError(
                "Invalid request validity."
            )

        if type(self.enabled) is not bool:
            raise ValueError(
                "Invalid policy enabled flag."
            )

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational orchestration is unsupported."
            )

    @property
    def policy_digest(self):

        return _hash(
            POLICY_DOMAIN,
            {
                "classification": "LABORATORY_ONLY",
                "deployment_id": self.deployment_id,
                "policy_version": self.policy_version,
                "actors": sorted(
                    self.permitted_actor_ids
                ),
                "formations": sorted(
                    self.permitted_formations
                ),
                "layers": sorted(
                    self.permitted_layers
                ),
                "actions": sorted(
                    item.value
                    for item in self.permitted_actions
                ),
                "max_request_age_seconds": (
                    self.max_request_age_seconds
                ),
                "enabled": self.enabled,
                "mode": self.mode.value,
            },
        )


def orchestration_context_digest(record, context):

    if type(record) is not RemediationRecord:
        raise ValueError(
            "Expected exact remediation record."
        )

    if type(context) is not TrustGenerationContext:
        raise ValueError(
            "Expected exact trust-generation context."
        )

    record = replace(record)
    context = replace(context)

    validate_remediation_generation(
        record,
        context,
    )

    require_operational_generation_capacity(
        context
    )

    return _hash(
        CONTEXT_DOMAIN,
        {
            "remediation_id": record.remediation_id,
            "recovery_id": record.recovery_id,
            "component_id": context.component_id,
            "active_component_id": (
                context.active_component_id
            ),
            "formation": context.formation,
            "layer_id": context.layer_id,
            "function": context.function,
            "component_generation": (
                context.component_generation
            ),
            "active_component_generation": (
                context.active_component_generation
            ),
            "strategy_generation": (
                context.strategy_generation
            ),
            "active_strategy_id": (
                context.active_strategy_id
            ),
            "strategy_configuration_digest": (
                context.strategy_configuration_digest
            ),
            "policy_version": context.policy_version,
            "state": record.state.value,
            "created_at": _timestamp(
                record.created_at
            ),
            "updated_at": _timestamp(
                record.updated_at
            ),
            "reason": record.reason,
            "failure_reason": record.failure_reason,
            "completed_at": (
                _timestamp(record.completed_at)
                if record.completed_at is not None
                else None
            ),
        },
    )


@dataclass(frozen=True, slots=True)
class LaboratoryOrchestrationRequest:

    request_nonce: str

    deployment_id: str

    policy_digest: str

    remediation_id: str

    recovery_id: str

    actor_id: str

    expected_state: RemediationState

    expected_sequence: int

    context_digest: str

    action: OrchestrationAction

    requested_at: datetime

    expires_at: datetime

    mode: IsolationMode = IsolationMode.SIMULATION

    def __post_init__(self):

        for name in (
            "request_nonce",
            "deployment_id",
            "remediation_id",
            "recovery_id",
            "actor_id",
        ):
            _identifier(
                getattr(self, name),
                name,
            )

        _digest(
            self.policy_digest,
            "policy_digest",
        )

        _digest(
            self.context_digest,
            "context_digest",
        )

        _sequence(self.expected_sequence)

        if type(self.expected_state) is not RemediationState:
            raise ValueError(
                "Invalid expected lifecycle state."
            )

        if type(self.action) is not OrchestrationAction:
            raise ValueError(
                "Invalid orchestration action."
            )

        if (
            select_orchestration_action(
                self.expected_state
            )
            is not self.action
        ):
            raise PermissionError(
                "Action does not match lifecycle state."
            )

        _timestamp(self.requested_at)
        _timestamp(self.expires_at)

        if not (
            timedelta(0)
            < self.expires_at - self.requested_at
            <= timedelta(seconds=MAX_REQUEST_SECONDS)
        ):
            raise ValueError(
                "Invalid request interval."
            )

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational requests are unsupported."
            )

    @property
    def request_id(self):

        return _hash(
            REQUEST_DOMAIN,
            {
                "classification": "LABORATORY_ONLY",
                "nonce": self.request_nonce,
                "deployment_id": self.deployment_id,
                "policy_digest": self.policy_digest,
                "remediation_id": self.remediation_id,
                "recovery_id": self.recovery_id,
                "actor_id": self.actor_id,
                "expected_state": (
                    self.expected_state.value
                ),
                "expected_sequence": (
                    self.expected_sequence
                ),
                "context_digest": self.context_digest,
                "action": self.action.value,
                "requested_at": _timestamp(
                    self.requested_at
                ),
                "expires_at": _timestamp(
                    self.expires_at
                ),
                "mode": self.mode.value,
            },
        )


def validate_orchestration_request(
    request,
    policy,
    record,
    context,
    *,
    lifecycle_sequence,
    assessment_time,
):

    if type(request) is not LaboratoryOrchestrationRequest:
        raise ValueError(
            "Expected laboratory orchestration request."
        )

    if type(policy) is not LaboratoryOrchestrationPolicy:
        raise ValueError(
            "Expected laboratory orchestration policy."
        )

    request = replace(request)
    policy = replace(policy)

    _timestamp(assessment_time)

    _sequence(lifecycle_sequence)

    current_digest = orchestration_context_digest(
        record,
        context,
    )

    if not policy.enabled:
        raise PermissionError(
            "Orchestration policy disabled."
        )

    if (
        request.policy_digest != policy.policy_digest
        or request.deployment_id != policy.deployment_id
        or record.policy_version != policy.policy_version
    ):
        raise PermissionError(
            "Orchestration policy binding mismatch."
        )

    if (
        request.remediation_id != record.remediation_id
        or request.recovery_id != record.recovery_id
        or request.expected_state is not record.state
        or request.expected_sequence != lifecycle_sequence
        or request.context_digest != current_digest
    ):
        raise PermissionError(
            "Stale or substituted orchestration context."
        )

    if (
        request.actor_id not in policy.permitted_actor_ids
        or record.formation not in policy.permitted_formations
        or record.layer_id not in policy.permitted_layers
        or request.action not in policy.permitted_actions
    ):
        raise PermissionError(
            "Orchestration request outside permitted scope."
        )

    if (
        select_orchestration_action(record.state)
        is not request.action
    ):
        raise PermissionError(
            "Unexpected lifecycle action."
        )

    if not (
        record.updated_at
        <= request.requested_at
        <= assessment_time
        < request.expires_at
    ):
        raise PermissionError(
            "Orchestration request outside current interval."
        )

    if (
        request.expires_at - request.requested_at
        > timedelta(
            seconds=policy.max_request_age_seconds
        )
    ):
        raise PermissionError(
            "Request exceeds policy validity."
        )

    return request


def build_orchestration_request(
    policy,
    record,
    context,
    *,
    request_nonce,
    actor_id,
    lifecycle_sequence,
    assessment_time,
):

    if type(policy) is not LaboratoryOrchestrationPolicy:
        raise ValueError(
            "Expected laboratory orchestration policy."
        )

    policy = replace(policy)

    _timestamp(assessment_time)

    context_digest = orchestration_context_digest(
        record,
        context,
    )

    request = LaboratoryOrchestrationRequest(
        request_nonce=request_nonce,
        deployment_id=policy.deployment_id,
        policy_digest=policy.policy_digest,
        remediation_id=record.remediation_id,
        recovery_id=record.recovery_id,
        actor_id=actor_id,
        expected_state=record.state,
        expected_sequence=lifecycle_sequence,
        context_digest=context_digest,
        action=select_orchestration_action(
            record.state
        ),
        requested_at=assessment_time,
        expires_at=(
            assessment_time + timedelta(
                seconds=policy.max_request_age_seconds
            )
        ),
    )

    return validate_orchestration_request(
        request,
        policy,
        record,
        context,
        lifecycle_sequence=lifecycle_sequence,
        assessment_time=assessment_time,
    )


@dataclass(frozen=True, slots=True)
class LaboratoryExecutionIntent:
    """An immutable proposed action, never an execution grant."""

    request: LaboratoryOrchestrationRequest

    def __post_init__(self):

        if type(self.request) is not LaboratoryOrchestrationRequest:
            raise ValueError(
                "Expected exact laboratory request."
            )

        object.__setattr__(
            self,
            "request",
            replace(self.request),
        )

    @property
    def intent_id(self):

        return _hash(
            INTENT_DOMAIN,
            {
                "classification": "LABORATORY_ONLY",
                "request_id": self.request.request_id,
                "action": self.request.action.value,
                "context_digest": (
                    self.request.context_digest
                ),
            },
        )


def build_execution_intent(
    request,
    policy,
    record,
    context,
    *,
    lifecycle_sequence,
    assessment_time,
):

    validated = validate_orchestration_request(
        request,
        policy,
        record,
        context,
        lifecycle_sequence=lifecycle_sequence,
        assessment_time=assessment_time,
    )

    return LaboratoryExecutionIntent(
        request=validated,
    )


def validate_execution_intent(
    intent,
    request,
    policy,
    record,
    context,
    *,
    lifecycle_sequence,
    assessment_time,
):

    if type(intent) is not LaboratoryExecutionIntent:
        raise ValueError(
            "Expected exact execution intent."
        )

    intent = replace(intent)

    expected = build_execution_intent(
        request,
        policy,
        record,
        context,
        lifecycle_sequence=lifecycle_sequence,
        assessment_time=assessment_time,
    )

    if intent != expected:
        raise PermissionError(
            "Execution intent substitution."
        )

    return expected


def classify_restart_disposition(
    state,
    prior_execution,
):
    """Conservative classification, not recovery authorization."""

    if type(state) is not RemediationState:
        raise ValueError(
            "Expected exact remediation state."
        )

    if type(prior_execution) is not PriorExecutionKnowledge:
        raise ValueError(
            "Invalid prior execution knowledge."
        )

    if state in TERMINAL_STATES:
        return RestartDisposition.NO_EXECUTION

    if state is RemediationState.REQUIRES_RECONCILIATION:
        return RestartDisposition.REQUIRE_RECONCILIATION

    if (
        prior_execution
        is not PriorExecutionKnowledge.NO_EXECUTION_ESTABLISHED
    ):
        return RestartDisposition.REQUIRE_RECONCILIATION

    if state is RemediationState.PREPARED:
        return RestartDisposition.VALIDATE_CURRENT_CONTEXT

    # Later durable lifecycle states imply earlier activity.
    # Do not infer safe continuation from a caller declaration.

    return RestartDisposition.REQUIRE_RECONCILIATION


def authorize_operational_orchestration(value):

    if type(value) not in (
        LaboratoryOrchestrationRequest,
        LaboratoryExecutionIntent,
    ):
        raise ValueError(
            "Expected laboratory orchestration artifact."
        )

    replace(value)

    raise PermissionError(
        "Laboratory orchestration cannot authorize operational execution."
    )
