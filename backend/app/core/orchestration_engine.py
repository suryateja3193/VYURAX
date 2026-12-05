"""Controlled, simulation-only ACRR validation orchestration.

The engine dispatches only explicitly supported read-only laboratory
validators. It does not perform operational lifecycle progression,
execute host remediation, consume approval, clear fencing or restore
actual component trust.

The caller must authenticate actors and supply trusted policy,
registry, resource, generation and time information.

The caller owns the EventStore connection and BEGIN IMMEDIATE
transaction. Existing validators do not independently establish
connection-to-store identity.

Execution tracking is process-local. It is neither a durable
execution journal nor restart-safe replay protection.
"""

from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
from threading import RLock

from backend.app.core.assessment_integration import (
    _current_durable_record,
    validate_durable_complete_laboratory_run,
)

from backend.app.core.orchestration_policy import (
    LaboratoryExecutionIntent,
    OrchestrationAction,
    _digest,
    _hash,
    _identifier,
    _timestamp,
    validate_execution_intent,
)

from backend.app.core.quarantine_integration import (
    validate_durable_quarantine_context,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
    QuarantinePolicy,
    QuarantinePlan,
)

from backend.app.core.remediation_execution import (
    RemediationPolicy,
    RemediationPlan,
)

from backend.app.core.remediation_integration import (
    validate_durable_remediation_context,
)

from backend.app.core.forensic_evidence import (
    ForensicEvidencePolicy,
    LaboratoryEvidenceRepository,
)

from backend.app.core.assessment_policy import (
    LaboratoryAssessmentPolicy,
    LaboratoryAssessmentContext,
)

from backend.app.core.trust_generation import (
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
)


RESULT_DOMAIN = b"VYURAX:LAB:ORCHESTRATION:RESULT:V1\x00"

MAX_TRACKED_REQUESTS = 4096


class OrchestrationOutcome(str, Enum):

    VALIDATED = "VALIDATED"
    UNCERTAIN = "UNCERTAIN"


SUPPORTED_ACTIONS = frozenset({
    OrchestrationAction.ASSESS_QUARANTINE,
    OrchestrationAction.ASSESS_REMEDIATION,
    OrchestrationAction.ASSESS_INDEPENDENT_VERIFICATION,
})


@dataclass(frozen=True, slots=True)
class QuarantineAssessmentInput:

    policy: QuarantinePolicy
    plan: QuarantinePlan

    def __post_init__(self):

        if type(self.policy) is not QuarantinePolicy:
            raise ValueError("Expected quarantine policy.")

        if type(self.plan) is not QuarantinePlan:
            raise ValueError("Expected quarantine plan.")

        object.__setattr__(
            self, "policy", replace(self.policy)
        )

        object.__setattr__(
            self, "plan", replace(self.plan)
        )


@dataclass(frozen=True, slots=True)
class RemediationAssessmentInput:

    policy: RemediationPolicy
    evidence_policy: ForensicEvidencePolicy
    repository: LaboratoryEvidenceRepository
    plan: RemediationPlan

    def __post_init__(self):

        for name, expected in (
            ("policy", RemediationPolicy),
            ("evidence_policy", ForensicEvidencePolicy),
            ("plan", RemediationPlan),
        ):

            value = getattr(self, name)

            if type(value) is not expected:
                raise ValueError(
                    f"Invalid remediation input: {name}."
                )

            object.__setattr__(
                self, name, replace(value)
            )

        if type(self.repository) is not LaboratoryEvidenceRepository:

            raise ValueError(
                "Expected laboratory evidence repository."
            )


@dataclass(frozen=True, slots=True)
class VerificationAssessmentInput:

    policy: LaboratoryAssessmentPolicy
    assessment: LaboratoryAssessmentContext
    submissions: tuple
    registry: VerificationAuthorityRegistry
    remediation_plan: RemediationPlan
    remediation_observation: object

    def __post_init__(self):

        from backend.app.core.assessment_integration import (
            LaboratoryAssessmentSubmission,
        )

        from backend.app.core.remediation_integration import (
            SimulatedRemediationObservation,
        )

        for name, expected in (
            ("policy", LaboratoryAssessmentPolicy),
            ("assessment", LaboratoryAssessmentContext),
            ("registry", VerificationAuthorityRegistry),
            ("remediation_plan", RemediationPlan),
            (
                "remediation_observation",
                SimulatedRemediationObservation,
            ),
        ):

            value = getattr(self, name)

            if type(value) is not expected:
                raise ValueError(
                    f"Invalid verification input: {name}."
                )

            object.__setattr__(
                self, name, replace(value)
            )

        if (
            type(self.submissions) is not tuple
            or len(self.submissions) != 6
            or any(
                type(item) is not LaboratoryAssessmentSubmission
                for item in self.submissions
            )
        ):

            raise ValueError(
                "Six immutable assessment submissions required."
            )

        object.__setattr__(
            self,
            "submissions",
            tuple(
                replace(item)
                for item in self.submissions
            ),
        )


@dataclass(frozen=True, slots=True)
class LaboratoryOrchestrationResult:

    intent_id: str
    request_id: str
    remediation_id: str

    action: OrchestrationAction
    outcome: OrchestrationOutcome

    artifact_id: str | None

    assessed_at: datetime

    mode: IsolationMode = IsolationMode.SIMULATION

    def __post_init__(self):

        _digest(self.intent_id, "intent_id")
        _digest(self.request_id, "request_id")

        _identifier(
            self.remediation_id,
            "remediation_id",
        )

        if type(self.action) is not OrchestrationAction:
            raise ValueError("Invalid orchestration action.")

        if type(self.outcome) is not OrchestrationOutcome:
            raise ValueError("Invalid orchestration outcome.")

        if self.outcome is OrchestrationOutcome.VALIDATED:

            _digest(self.artifact_id, "artifact_id")

        elif self.artifact_id is not None:

            raise ValueError(
                "Uncertain outcomes cannot assert an artifact."
            )

        _timestamp(self.assessed_at)

        if self.mode is not IsolationMode.SIMULATION:

            raise PermissionError(
                "Operational orchestration results are unsupported."
            )

    @property
    def result_id(self):

        return _hash(
            RESULT_DOMAIN,
            {
                "classification": "LABORATORY_ONLY",
                "intent_id": self.intent_id,
                "request_id": self.request_id,
                "remediation_id": self.remediation_id,
                "action": self.action.value,
                "outcome": self.outcome.value,
                "artifact_id": self.artifact_id,
                "assessed_at": _timestamp(
                    self.assessed_at
                ),
                "mode": self.mode.value,
            },
        )


def validate_durable_orchestration_intent(
    store,
    connection,
    intent,
    request,
    policy,
    record,
    context,
    *,
    lifecycle_sequence,
    assessment_time,
):

    current, _ = _current_durable_record(
        store,
        connection,
        record,
        lifecycle_sequence,
    )

    validate_remediation_generation(
        current,
        context,
    )

    require_operational_generation_capacity(
        context
    )

    store._validate_acrr_preparation_baseline(
        connection,
        current,
        context,
    )

    return validate_execution_intent(
        intent,
        request,
        policy,
        current,
        context,
        lifecycle_sequence=lifecycle_sequence,
        assessment_time=assessment_time,
    )


def _validate_dispatch_input(action, payload, deployment_id):

    if action not in SUPPORTED_ACTIONS:

        raise PermissionError(
            "No compatible laboratory validator for this action."
        )

    expected = {
        OrchestrationAction.ASSESS_QUARANTINE:
            QuarantineAssessmentInput,

        OrchestrationAction.ASSESS_REMEDIATION:
            RemediationAssessmentInput,

        OrchestrationAction.ASSESS_INDEPENDENT_VERIFICATION:
            VerificationAssessmentInput,
    }[action]

    if type(payload) is not expected:

        raise ValueError(
            "Action-specific orchestration input required."
        )

    payload = replace(payload)

    if type(payload) is QuarantineAssessmentInput:

        bound_deployment = payload.policy.deployment_id

        if payload.plan.deployment_id != deployment_id:

            raise PermissionError(
                "Quarantine plan deployment mismatch."
            )

    elif type(payload) is RemediationAssessmentInput:

        bound_deployment = payload.policy.deployment_id

        if (
            payload.plan.deployment_id != deployment_id
            or payload.evidence_policy.deployment_id
            != deployment_id
        ):

            raise PermissionError(
                "Remediation deployment mismatch."
            )

    else:

        bound_deployment = (
            payload.policy.binding.deployment_id
        )

        if payload.remediation_plan.deployment_id != deployment_id:

            raise PermissionError(
                "Assessment remediation deployment mismatch."
            )

    if bound_deployment != deployment_id:

        raise PermissionError(
            "Orchestration deployment mismatch."
        )

    return payload


def _dispatch(
    store,
    connection,
    payload,
    *,
    record,
    context,
    lifecycle_sequence,
    assessment_time,
):

    common = {
        "record": record,
        "context": context,
        "lifecycle_sequence": lifecycle_sequence,
    }

    if type(payload) is QuarantineAssessmentInput:

        validated = validate_durable_quarantine_context(
            store,
            connection,
            policy=payload.policy,
            plan=payload.plan,
            **common,
        )

        return validated.plan_id

    if type(payload) is RemediationAssessmentInput:

        validated = validate_durable_remediation_context(
            store,
            connection,
            policy=payload.policy,
            evidence_policy=payload.evidence_policy,
            repository=payload.repository,
            plan=payload.plan,
            **common,
        )

        return validated.plan_id

    if type(payload) is VerificationAssessmentInput:

        validated = validate_durable_complete_laboratory_run(
            store,
            connection,
            payload.submissions,
            payload.assessment,
            registry=payload.registry,
            policy=payload.policy,
            remediation_plan=payload.remediation_plan,
            remediation_observation=(
                payload.remediation_observation
            ),
            assessment_time=assessment_time,
            **common,
        )

        return validated.run_id

    raise PermissionError(
        "Unsupported laboratory dispatch input."
    )


class LaboratoryOrchestrationEngine:
    """Serialized, process-local validation coordination.

    Every attempted dispatch occupies its lifecycle interval.
    A duplicate request, reused nonce or conflicting request
    is denied rather than treated as a cached current validation.

    Exceptions during dispatch leave an uncertain outcome.
    No database commit, rollback or state transition is performed.
    """

    def __init__(self):

        self._lock = RLock()

        self._results = {}

        self._intervals = {}

        self._nonces = {}

        self._in_progress = set()

    def get_result(self, request_id):

        _digest(request_id, "request_id")

        with self._lock:

            result = self._results.get(request_id)

            return (
                replace(result)
                if result is not None
                else None
            )

    def inventory(self):

        with self._lock:

            return tuple(
                replace(self._results[key])
                for key in sorted(self._results)
            )

    def execute(
        self,
        store,
        connection,
        intent,
        request,
        policy,
        record,
        context,
        payload,
        *,
        lifecycle_sequence,
        assessment_time,
    ):

        with self._lock:

            validated = validate_durable_orchestration_intent(
                store,
                connection,
                intent,
                request,
                policy,
                record,
                context,
                lifecycle_sequence=lifecycle_sequence,
                assessment_time=assessment_time,
            )

            request = validated.request

            payload = _validate_dispatch_input(
                request.action,
                payload,
                request.deployment_id,
            )

            interval = (
                request.deployment_id,
                request.remediation_id,
                request.expected_sequence,
            )

            nonce = (
                request.deployment_id,
                request.request_nonce,
            )

            if (
                request.request_id in self._results
                or request.request_id in self._in_progress
            ):

                raise PermissionError(
                    "Orchestration request already attempted."
                )

            if interval in self._intervals:

                raise PermissionError(
                    "Lifecycle interval already occupied."
                )

            if nonce in self._nonces:

                raise PermissionError(
                    "Orchestration nonce already used."
                )

            if len(self._intervals) >= MAX_TRACKED_REQUESTS:

                raise RuntimeError(
                    "Orchestration tracking capacity exhausted."
                )

            uncertain = LaboratoryOrchestrationResult(
                intent_id=validated.intent_id,
                request_id=request.request_id,
                remediation_id=request.remediation_id,
                action=request.action,
                outcome=OrchestrationOutcome.UNCERTAIN,
                artifact_id=None,
                assessed_at=assessment_time,
            )

            self._intervals[interval] = request.request_id

            self._nonces[nonce] = request.request_id

            self._in_progress.add(request.request_id)

            # Record uncertainty before entering the validator.
            # This is only process-local state.

            self._results[request.request_id] = uncertain

            try:

                artifact_id = _dispatch(
                    store,
                    connection,
                    payload,
                    record=record,
                    context=context,
                    lifecycle_sequence=lifecycle_sequence,
                    assessment_time=assessment_time,
                )

                validate_durable_orchestration_intent(
                    store,
                    connection,
                    validated,
                    request,
                    policy,
                    record,
                    context,
                    lifecycle_sequence=lifecycle_sequence,
                    assessment_time=assessment_time,
                )

                result = replace(
                    uncertain,
                    outcome=OrchestrationOutcome.VALIDATED,
                    artifact_id=artifact_id,
                )

                self._results[request.request_id] = result

                return replace(result)

            finally:

                self._in_progress.discard(
                    request.request_id
                )


def authorize_operational_orchestration_result(result):

    if type(result) is not LaboratoryOrchestrationResult:

        raise ValueError(
            "Expected laboratory orchestration result."
        )

    replace(result)

    raise PermissionError(
        "Laboratory orchestration cannot authorize operational progression."
    )
