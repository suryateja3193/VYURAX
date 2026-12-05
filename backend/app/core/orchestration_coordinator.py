"""Explicit laboratory ASLFR-to-ACRR coordination.

This coordinator accepts a caller-provisioned laboratory store,
policy, historical recovery identity and generation context.

It creates only PREPARED remediation records through EventStore's
existing transactional ownership contract.

It does not subscribe to operational ASLFR events, perform host
remediation, authenticate callers or authorize trust restoration.

Startup recovery is an explicit laboratory operation. Exclusive
startup ownership and trustworthy time are external requirements.
"""

from dataclasses import dataclass, replace
from datetime import datetime

from backend.app.core.orchestration_journal import (
    DurableOrchestrationEntry,
    JournalState,
    LaboratoryOrchestrationJournal,
)

from backend.app.core.orchestration_policy import (
    LaboratoryOrchestrationPolicy,
    OrchestrationAction,
    _hash,
    _identifier,
    _timestamp,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.core.operation_ownership import (
    require_operation_claims,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)


HANDOFF_DOMAIN = (
    b"VYURAX:LAB:ORCHESTRATION:HANDOFF:V1\x00"
)

STARTUP_DOMAIN = (
    b"VYURAX:LAB:ORCHESTRATION:STARTUP:V1\x00"
)


@dataclass(frozen=True, slots=True)
class LaboratoryHandoffResult:

    record: RemediationRecord
    created: bool

    def __post_init__(self):

        if type(self.record) is not RemediationRecord:
            raise ValueError("Exact remediation record required.")

        if self.record.state is not RemediationState.PREPARED:
            raise PermissionError("Only PREPARED handoffs supported.")

        if type(self.created) is not bool:
            raise ValueError("Invalid creation result.")


@dataclass(frozen=True, slots=True)
class LaboratoryStartupReport:

    assessed_at: datetime
    recovered_request_ids: tuple[str, ...]
    uncertain_request_ids: tuple[str, ...]
    validated_request_ids: tuple[str, ...]

    @property
    def report_id(self):

        return _hash(
            STARTUP_DOMAIN,
            {
                "classification": "LABORATORY_ONLY",
                "assessed_at": _timestamp(self.assessed_at),
                "recovered": self.recovered_request_ids,
                "uncertain": self.uncertain_request_ids,
                "validated": self.validated_request_ids,
            },
        )


def derive_handoff_id(policy, recovery_id, context):

    if type(policy) is not LaboratoryOrchestrationPolicy:
        raise ValueError("Exact orchestration policy required.")

    if type(context) is not TrustGenerationContext:
        raise ValueError("Exact generation context required.")

    _identifier(recovery_id, "recovery_id")

    require_operational_generation_capacity(context)

    # A historical recovery has a stable preparation identity.
    # Policy changes and nonce changes cannot create another
    # identity for the same recovery and target generation.

    return _hash(
        HANDOFF_DOMAIN,
        {
            "deployment_id": policy.deployment_id,
            "recovery_id": recovery_id,
            "component_id": context.component_id,
            "component_generation": context.component_generation,
        },
    )


class LaboratoryOrchestrationCoordinator:

    def __init__(self, journal):

        if type(journal) is not LaboratoryOrchestrationJournal:

            raise ValueError(
                "Exact laboratory orchestration journal required."
            )

        self._journal = journal

    def _validate_handoff_scope(
        self,
        policy,
        context,
        actor_id,
        assessment_time,
    ):

        if type(policy) is not LaboratoryOrchestrationPolicy:
            raise ValueError("Exact orchestration policy required.")

        if type(context) is not TrustGenerationContext:
            raise ValueError("Exact generation context required.")

        policy = replace(policy)
        context = replace(context)

        _identifier(actor_id, "actor_id")
        _timestamp(assessment_time)

        require_operational_generation_capacity(context)

        if (
            not policy.enabled
            or policy.policy_version != context.policy_version
            or actor_id not in policy.permitted_actor_ids
            or context.formation not in policy.permitted_formations
            or context.layer_id not in policy.permitted_layers
            or OrchestrationAction.ASSESS_QUARANTINE
            not in policy.permitted_actions
        ):

            raise PermissionError(
                "Handoff outside permitted policy scope."
            )

        return policy, context

    def prepare_from_recovery(
        self,
        policy,
        recovery_id,
        context,
        *,
        actor_id,
        assessment_time,
    ):

        policy, context = self._validate_handoff_scope(
            policy,
            context,
            actor_id,
            assessment_time,
        )

        remediation_id = derive_handoff_id(
            policy,
            recovery_id,
            context,
        )

        record = RemediationRecord(
            remediation_id=remediation_id,
            recovery_id=recovery_id,
            component_id=context.component_id,
            active_component_id=context.active_component_id,
            formation=context.formation,
            layer_id=context.layer_id,
            function=context.function,
            state=RemediationState.PREPARED,
            component_generation=context.component_generation,
            active_component_generation=(
                context.active_component_generation
            ),
            strategy_generation=context.strategy_generation,
            policy_version=context.policy_version,
            reason="Controlled laboratory ASLFR handoff",
            created_at=assessment_time,
            updated_at=assessment_time,
        )

        store = self._journal._store

        with self._journal._transaction() as connection:

            recovery = connection.execute(
                """
                SELECT * FROM recovery_journal
                WHERE recovery_id = ?
                """,
                (recovery_id,),
            ).fetchone()

            if recovery is None:

                raise PermissionError(
                    "Historical recovery unavailable."
                )

            if recovery["state"] != "COMPLETED":

                raise PermissionError(
                    "Historical recovery is not completed."
                )

            completed_at = datetime.fromisoformat(
                recovery["updated_at"]
            )

            _timestamp(completed_at)

            if assessment_time < completed_at:

                raise PermissionError(
                    "Handoff precedes completed recovery."
                )

            store._validate_acrr_preparation_baseline(
                connection,
                record,
                context,
            )

            existing, history = store._read_validated_remediation(
                connection,
                remediation_id,
            )

            if existing is not None:

                if (
                    existing.state is not RemediationState.PREPARED
                    or len(history) != 1
                    or existing.recovery_id != recovery_id
                    or assessment_time < existing.updated_at
                ):

                    raise PermissionError(
                        "Existing handoff is not safely reusable."
                    )

                validate_remediation_generation(
                    existing,
                    context,
                )

                require_operation_claims(
                    connection,
                    "ACRR",
                    remediation_id,
                )

                if any(
                    entry.intent.request.remediation_id
                    == remediation_id
                    for entry in (
                        self._journal._decode(row)
                        for row in connection.execute(
                            """
                            SELECT *
                            FROM laboratory_orchestration_journal
                            """
                        )
                    )
                ):

                    raise PermissionError(
                        "Previously attempted handoff requires review."
                    )

                return LaboratoryHandoffResult(
                    existing,
                    False,
                )

            # Do not recreate another preparation for the same
            # historical recovery even if policy inputs change.

            previous = connection.execute(
                """
                SELECT remediation_id
                FROM remediation_journal
                WHERE recovery_id = ?
                """,
                (recovery_id,),
            ).fetchone()

            if previous is not None:

                raise PermissionError(
                    "Historical recovery already has a remediation."
                )

            created = store._create_remediation_record_in_transaction(
                connection,
                record,
                context,
                actor_id=actor_id,
            )

            if created is not True:
                raise RuntimeError("Handoff preparation failed.")

            actual, history = store._read_validated_remediation(
                connection,
                remediation_id,
            )

            if actual != record or len(history) != 1:
                raise RuntimeError(
                    "Handoff durable readback mismatch."
                )

            require_operation_claims(
                connection,
                "ACRR",
                remediation_id,
            )

            store._validate_acrr_preparation_baseline(
                connection,
                actual,
                context,
            )

            return LaboratoryHandoffResult(
                actual,
                True,
            )


    def recover_startup(self, *, assessment_time):

        _timestamp(assessment_time)

        # The caller must have exclusive startup ownership.
        # Interrupted journal reservations are never replayed.

        recovered = self._journal.recover_interrupted(
            assessment_time=assessment_time,
        )

        inventory = self._journal.inventory()

        uncertain = tuple(sorted(
            item.request_id
            for item in inventory
            if item.state is JournalState.UNCERTAIN
        ))

        validated = tuple(sorted(
            item.request_id
            for item in inventory
            if item.state is JournalState.VALIDATED
        ))

        if any(
            item.state in (
                JournalState.PREPARED,
                JournalState.DISPATCHING,
            )
            for item in inventory
        ):

            raise RuntimeError(
                "Unresolved startup reservation remains."
            )

        return LaboratoryStartupReport(
            assessed_at=assessment_time,
            recovered_request_ids=tuple(sorted(
                item.request_id
                for item in recovered
            )),
            uncertain_request_ids=uncertain,
            validated_request_ids=validated,
        )


def authorize_operational_handoff(value):

    if type(value) not in (
        LaboratoryHandoffResult,
        LaboratoryStartupReport,
        DurableOrchestrationEntry,
    ):

        raise ValueError(
            "Expected laboratory coordination artifact."
        )

    raise PermissionError(
        "Laboratory coordination cannot authorize "
        "operational remediation or trust restoration."
    )
