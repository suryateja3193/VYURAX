"""Permanent laboratory orchestration contract regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.orchestration_policy import (
    LaboratoryOrchestrationPolicy,
    OrchestrationAction,
    PriorExecutionKnowledge,
    RestartDisposition,
    authorize_operational_orchestration,
    build_execution_intent,
    build_orchestration_request,
    classify_restart_disposition,
    select_orchestration_action,
    validate_execution_intent,
    validate_orchestration_request,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
)

from backend.app.models.acrr_models import (
    RemediationState,
)

from test_operation_ownership import (
    database,
    _prepare_retrieval_fixture,
    _lifecycle_context,
    _evidence_persistence_inventory,
)


@pytest.fixture
def orchestration_case(database):

    connection, store = _prepare_retrieval_fixture(
        database
    )

    record = store.get_remediation_record(
        "retrieval-test"
    )

    assert record.state is RemediationState.PREPARED

    context = _lifecycle_context(record)

    policy = LaboratoryOrchestrationPolicy(
        deployment_id="controlled-laboratory",
        policy_version=record.policy_version,
        permitted_actor_ids=frozenset({
            "laboratory-orchestrator",
        }),
        permitted_formations=frozenset({
            record.formation,
        }),
        permitted_layers=frozenset({
            record.layer_id,
        }),
        permitted_actions=frozenset(
            OrchestrationAction
        ),
    )

    return {
        "connection": connection,
        "store": store,
        "record": record,
        "context": context,
        "policy": policy,
        "assessment_time": datetime.now(
            timezone.utc
        ),
    }


def arguments(case):

    return {
        "policy": case["policy"],
        "record": case["record"],
        "context": case["context"],
        "lifecycle_sequence": 1,
        "assessment_time": case["assessment_time"],
    }


def build(case, **changes):

    values = {
        **arguments(case),
        "request_nonce": "laboratory-request-one",
        "actor_id": "laboratory-orchestrator",
    }

    values.update(changes)

    return build_orchestration_request(
        **values
    )


def test_valid_orchestration_request(orchestration_case):

    case = orchestration_case

    request = build(case)

    assert request.expected_state is (
        RemediationState.PREPARED
    )

    assert request.action is (
        OrchestrationAction.ASSESS_QUARANTINE
    )

    assert request.mode is IsolationMode.SIMULATION

    assert request == build(case)

    assert len(request.request_id) == 64

    assert validate_orchestration_request(
        request,
        **arguments(case),
    ) == request

    with pytest.raises(FrozenInstanceError):

        request.actor_id = "substituted"

    intent = build_execution_intent(
        request,
        **arguments(case),
    )

    assert intent.request == request

    assert intent.intent_id != request.request_id

    assert validate_execution_intent(
        intent,
        request,
        **arguments(case),
    ) == intent


@pytest.mark.parametrize(
    "state,expected",
    [
        (
            RemediationState.PREPARED,
            OrchestrationAction.ASSESS_QUARANTINE,
        ),
        (
            RemediationState.QUARANTINED,
            OrchestrationAction.ASSESS_EVIDENCE_PRESERVATION,
        ),
        (
            RemediationState.EVIDENCE_PRESERVED,
            OrchestrationAction.ASSESS_REMEDIATION,
        ),
        (
            RemediationState.REMEDIATING,
            OrchestrationAction.VALIDATE_REMEDIATION_RESULT,
        ),
        (
            RemediationState.VERIFYING,
            OrchestrationAction.ASSESS_INDEPENDENT_VERIFICATION,
        ),
        (
            RemediationState.AWAITING_APPROVAL,
            OrchestrationAction.ASSESS_INDEPENDENT_APPROVAL,
        ),
        (
            RemediationState.REINTEGRATING,
            OrchestrationAction.VALIDATE_REINTEGRATION_RESULT,
        ),
    ],
)
def test_lifecycle_action_selection(state, expected):

    assert select_orchestration_action(state) is expected


@pytest.mark.parametrize(
    "state",
    [
        RemediationState.COMPLETED,
        RemediationState.FAILED,
        RemediationState.REQUIRES_RECONCILIATION,
    ],
)
def test_nonexecutable_lifecycle_states(state):

    with pytest.raises(PermissionError):

        select_orchestration_action(state)


@pytest.mark.parametrize(
    "field,value",
    [
        ("deployment_id", ""),
        ("policy_version", " invalid"),
        ("permitted_actor_ids", frozenset()),
        ("permitted_actor_ids", {"actor"}),
        ("permitted_formations", frozenset({"unknown"})),
        ("permitted_layers", frozenset({0})),
        ("permitted_layers", frozenset({True})),
        ("permitted_actions", frozenset({"ASSESS_QUARANTINE"})),
        ("max_request_age_seconds", 0),
        ("max_request_age_seconds", 301),
        ("max_request_age_seconds", True),
        ("enabled", 1),
    ],
)
def test_invalid_policy_contract(
    orchestration_case,
    field,
    value,
):

    with pytest.raises(ValueError):

        replace(
            orchestration_case["policy"],
            **{field: value},
        )


@pytest.mark.parametrize(
    "mode",
    [
        "disabled",
        "actor",
        "formation",
        "layer",
        "action",
        "policy-version",
    ],
)
def test_request_scope_rejection(
    orchestration_case,
    mode,
):

    case = orchestration_case

    policy = case["policy"]

    changes = {}

    if mode == "disabled":

        policy = replace(
            policy,
            enabled=False,
        )

    elif mode == "actor":

        changes["actor_id"] = "unknown-actor"

    elif mode == "formation":

        policy = replace(
            policy,
            permitted_formations=frozenset({
                "secondary"
                if case["record"].formation == "primary"
                else "primary",
            }),
        )

    elif mode == "layer":

        policy = replace(
            policy,
            permitted_layers=frozenset({
                2 if case["record"].layer_id == 1 else 1,
            }),
        )

    elif mode == "action":

        policy = replace(
            policy,
            permitted_actions=frozenset({
                OrchestrationAction.ASSESS_REMEDIATION,
            }),
        )

    else:

        policy = replace(
            policy,
            policy_version="different-policy-version",
        )

    changes["policy"] = policy

    with pytest.raises(PermissionError):

        build(case, **changes)


@pytest.mark.parametrize(
    "field,value",
    [
        ("deployment_id", "other-deployment"),
        ("remediation_id", "other-remediation"),
        ("recovery_id", "other-recovery"),
        ("actor_id", "other-actor"),
        ("policy_digest", "f" * 64),
        ("context_digest", "f" * 64),
        ("expected_sequence", 2),
    ],
)
def test_request_substitution(
    orchestration_case,
    field,
    value,
):

    case = orchestration_case

    request = build(case)

    substituted = replace(
        request,
        **{field: value},
    )

    assert substituted.request_id != request.request_id

    with pytest.raises(PermissionError):

        validate_orchestration_request(
            substituted,
            **arguments(case),
        )


@pytest.mark.parametrize(
    "field",
    [
        "component_generation",
        "active_component_generation",
        "strategy_generation",
    ],
)
def test_stale_generation_rejection(
    orchestration_case,
    field,
):

    case = orchestration_case

    request = build(case)

    context = replace(
        case["context"],
        **{
            field: getattr(
                case["context"],
                field,
            ) + 1,
        },
    )

    values = arguments(case)

    values["context"] = context

    with pytest.raises(ValueError):

        validate_orchestration_request(
            request,
            **values,
        )


@pytest.mark.parametrize(
    "mode",
    [
        "expired",
        "future",
        "stale-sequence",
        "changed-strategy-digest",
        "changed-record",
    ],
)
def test_current_context_validation(
    orchestration_case,
    mode,
):

    case = orchestration_case

    request = build(case)

    values = arguments(case)

    if mode == "expired":

        values["assessment_time"] = request.expires_at

    elif mode == "future":

        values["assessment_time"] = (
            request.requested_at
            - timedelta(microseconds=1)
        )

    elif mode == "stale-sequence":

        values["lifecycle_sequence"] = 2

    elif mode == "changed-strategy-digest":

        values["context"] = replace(
            case["context"],
            strategy_configuration_digest="f" * 64,
        )

    else:

        values["record"] = replace(
            case["record"],
            updated_at=(
                case["record"].updated_at
                + timedelta(microseconds=1)
            ),
        )

    with pytest.raises(PermissionError):

        validate_orchestration_request(
            request,
            **values,
        )


@pytest.mark.parametrize(
    "mode",
    [
        "wrong-action",
        "boolean-sequence",
        "zero-sequence",
        "invalid-time",
        "excess-validity",
        "operational-request",
    ],
)
def test_invalid_request_contract(
    orchestration_case,
    mode,
):

    request = build(orchestration_case)

    expected = ValueError

    if mode == "wrong-action":

        changes = {
            "action": OrchestrationAction.ASSESS_REMEDIATION
        }

        expected = PermissionError

    elif mode == "boolean-sequence":

        changes = {"expected_sequence": True}

    elif mode == "zero-sequence":

        changes = {"expected_sequence": 0}

    elif mode == "invalid-time":

        changes = {
            "requested_at": (
                request.requested_at.replace(tzinfo=None)
            )
        }

    elif mode == "excess-validity":

        changes = {
            "expires_at": (
                request.requested_at
                + timedelta(seconds=301)
            )
        }

    else:

        changes = {
            "mode": IsolationMode.ENFORCEMENT,
        }

        expected = PermissionError

    with pytest.raises(expected):

        replace(request, **changes)


@pytest.mark.parametrize(
    "state",
    tuple(RemediationState),
)
@pytest.mark.parametrize(
    "knowledge",
    tuple(PriorExecutionKnowledge),
)
def test_conservative_restart_classification(
    state,
    knowledge,
):

    result = classify_restart_disposition(
        state,
        knowledge,
    )

    if state in (
        RemediationState.COMPLETED,
        RemediationState.FAILED,
    ):

        expected = RestartDisposition.NO_EXECUTION

    elif (
        state is RemediationState.PREPARED
        and knowledge
        is PriorExecutionKnowledge.NO_EXECUTION_ESTABLISHED
    ):

        expected = (
            RestartDisposition.VALIDATE_CURRENT_CONTEXT
        )

    else:

        expected = (
            RestartDisposition.REQUIRE_RECONCILIATION
        )

    assert result is expected


def test_intent_substitution(orchestration_case):

    case = orchestration_case

    request = build(case)

    original = build_execution_intent(
        request,
        **arguments(case),
    )

    different = build(
        case,
        request_nonce="different-request-nonce",
    )

    assert request.request_id != different.request_id

    with pytest.raises(PermissionError):

        validate_execution_intent(
            original,
            different,
            **arguments(case),
        )


def test_operational_orchestration_denial(
    orchestration_case,
):

    case = orchestration_case

    request = build(case)

    intent = build_execution_intent(
        request,
        **arguments(case),
    )

    for artifact in (request, intent):

        with pytest.raises(PermissionError):

            authorize_operational_orchestration(
                artifact
            )

    with pytest.raises(PermissionError):

        replace(
            case["policy"],
            mode=IsolationMode.ENFORCEMENT,
        )


def test_orchestration_policy_preserves_durable_state(
    orchestration_case,
):

    case = orchestration_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    request = build(case)

    intent = build_execution_intent(
        request,
        **arguments(case),
    )

    assert validate_execution_intent(
        intent,
        request,
        **arguments(case),
    ) == intent

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert case["store"].get_remediation_record(
        case["record"].remediation_id
    ) == case["record"]


def test_policy_identity_binding(orchestration_case):

    policy = orchestration_case["policy"]

    assert len(policy.policy_digest) == 64

    assert replace(policy) == policy

    modified = replace(
        policy,
        max_request_age_seconds=121,
    )

    assert modified.policy_digest != policy.policy_digest

    modified = replace(
        policy,
        permitted_actor_ids=(
            policy.permitted_actor_ids
            | {"another-orchestrator"}
        ),
    )

    assert modified.policy_digest != policy.policy_digest
