"""Controlled laboratory orchestration engine regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core import orchestration_engine

from backend.app.core.orchestration_engine import (
    LaboratoryOrchestrationEngine,
    OrchestrationOutcome,
    QuarantineAssessmentInput,
    RemediationAssessmentInput,
    VerificationAssessmentInput,
    authorize_operational_orchestration_result,
    validate_durable_orchestration_intent,
)

from backend.app.core.orchestration_policy import (
    LaboratoryOrchestrationPolicy,
    OrchestrationAction,
    build_execution_intent,
    build_orchestration_request,
)

from backend.app.core.quarantine_policy import IsolationMode

from backend.app.models.acrr_models import RemediationState

from test_operation_ownership import (
    database,
    _evidence_persistence_inventory,
    _assert_database_integrity,
    _persist_lifecycle,
)

from test_quarantine_integration import integration_case

from test_quarantine_policy import quarantine_case
from test_forensic_evidence import evidence_case
from test_remediation_execution import remediation_case

from test_remediation_integration import (
    durable_remediation_case,
)

from test_assessment_policy import assessment_case

from test_assessment_integration import (
    authenticated_case,
    durable_authenticated_case,
    complete,
)

from test_orchestration_policy import orchestration_case


def prepare(case, payload, sequence, **changes):

    record = case["record"]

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

    now = case.get(
        "assessment_time",
        datetime.now(timezone.utc),
    )

    arguments = {
        "policy": policy,
        "record": record,
        "context": case["context"],
        "lifecycle_sequence": sequence,
        "assessment_time": now,
    }

    arguments.update(changes)

    request = build_orchestration_request(
        **arguments,
        actor_id="laboratory-orchestrator",
        request_nonce="orchestration-engine-request",
    )

    intent = build_execution_intent(
        request,
        **arguments,
    )

    return {
        **case,
        "engine": LaboratoryOrchestrationEngine(),
        "arguments": arguments,
        "request": request,
        "intent": intent,
        "payload": payload,
    }


@pytest.fixture
def engine_case(integration_case):

    case = integration_case

    return prepare(
        case,
        QuarantineAssessmentInput(
            policy=case["policy"],
            plan=case["plan"],
        ),
        1,
    )


def execute(case, **changes):

    arguments = {
        **case["arguments"],
        "intent": case["intent"],
        "request": case["request"],
        "payload": case["payload"],
    }

    arguments.update(changes)

    return case["engine"].execute(
        case["store"],
        case["connection"],
        **arguments,
    )


def test_quarantine_orchestration(engine_case):

    case = engine_case
    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    adapter_before = case["adapter"].snapshot()

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = execute(case)

        assert result.outcome is (
            OrchestrationOutcome.VALIDATED
        )

        assert result.artifact_id == (
            case["plan"].plan_id
        )

        assert result.request_id == (
            case["request"].request_id
        )

        assert result.intent_id == (
            case["intent"].intent_id
        )

        assert case["engine"].get_result(
            result.request_id
        ) == result

        assert case["engine"].inventory() == (
            result,
        )

        assert len(result.result_id) == 64

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        connection.commit()

    except BaseException:

        connection.rollback()
        raise

    assert case["adapter"].snapshot() == adapter_before

    assert case["adapter"].get_receipt(
        case["plan"].plan_id
    ) is None

    assert case["store"].get_remediation_record(
        case["record"].remediation_id
    ) == case["record"]

    _assert_database_integrity(connection)


def test_remediation_orchestration(
    durable_remediation_case,
):

    original = durable_remediation_case

    case = prepare(
        original,
        RemediationAssessmentInput(
            policy=original["policy"],
            evidence_policy=original["evidence_policy"],
            repository=original["repository"],
            plan=original["plan"],
        ),
        3,
    )

    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    adapter_before = case["adapter"].snapshot()

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = execute(case)

        assert result.outcome is (
            OrchestrationOutcome.VALIDATED
        )

        assert result.artifact_id == (
            case["plan"].plan_id
        )

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()

    assert case["adapter"].snapshot() == adapter_before

    assert case["adapter"].get_receipt(
        case["plan"].plan_id
    ) is None

    _assert_database_integrity(connection)


def test_authenticated_verification_orchestration(
    durable_authenticated_case,
):

    original = durable_authenticated_case

    assessment, submissions = complete(original)

    case = prepare(
        original,
        VerificationAssessmentInput(
            policy=original["assessment_policy"],
            assessment=assessment,
            submissions=submissions,
            registry=original["registry"],
            remediation_plan=original["remediation_plan"],
            remediation_observation=original["observation"],
        ),
        5,
    )

    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = execute(case)

        assert result.outcome is (
            OrchestrationOutcome.VALIDATED
        )

        assert result.action is (
            OrchestrationAction
            .ASSESS_INDEPENDENT_VERIFICATION
        )

        assert len(result.artifact_id) == 64

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()

    assert case["record"].state is (
        RemediationState.VERIFYING
    )

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "no-transaction",
    "foreign-keys-disabled",
    "missing-ownership",
    "stale-record",
    "stale-generation",
])
def test_durable_orchestration_boundary(
    engine_case,
    mode,
):

    case = engine_case
    connection = case["connection"]

    changes = {}

    expected = (
        ValueError,
        RuntimeError,
        PermissionError,
    )

    if mode == "foreign-keys-disabled":

        connection.execute(
            "PRAGMA foreign_keys = OFF"
        )

    if mode != "no-transaction":

        connection.execute("BEGIN IMMEDIATE")

    try:

        if mode == "missing-ownership":

            connection.execute(
                "DELETE FROM component_operation_claims"
            )

        elif mode == "stale-record":

            changes["record"] = replace(
                case["record"],
                reason="Substituted record",
            )

        elif mode == "stale-generation":

            context = case["context"]

            changes["context"] = replace(
                context,
                component_generation=(
                    context.component_generation + 1
                ),
            )

        with pytest.raises(expected):

            execute(case, **changes)

        assert case["engine"].inventory() == ()

    finally:

        if connection.in_transaction:

            connection.rollback()

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

    _assert_database_integrity(connection)


def test_duplicate_request_denied(engine_case):

    case = engine_case
    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        first = execute(case)

        with pytest.raises(
            PermissionError,
            match="already attempted",
        ):

            execute(case)

        assert case["engine"].inventory() == (
            first,
        )

    finally:

        connection.rollback()


def test_conflicting_interval_denied(engine_case):

    case = engine_case
    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        first = execute(case)

        different = build_orchestration_request(
            **case["arguments"],
            actor_id="laboratory-orchestrator",
            request_nonce="different-request",
        )

        intent = build_execution_intent(
            different,
            **case["arguments"],
        )

        with pytest.raises(
            PermissionError,
            match="interval already occupied",
        ):

            execute(
                case,
                request=different,
                intent=intent,
            )

        assert case["engine"].inventory() == (
            first,
        )

    finally:

        connection.rollback()


def test_uncertain_dispatch_blocks_retry(
    engine_case,
    monkeypatch,
):

    case = engine_case
    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    calls = []

    def injected_failure(*args, **kwargs):

        calls.append(True)

        raise RuntimeError(
            "Controlled validator interruption"
        )

    monkeypatch.setattr(
        orchestration_engine,
        "validate_durable_quarantine_context",
        injected_failure,
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            RuntimeError,
            match="Controlled validator interruption",
        ):

            execute(case)

        result = case["engine"].get_result(
            case["request"].request_id
        )

        assert result.outcome is (
            OrchestrationOutcome.UNCERTAIN
        )

        assert result.artifact_id is None

        with pytest.raises(PermissionError):

            execute(case)

        assert calls == [True]

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()

    assert case["engine"].get_result(
        case["request"].request_id
    ) == result


@pytest.mark.parametrize("mode", [
    "wrong-input",
    "expired-request",
    "substituted-intent",
    "different-deployment",
])
def test_invalid_dispatch_prerequisites(
    engine_case,
    mode,
):

    case = engine_case
    connection = case["connection"]

    changes = {}

    if mode == "wrong-input":

        changes["payload"] = object()

    elif mode == "expired-request":

        changes["assessment_time"] = (
            case["request"].expires_at
        )

    elif mode == "substituted-intent":

        request = build_orchestration_request(
            **case["arguments"],
            actor_id="laboratory-orchestrator",
            request_nonce="other-nonce",
        )

        changes["intent"] = build_execution_intent(
            request,
            **case["arguments"],
        )

    else:

        # Preserve the valid quarantine plan and its resource
        # bindings. Construct an independently valid orchestration
        # request for another deployment so that the engine itself
        # must reject the cross-deployment dispatch.

        arguments = dict(case["arguments"])

        arguments["policy"] = replace(
            arguments["policy"],
            deployment_id="other-deployment",
        )

        request = build_orchestration_request(
            **arguments,
            actor_id="laboratory-orchestrator",
            request_nonce="other-deployment-request",
        )

        intent = build_execution_intent(
            request,
            **arguments,
        )

        assert request.deployment_id != (
            case["payload"].plan.deployment_id
        )

        changes.update({
            "policy": arguments["policy"],
            "request": request,
            "intent": intent,
        })

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            (ValueError, PermissionError)
        ):

            execute(case, **changes)

        assert case["engine"].inventory() == ()

    finally:

        connection.rollback()


def test_unsupported_lifecycle_dispatch(
    orchestration_case,
):

    original = orchestration_case

    connection = original["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        record = _persist_lifecycle(
            original["store"],
            connection,
            original["record"],
            sequence=1,
            target=RemediationState.QUARANTINED,
        )

        case = prepare(
            dict(
                original,
                record=record,
                assessment_time=datetime.now(timezone.utc),
            ),
            object(),
            2,
        )

        assert case["request"].action is (
            OrchestrationAction
            .ASSESS_EVIDENCE_PRESERVATION
        )

        before = _evidence_persistence_inventory(
            connection
        )

        with pytest.raises(
            PermissionError,
            match="No compatible laboratory validator",
        ):

            execute(case)

        assert case["engine"].inventory() == ()

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()


def test_operational_result_denial(engine_case):

    case = engine_case
    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = execute(case)

        with pytest.raises(PermissionError):

            authorize_operational_orchestration_result(
                result
            )

        with pytest.raises(PermissionError):

            replace(
                result,
                mode=IsolationMode.ENFORCEMENT,
            )

        with pytest.raises(FrozenInstanceError):

            result.artifact_id = None

    finally:

        connection.rollback()


def test_post_dispatch_context_revalidation(
    engine_case,
    monkeypatch,
):

    case = engine_case
    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    original = (
        orchestration_engine
        .validate_durable_orchestration_intent
    )

    calls = []

    def validate_then_interrupt(*args, **kwargs):

        result = original(*args, **kwargs)

        calls.append(True)

        if len(calls) == 2:

            raise PermissionError(
                "Controlled post-dispatch context change"
            )

        return result

    monkeypatch.setattr(
        orchestration_engine,
        "validate_durable_orchestration_intent",
        validate_then_interrupt,
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            PermissionError,
            match="Controlled post-dispatch context change",
        ):

            execute(case)

        assert calls == [True, True]

        result = case["engine"].get_result(
            case["request"].request_id
        )

        assert result.outcome is (
            OrchestrationOutcome.UNCERTAIN
        )

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()
