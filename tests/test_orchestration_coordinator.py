"""Controlled laboratory handoff and startup integration."""

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend.app.core.event_store import EventStore

from backend.app.core.operation_ownership import (
    require_operation_claims,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
)

from backend.app.core.orchestration_policy import (
    LaboratoryOrchestrationPolicy,
    OrchestrationAction,
    build_orchestration_request,
    build_execution_intent,
)

from backend.app.core.orchestration_journal import (
    LaboratoryOrchestrationJournal,
    JournalState,
)

from backend.app.core.orchestration_coordinator import (
    LaboratoryOrchestrationCoordinator,
    derive_handoff_id,
    authorize_operational_handoff,
)

from backend.app.models.acrr_models import RemediationState

from test_operation_ownership import (
    database,
    _install_operational_strategy,
    _ownership_inventory,
    _assert_database_integrity,
)

from test_quarantine_integration import integration_case
from test_orchestration_engine import engine_case

from test_orchestration_journal import (
    journal_case,
    execute,
    reopen,
)


@pytest.fixture
def handoff_case(database):

    connection, formation = database

    _install_operational_strategy(
        connection,
        formation,
    )

    database_path = connection.execute(
        "PRAGMA database_list"
    ).fetchone()[2]

    store = EventStore(database_path)

    context = TrustGenerationContext(
        component_id="target",
        active_component_id="active",
        formation=formation,
        layer_id=1,
        function="external_perimeter_defense",
        component_generation=3,
        active_component_generation=2,
        strategy_generation=1,
        active_strategy_id="strategy",
        strategy_configuration_digest="a" * 64,
        policy_version="laboratory-policy-v1",
    )

    policy = LaboratoryOrchestrationPolicy(
        deployment_id="controlled-laboratory",
        policy_version=context.policy_version,
        permitted_actor_ids=frozenset({
            "laboratory-orchestrator",
        }),
        permitted_formations=frozenset({
            formation,
        }),
        permitted_layers=frozenset({1}),
        permitted_actions=frozenset(
            OrchestrationAction
        ),
    )

    journal = LaboratoryOrchestrationJournal(
        store,
        laboratory_root=Path(database_path).parent,
        initialize=True,
    )

    coordinator = LaboratoryOrchestrationCoordinator(
        journal
    )

    recovery = connection.execute(
        """
        SELECT updated_at FROM recovery_journal
        WHERE recovery_id = 'historical'
        """
    ).fetchone()

    assessment_time = max(
        datetime.now(timezone.utc),
        datetime.fromisoformat(recovery["updated_at"]),
    )

    return {
        "connection": connection,
        "store": store,
        "context": context,
        "policy": policy,
        "journal": journal,
        "coordinator": coordinator,
        "assessment_time": assessment_time,
    }


def prepare(case, **changes):

    arguments = {
        "policy": case["policy"],
        "recovery_id": "historical",
        "context": case["context"],
        "actor_id": "laboratory-orchestrator",
        "assessment_time": case["assessment_time"],
    }

    arguments.update(changes)

    return case["coordinator"].prepare_from_recovery(
        **arguments
    )


def test_handoff_creates_durable_preparation(handoff_case):

    case = handoff_case

    before = _ownership_inventory(case["connection"])

    result = prepare(case)

    assert result.created is True

    assert result.record.state is RemediationState.PREPARED

    assert case["store"].get_remediation_record(
        result.record.remediation_id
    ) == result.record

    history = case["store"].get_remediation_history(
        result.record.remediation_id
    )

    assert len(history) == 1

    with case["journal"]._transaction() as connection:

        require_operation_claims(
            connection,
            "ACRR",
            result.record.remediation_id,
        )

    after = _ownership_inventory(case["connection"])

    for name in (
        "security_components",
        "recovery_journal",
        "defensive_strategy_revisions",
    ):

        assert after[name] == before[name]

    assert case["journal"].inventory() == ()

    _assert_database_integrity(case["connection"])


def test_handoff_idempotent_before_dispatch(handoff_case):

    case = handoff_case

    first = prepare(case)

    before = _ownership_inventory(case["connection"])

    second = prepare(
        case,
        assessment_time=(
            case["assessment_time"]
            + timedelta(seconds=1)
        ),
    )

    assert second.created is False
    assert second.record == first.record

    assert _ownership_inventory(
        case["connection"]
    ) == before


def test_handoff_persists_across_reopen(handoff_case):

    case = handoff_case

    first = prepare(case)

    store = EventStore(case["store"].database_path)

    journal = LaboratoryOrchestrationJournal(
        store,
        laboratory_root=Path(store.database_path).parent,
    )

    coordinator = LaboratoryOrchestrationCoordinator(
        journal
    )

    second = prepare({
        **case,
        "coordinator": coordinator,
    })

    assert second.created is False
    assert second.record == first.record


@pytest.mark.parametrize(
    "kind",
    [
        "missing-recovery",
        "unauthorized-actor",
        "disabled-policy",
        "wrong-layer",
        "wrong-policy",
        "wrong-generation",
        "no-quarantine-scope",
        "pre-recovery-time",
    ],
)
def test_invalid_handoff_denied(handoff_case, kind):

    case = handoff_case

    before = _ownership_inventory(case["connection"])

    changes = {}

    if kind == "missing-recovery":

        changes["recovery_id"] = "unknown-recovery"

    elif kind == "unauthorized-actor":

        changes["actor_id"] = "unapproved-actor"

    elif kind == "disabled-policy":

        changes["policy"] = replace(
            case["policy"],
            enabled=False,
        )

    elif kind == "wrong-layer":

        changes["policy"] = replace(
            case["policy"],
            permitted_layers=frozenset({2}),
        )

    elif kind == "wrong-policy":

        changes["policy"] = replace(
            case["policy"],
            policy_version="different-policy",
        )

    elif kind == "wrong-generation":

        changes["context"] = replace(
            case["context"],
            component_generation=4,
        )

    elif kind == "no-quarantine-scope":

        changes["policy"] = replace(
            case["policy"],
            permitted_actions=frozenset({
                OrchestrationAction.ASSESS_REMEDIATION,
            }),
        )

    else:

        recovery = case["connection"].execute(
            """
            SELECT updated_at FROM recovery_journal
            WHERE recovery_id = 'historical'
            """
        ).fetchone()

        changes["assessment_time"] = (
            datetime.fromisoformat(recovery["updated_at"])
            - timedelta(seconds=1)
        )

    with pytest.raises(
        (ValueError, PermissionError, RuntimeError)
    ):

        prepare(case, **changes)

    assert _ownership_inventory(
        case["connection"]
    ) == before

    assert case["journal"].inventory() == ()


def test_handoff_rejects_deployment_rebinding(handoff_case):

    case = handoff_case

    first = prepare(case)

    before = _ownership_inventory(case["connection"])

    policy = replace(
        case["policy"],
        deployment_id="different-deployment",
    )

    assert derive_handoff_id(
        policy,
        "historical",
        case["context"],
    ) != first.record.remediation_id

    with pytest.raises(PermissionError):

        prepare(case, policy=policy)

    assert _ownership_inventory(
        case["connection"]
    ) == before


def test_handoff_rejects_missing_claims(handoff_case):

    case = handoff_case

    prepare(case)

    with closing(case["store"]._connect()) as connection:

        connection.execute(
            "DELETE FROM component_operation_claims"
        )

    before = _ownership_inventory(case["connection"])

    with pytest.raises(
        (ValueError, PermissionError, RuntimeError)
    ):

        prepare(case)

    assert _ownership_inventory(
        case["connection"]
    ) == before


def test_handoff_rejects_attempted_interval(handoff_case):

    case = handoff_case

    prepared = prepare(case)

    arguments = {
        "policy": case["policy"],
        "record": prepared.record,
        "context": case["context"],
        "lifecycle_sequence": 1,
        "assessment_time": case["assessment_time"],
    }

    request = build_orchestration_request(
        **arguments,
        request_nonce="handoff-reservation",
        actor_id="laboratory-orchestrator",
    )

    intent = build_execution_intent(
        request,
        **arguments,
    )

    with case["journal"]._transaction() as connection:

        case["journal"]._reserve(
            connection,
            intent,
            case["assessment_time"],
        )

    with pytest.raises(PermissionError):

        prepare(case)

    assert len(case["journal"].inventory()) == 1


def test_startup_empty_journal(handoff_case):

    case = handoff_case

    report = case["coordinator"].recover_startup(
        assessment_time=case["assessment_time"],
    )

    assert report.recovered_request_ids == ()
    assert report.uncertain_request_ids == ()
    assert report.validated_request_ids == ()
    assert len(report.report_id) == 64


@pytest.mark.parametrize(
    "state",
    [JournalState.PREPARED, JournalState.DISPATCHING],
)
def test_startup_recovers_without_replay(journal_case, state):

    case = journal_case

    journal = case["journal"]

    now = case["arguments"]["assessment_time"]

    with journal._transaction() as connection:

        journal._reserve(
            connection,
            case["intent"],
            now,
        )

        if state is JournalState.DISPATCHING:

            journal._transition(
                connection,
                case["request"].request_id,
                JournalState.PREPARED,
                JournalState.DISPATCHING,
                now,
            )

    before = _ownership_inventory(case["connection"])

    coordinator = LaboratoryOrchestrationCoordinator(
        reopen(case)
    )

    report = coordinator.recover_startup(
        assessment_time=now + timedelta(seconds=1),
    )

    identity = case["request"].request_id

    assert report.recovered_request_ids == (identity,)
    assert report.uncertain_request_ids == (identity,)
    assert report.validated_request_ids == ()

    second = coordinator.recover_startup(
        assessment_time=now + timedelta(seconds=2),
    )

    assert second.recovered_request_ids == ()
    assert second.uncertain_request_ids == (identity,)

    with pytest.raises(PermissionError):

        execute(case, reopen(case))

    assert _ownership_inventory(
        case["connection"]
    ) == before


def test_startup_preserves_validated_history(journal_case):

    case = journal_case

    result = execute(case)

    journal = reopen(case)

    before = journal.inventory()

    coordinator = LaboratoryOrchestrationCoordinator(
        journal
    )

    report = coordinator.recover_startup(
        assessment_time=(
            case["arguments"]["assessment_time"]
            + timedelta(seconds=1)
        ),
    )

    assert report.recovered_request_ids == ()
    assert report.uncertain_request_ids == ()
    assert report.validated_request_ids == (
        result.request_id,
    )

    assert journal.inventory() == before


def test_operational_handoff_denied(handoff_case):

    case = handoff_case

    result = prepare(case)

    report = case["coordinator"].recover_startup(
        assessment_time=case["assessment_time"],
    )

    for artifact in (result, report):

        with pytest.raises(PermissionError):

            authorize_operational_handoff(artifact)
