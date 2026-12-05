"""Permanent laboratory reintegration integration regression."""

from dataclasses import replace

import pytest

from backend.app.core.forensic_evidence import CustodyAction

from backend.app.core.reintegration_execution import (
    SimulatedReintegrationAdapter,
    authorize_operational_reintegration_execution,
)

from backend.app.core.reintegration_integration import (
    reconcile_uncertain_reintegration,
    validate_current_reintegration_context,
    validate_durable_reintegration_result,
    validate_simulated_reintegration_receipt,
)

from backend.app.models.acrr_models import RemediationState

from test_quarantine_policy import quarantine_case
from test_forensic_evidence import evidence_case
from test_remediation_execution import remediation_case
from test_remediation_integration import durable_remediation_case
from test_assessment_policy import assessment_case

from test_assessment_integration import (
    authenticated_case,
    durable_authenticated_case,
)

from test_reintegration_policy import (
    reintegration_case,
    plan_arguments,
)

from test_reintegration_execution import (
    execution_case,
    authorization,
    execute,
)

from test_operation_ownership import (
    database,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)


@pytest.fixture
def durable_reintegration_case(
    durable_authenticated_case,
):
    """Reuse accepted laboratory fixtures with a durable baseline."""

    prepared = reintegration_case.__wrapped__(
        durable_authenticated_case
    )

    case = execution_case.__wrapped__(
        prepared
    )

    case["authorization"] = authorization(case)

    case["reintegration_before"] = (
        case["reintegration_adapter"].snapshot()
    )

    return case


def current_arguments(case):

    return {
        **plan_arguments(case),
        "repository": case["repository"],
        "remediation_adapter": case["adapter"],
        "remediation_before": case["before"],
    }


def validate_context(case, **changes):

    arguments = current_arguments(case)
    arguments.update(changes)

    return validate_current_reintegration_context(
        case["store"],
        case["connection"],
        case["plan"],
        case["authorization"],
        **arguments,
    )


def validate_result(case, receipt, **changes):

    arguments = current_arguments(case)

    arguments.update({
        "adapter": case["reintegration_adapter"],
        "expected_before": case["reintegration_before"],
    })

    arguments.update(changes)

    return validate_durable_reintegration_result(
        case["store"],
        case["connection"],
        case["plan"],
        case["authorization"],
        receipt,
        **arguments,
    )


def reconcile(case):

    return reconcile_uncertain_reintegration(
        case["store"],
        case["connection"],
        record=case["record"],
        lifecycle_sequence=5,
        actor_id="reintegration-reconciliation-operator",
        reason="Laboratory reintegration outcome uncertain",
    )


def test_durable_reintegration_result_is_read_only(
    durable_reintegration_case,
):

    case = durable_reintegration_case
    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        assert validate_context(case) == case["authorization"]

        receipt = execute(
            case,
            case["authorization"],
        )

        assert validate_result(
            case,
            receipt,
        ) == receipt

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        with pytest.raises(PermissionError):

            authorize_operational_reintegration_execution(
                receipt
            )

        connection.commit()

    except BaseException:

        connection.rollback()
        raise

    assert case["store"].get_remediation_record(
        case["record"].remediation_id
    ) == case["record"]

    assert case["record"].state is RemediationState.VERIFYING

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "wrong-plan",
    "wrong-authorization",
    "wrong-inventory",
    "changed-protected-resource",
])
def test_reintegration_receipt_substitution(
    durable_reintegration_case,
    mode,
):

    case = durable_reintegration_case

    receipt = execute(
        case,
        case["authorization"],
    )

    observed = case["reintegration_adapter"].snapshot()

    if mode == "wrong-plan":

        receipt = replace(
            receipt,
            plan_id="f" * 64,
        )

    elif mode == "wrong-authorization":

        receipt = replace(
            receipt,
            authorization_id="f" * 64,
        )

    elif mode == "wrong-inventory":

        receipt = replace(
            receipt,
            after_inventory_digest="f" * 64,
        )

    else:

        observed = tuple(
            replace(
                item,
                configuration_digest="f" * 64,
            )
            if item.resource_id == case["plan"].active_resource_id
            else item
            for item in observed
        )

    with pytest.raises(PermissionError):

        validate_simulated_reintegration_receipt(
            case["plan"],
            case["authorization"],
            receipt,
            expected_before=case["reintegration_before"],
            observed_after=observed,
            assessment_time=case["assessment_time"],
        )


def test_stale_forensic_checkpoint_denies_reintegration(
    durable_reintegration_case,
):

    case = durable_reintegration_case

    connection = case["connection"]

    checkpoint = (
        case["remediation_plan"].evidence_checkpoints[0]
    )

    preserved = case["repository"].read(
        checkpoint.artifact_id,
        expected_head=checkpoint.custody_head,
    )

    custodian = preserved.custody[-1].custodian_id

    case["repository"].append_custody(
        checkpoint.artifact_id,
        expected_head=checkpoint.custody_head,
        action=CustodyAction.VERIFIED,
        actor_id=custodian,
        custodian_id=custodian,
    )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            (PermissionError, RuntimeError)
        ):

            validate_context(case)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()

    assert case["reintegration_adapter"].get_receipt(
        case["plan"].plan_id
    ) is None


def test_missing_current_reintegration_receipt(
    durable_reintegration_case,
):

    case = durable_reintegration_case

    receipt = execute(
        case,
        case["authorization"],
    )

    restarted = SimulatedReintegrationAdapter(
        case["reintegration_adapter"].snapshot()
    )

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            PermissionError,
            match="Current reintegration receipt",
        ):

            validate_result(
                case,
                receipt,
                adapter=restarted,
            )

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()


@pytest.mark.parametrize("mode", [
    "no-transaction",
    "foreign-keys-disabled",
])
def test_reintegration_transaction_boundary(
    durable_reintegration_case,
    mode,
):

    case = durable_reintegration_case
    connection = case["connection"]

    if mode == "foreign-keys-disabled":

        connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(RuntimeError):

            validate_context(case)

    finally:

        if connection.in_transaction:

            connection.rollback()

        connection.execute("PRAGMA foreign_keys = ON")


@pytest.mark.parametrize("mode", [
    "commit",
    "rollback",
])
def test_uncertain_reintegration_retains_fencing_and_ownership(
    durable_reintegration_case,
    mode,
):

    case = durable_reintegration_case

    connection = case["connection"]

    receipt = execute(
        case,
        case["authorization"],
    )

    before = _evidence_persistence_inventory(connection)

    forensic_before = tuple(
        case["repository"].read(
            item.artifact_id,
            expected_head=item.custody_head,
        )
        for item in case["remediation_plan"].evidence_checkpoints
    )

    simulated_before = case["reintegration_adapter"].snapshot()

    connection.execute("BEGIN IMMEDIATE")

    try:

        assert validate_result(
            case,
            receipt,
        ) == receipt

        uncertain = reconcile(case)

        assert uncertain.state is (
            RemediationState.REQUIRES_RECONCILIATION
        )

        assert uncertain.failure_reason.startswith(
            "Reintegration uncertainty:"
        )

        after = _evidence_persistence_inventory(connection)

        for table in before:

            if table not in (
                "remediation_journal",
                "remediation_state_history",
            ):

                assert before[table] == after[table], table

        if mode == "commit":

            connection.commit()

        else:

            connection.rollback()

    except BaseException:

        connection.rollback()
        raise

    expected = (
        uncertain
        if mode == "commit"
        else case["record"]
    )

    assert case["store"].get_remediation_record(
        expected.remediation_id
    ) == expected

    if mode == "rollback":

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    else:

        connection.execute("BEGIN IMMEDIATE")

        try:

            with pytest.raises(PermissionError):

                validate_result(case, receipt)

        finally:

            connection.rollback()

    assert case["reintegration_adapter"].snapshot() == (
        simulated_before
    )

    assert forensic_before == tuple(
        case["repository"].read(
            item.artifact_id,
            expected_head=item.custody_head,
        )
        for item in case["remediation_plan"].evidence_checkpoints
    )

    with pytest.raises(PermissionError):

        authorize_operational_reintegration_execution(
            receipt
        )

    _assert_database_integrity(connection)
