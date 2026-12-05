"""Permanent transactional approval regression tests."""

import hashlib

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core.approval_authority import (
    ApprovalAuthorityRegistry,
    ApprovalCredential,
    TrustedApprovalOperator,
)

from backend.app.core.approval_attestation import (
    aggregate_verification_evidence_digest,
    canonical_approval_payload,
)

from backend.app.core.approval_transactions import (
    prepare_approval_interval,
    persist_authenticated_approval,
    read_approval,
    revoke_approval,
    consume_authenticated_approval,
)

from backend.app.models.acrr_models import (
    ApprovalDecision,
    ReintegrationApproval,
    RemediationState,
)

from test_operation_ownership import (
    database,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)

from test_verification_binding import (
    binding_case,
    install_complete_run,
)


def sign(case, approval):

    return replace(
        approval,
        authorization_proof=case["approval_key"].sign(
            canonical_approval_payload(approval)
        ).hex(),
    )


def prepare(case):

    return prepare_approval_interval(
        case["store"],
        case["connection"],
        record=case["record"],
        context=case["context"],
        lifecycle_sequence=case["lifecycle_sequence"],
        verification_registry=case["registry"],
        policy=case["policy"],
        evidence_artifacts=case["artifacts"],
        actor_id="approval-coordinator",
        reason="Complete authenticated verification",
    )


def binding(case):

    return {
        "record": case["approval_record"],
        "context": case["context"],
        "lifecycle_sequence": (
            case["lifecycle_sequence"] + 1
        ),
        "policy": case["policy"],
        "approval_registry": case["approval_registry"],
        "verification_registry": case["registry"],
        "evidence_artifacts": case["artifacts"],
        "conflicting_principal_ids": frozenset({
            "remediation-executor",
        }),
    }


def persist(case, approval=None, **changes):

    arguments = binding(case)

    arguments.update(changes)

    return persist_authenticated_approval(
        case["store"],
        case["connection"],
        approval=(
            case["approval"]
            if approval is None
            else approval
        ),
        **arguments,
    )


def consume(case, approval=None, **changes):

    arguments = binding(case)

    arguments.update(changes)

    return consume_authenticated_approval(
        case["store"],
        case["connection"],
        expected_approval=(
            case["approval"]
            if approval is None
            else approval
        ),
        actor_id="reintegration-coordinator",
        **arguments,
    )


def revoke(case, approval=None):

    return revoke_approval(
        case["store"],
        case["connection"],
        expected_approval=(
            case["approval"]
            if approval is None
            else approval
        ),
    )


def read(case):

    return read_approval(
        case["store"],
        case["connection"],
        case["approval"].approval_id,
    )


@pytest.fixture
def prepared_approval_case(binding_case):

    case = binding_case

    case["artifacts"] = install_complete_run(case)

    return case


@pytest.fixture
def transaction_case(prepared_approval_case):

    case = prepared_approval_case

    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        approval_record = prepare(case)

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    case["approval_record"] = approval_record

    evidence = case["store"].get_verification_evidence(
        approval_record.remediation_id
    )

    assert len(evidence) == 6

    key = Ed25519PrivateKey.generate()

    now = datetime.now(timezone.utc)

    operator = TrustedApprovalOperator(
        operator_id="independent-approval-operator",
        principal_id="independent-approval-principal",
        controlled_component_ids=frozenset(),
        allowed_deployments=frozenset({
            case["policy"].deployment_id,
        }),
        allowed_formations=frozenset({
            approval_record.formation,
        }),
        allowed_layers=frozenset({
            approval_record.layer_id,
        }),
        allowed_policy_versions=frozenset({
            approval_record.policy_version,
        }),
        allowed_decisions=frozenset(ApprovalDecision),
    )

    credential = ApprovalCredential(
        key_id="independent-approval-key",
        operator_id=operator.operator_id,
        public_key=key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        ),
        valid_from=now - timedelta(minutes=1),
        expires_at=now + timedelta(minutes=30),
    )

    case["approval_key"] = key

    case["approval_registry"] = (
        ApprovalAuthorityRegistry(
            (operator,),
            (credential,),
        )
    )

    approval = ReintegrationApproval(
        approval_id="transactional-approval",
        remediation_id=approval_record.remediation_id,
        verification_run_id=evidence[0].verification_run_id,
        component_id=approval_record.component_id,
        active_component_id=approval_record.active_component_id,
        operator_id=operator.operator_id,
        decision=ApprovalDecision.APPROVED,
        component_generation=(
            approval_record.component_generation
        ),
        active_component_generation=(
            approval_record.active_component_generation
        ),
        strategy_generation=(
            approval_record.strategy_generation
        ),
        configuration_digest=(
            case["policy"].configuration_digest
        ),
        evidence_digest=(
            aggregate_verification_evidence_digest(evidence)
        ),
        policy_version=approval_record.policy_version,
        authorization_key_id=credential.key_id,
        authorization_proof="unsigned",
        approved_at=now,
        expires_at=min(
            now + timedelta(minutes=5),
            *(item.expires_at for item in evidence),
        ),
        reason="Controlled reintegration approval",
    )

    case["approval"] = sign(case, approval)

    return case


def commit_approval(case):

    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = persist(case)

        connection.commit()

        return result

    except BaseException:

        connection.rollback()

        raise


def test_prepare_authenticated_approval_interval(
    prepared_approval_case,
):

    case = prepared_approval_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        updated = prepare(case)

        assert (
            updated.state
            is RemediationState.AWAITING_APPROVAL
        )

        assert updated.component_generation == (
            case["record"].component_generation
        )

        connection.rollback()

    except BaseException:

        connection.rollback()

        raise

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert case["store"].get_remediation_record(
        updated.remediation_id
    ) == case["record"]

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "missing-artifact",
    "tampered-artifact",
    "stale-sequence",
])
def test_prepare_approval_rejects_invalid_verification(
    prepared_approval_case, mode,
):

    case = prepared_approval_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    if mode == "stale-sequence":

        case["lifecycle_sequence"] += 1

    else:

        identity = next(iter(case["artifacts"]))

        if mode == "missing-artifact":

            del case["artifacts"][identity]

        else:

            case["artifacts"][identity] += b"tampered"

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(PermissionError):

            prepare(case)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()


@pytest.mark.parametrize("decision", list(ApprovalDecision))
def test_authenticated_approval_persistence(
    transaction_case, decision,
):

    case = transaction_case

    approval = sign(
        case,
        replace(case["approval"], decision=decision),
    )

    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        assert persist(case, approval) == approval

        assert read(case) == approval

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert case["store"].get_remediation_record(
        approval.remediation_id
    ) == case["approval_record"]

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "invalid-signature",
    "incorrect-aggregate",
    "stale-sequence",
    "wrong-run",
    "conflicting-actor",
    "missing-artifact",
])
def test_approval_persistence_rejects_invalid_binding(
    transaction_case, mode,
):

    case = transaction_case

    approval = case["approval"]

    changes = {}

    if mode == "invalid-signature":

        approval = replace(
            approval,
            authorization_proof="0" * 128,
        )

    elif mode == "incorrect-aggregate":

        approval = sign(
            case,
            replace(
                approval,
                evidence_digest="f" * 64,
            ),
        )

    elif mode == "stale-sequence":

        changes["lifecycle_sequence"] = (
            case["lifecycle_sequence"]
        )

    elif mode == "wrong-run":

        approval = sign(
            case,
            replace(
                approval,
                verification_run_id="other-run",
            ),
        )

    elif mode == "conflicting-actor":

        changes["conflicting_principal_ids"] = frozenset({
            approval.operator_id,
        })

    else:

        changes["evidence_artifacts"] = {}

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(PermissionError):

            persist(case, approval, **changes)

        assert read(case) is None

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()


@pytest.mark.parametrize("mode", [
    "same-id",
    "different-id",
    "opposite-decision",
])
def test_one_decision_per_verification_run(
    transaction_case, mode,
):

    case = transaction_case

    commit_approval(case)

    approval = case["approval"]

    if mode == "different-id":

        approval = sign(
            case,
            replace(
                approval,
                approval_id="other-approval",
            ),
        )

    elif mode == "opposite-decision":

        approval = sign(
            case,
            replace(
                approval,
                approval_id="rejection",
                decision=ApprovalDecision.REJECTED,
            ),
        )

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(PermissionError):

            persist(case, approval)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()


def test_approval_persistence_caller_rollback(
    transaction_case,
):

    case = transaction_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        persist(case)

        assert read(case) == case["approval"]

    finally:

        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert commit_approval(case) == case["approval"]


def test_single_use_consumption_preserves_component_trust(
    transaction_case,
):

    case = transaction_case

    commit_approval(case)

    connection = case["connection"]

    components_before = tuple(
        tuple(row)
        for row in connection.execute(
            "SELECT * FROM security_components "
            "ORDER BY component_id"
        )
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        consumed, updated = consume(case)

        assert consumed.consumed_at is not None

        assert consumed.revoked_at is None

        assert (
            updated.state
            is RemediationState.REINTEGRATING
        )

        assert read(case) == consumed

        assert tuple(
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM security_components "
                "ORDER BY component_id"
            )
        ) == components_before

        with pytest.raises(PermissionError):

            consume(case)

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert case["store"].get_remediation_record(
        updated.remediation_id
    ) == updated

    _assert_database_integrity(connection)


def test_consumption_caller_rollback(
    transaction_case,
):

    case = transaction_case

    commit_approval(case)

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        consumed, updated = consume(case)

        assert consumed.consumed_at is not None

        assert (
            updated.state
            is RemediationState.REINTEGRATING
        )

    finally:

        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert case["store"].get_remediation_record(
        updated.remediation_id
    ) == case["approval_record"]


def test_revoked_approval_cannot_be_consumed(
    transaction_case,
):

    case = transaction_case

    commit_approval(case)

    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        revoked = revoke(case)

        assert revoked.revoked_at is not None

        assert revoked.consumed_at is None

        assert read(case) == revoked

        with pytest.raises(PermissionError):

            consume(case, revoked)

        with pytest.raises(PermissionError):

            revoke(case, revoked)

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert case["store"].get_remediation_record(
        revoked.remediation_id
    ) == case["approval_record"]

    _assert_database_integrity(connection)


def test_revocation_caller_rollback(
    transaction_case,
):

    case = transaction_case

    commit_approval(case)

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        revoked = revoke(case)

        assert revoked.revoked_at is not None

    finally:

        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )


def test_rejected_decision_cannot_be_consumed_or_revoked(
    transaction_case,
):

    case = transaction_case

    case["approval"] = sign(
        case,
        replace(
            case["approval"],
            decision=ApprovalDecision.REJECTED,
        ),
    )

    commit_approval(case)

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(PermissionError):

            consume(case)

        with pytest.raises(PermissionError):

            revoke(case)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()


@pytest.mark.parametrize("mode", [
    "revoked-key",
    "disabled-operator",
    "modified-artifact",
    "generation-drift",
])
def test_consumption_requires_current_security_state(
    transaction_case, mode,
):

    case = transaction_case

    commit_approval(case)

    connection = case["connection"]

    registry = case["approval_registry"]

    operator = registry.operators[0]

    credential = registry.credentials[0]

    changes = {}

    connection.execute("BEGIN IMMEDIATE")

    try:

        if mode == "revoked-key":

            credential = replace(
                credential,
                revoked_at=datetime.now(timezone.utc),
            )

        elif mode == "disabled-operator":

            operator = replace(
                operator,
                enabled=False,
            )

        elif mode == "modified-artifact":

            artifacts = dict(case["artifacts"])

            identity = next(iter(artifacts))

            artifacts[identity] += b"tampered"

            changes["evidence_artifacts"] = artifacts

        else:

            connection.execute(
                """
                UPDATE security_components
                SET component_generation =
                    component_generation + 1
                WHERE component_id = ?
                """,
                (case["record"].component_id,),
            )

        changes["approval_registry"] = (
            ApprovalAuthorityRegistry(
                (operator,),
                (credential,),
            )
        )

        before = _evidence_persistence_inventory(connection)

        with pytest.raises(PermissionError):

            consume(case, **changes)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        connection.rollback()


def test_approval_operations_require_active_transaction(
    transaction_case,
):

    case = transaction_case

    assert not case["connection"].in_transaction

    for operation in (
        persist,
        read,
        revoke,
        consume,
    ):

        with pytest.raises(RuntimeError):

            operation(case)
