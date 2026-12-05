"""Integrated security regression for laboratory ACRR assessments.

All assessment observations, signing keys and database records
used here are synthetic laboratory fixtures.

No test accesses the original runtime database, inspects real
credentials, performs operational verification, authorizes
reintegration or restores component trust.
"""

import sqlite3

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from threading import Barrier

import pytest

from backend.app.core.assessment_integration import (
    authenticate_laboratory_assessment,
    authorize_operational_verification,
    canonical_laboratory_attestation_payload,
    validate_complete_laboratory_assessment,
)

from backend.app.core.event_store import EventStore

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
)

from backend.app.models.acrr_models import (
    RemediationState,
    VerificationOutcome,
    VerificationType,
)

from test_quarantine_policy import quarantine_case
from test_forensic_evidence import evidence_case
from test_remediation_execution import remediation_case
from test_remediation_integration import durable_remediation_case
from test_assessment_policy import assessment_case

from test_assessment_integration import (
    authenticated_case,
    durable_authenticated_case,
    arguments,
    authenticate,
    complete,
    durable_run,
    reconcile,
    registry_for,
    submit,
)

from test_operation_ownership import (
    database,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)


def assert_protected_state(before, after):

    assert before.keys() == after.keys()

    for table in before:

        if table not in (
            "remediation_journal",
            "remediation_state_history",
        ):

            assert before[table] == after[table], table


def forensic_snapshot(case):

    return tuple(
        case["repository"].read(
            checkpoint.artifact_id,
            expected_head=checkpoint.custody_head,
        )
        for checkpoint in case["checkpoints"]
    )


def test_cross_assessment_replay_rejected(
    authenticated_case,
):

    case = authenticated_case

    assessment, submission = submit(
        case,
        VerificationType.CONFIGURATION_INTEGRITY,
    )

    assert authenticate(
        case,
        assessment,
        submission,
    ) == submission.result

    # An authentic signature for one assessment must not
    # authorize a structurally different assessment identity.

    replacement_id = (
        "f" * 64
        if assessment.remediation_observation_id != "f" * 64
        else "e" * 64
    )

    other = replace(
        assessment,
        remediation_observation_id=replacement_id,
    )

    assert other.assessment_id != assessment.assessment_id

    with pytest.raises(PermissionError):

        authenticate(
            case,
            other,
            submission,
        )

    # Rejection of the substituted context must not invalidate
    # the authentic original laboratory claim.

    assert authenticate(
        case,
        assessment,
        submission,
    ) == submission.result


def test_credential_ownership_substitution(
    authenticated_case,
):

    case = authenticated_case

    assessment, submission = submit(
        case,
        VerificationType.SOFTWARE_INTEGRITY,
    )

    original_verifier = case["verifier"]

    other_verifier = replace(
        original_verifier,
        verifier_id="other-laboratory-verifier",
        principal_id="other-laboratory-principal",
    )

    # The public key remains unchanged, so cryptographic
    # verification alone would not identify this ownership error.

    reassigned = replace(
        case["credential"],
        verifier_id=other_verifier.verifier_id,
    )

    registry = VerificationAuthorityRegistry(
        verifiers=(
            original_verifier,
            other_verifier,
        ),
        credentials=(reassigned,),
    )

    with pytest.raises(
        PermissionError,
        match="Credential belongs to a different verifier",
    ):

        authenticate(
            case,
            assessment,
            submission,
            registry=registry,
        )

    assert authenticate(
        case,
        assessment,
        submission,
    ) == submission.result


def test_valid_signature_cannot_override_recomputed_result(
    authenticated_case,
):

    case = authenticated_case

    assessment, submission = submit(
        case,
        VerificationType.FUNCTIONAL_HEALTH,
    )

    original = submission.result

    assert original.outcome is VerificationOutcome.PASSED

    modified = replace(
        original,
        reference_digest=(
            "f" * 64
            if original.reference_digest != "f" * 64
            else "e" * 64
        ),
    )

    payload = canonical_laboratory_attestation_payload(
        modified,
        key_id=submission.attestation.key_id,
        signed_at=submission.attestation.signed_at,
    )

    signature = case["key"].sign(payload)

    # Demonstrate that the signature itself is genuinely valid.

    case["key"].public_key().verify(
        signature,
        payload,
    )

    substituted = replace(
        submission,
        result=modified,
        attestation=replace(
            submission.attestation,
            result_id=modified.result_id,
            signature=signature,
        ),
    )

    with pytest.raises(
        PermissionError,
        match="Assessment result substitution detected",
    ):

        authenticate(
            case,
            assessment,
            substituted,
        )


def test_revocation_after_signing_denies_current_validation(
    authenticated_case,
):

    case = authenticated_case

    assessment, submission = submit(
        case,
        VerificationType.SECURITY_ASSESSMENT,
    )

    signed_at = submission.attestation.signed_at

    revoked_at = signed_at + timedelta(seconds=1)

    revoked = replace(
        case["credential"],
        revoked_at=revoked_at,
    )

    registry = registry_for(
        case,
        credential=revoked,
    )

    assert revoked_at < assessment.expires_at

    # The signature was created before revocation.

    assert authenticate(
        case,
        assessment,
        submission,
    ) == submission.result

    # The same signed result must no longer authenticate when
    # the supplied current registry establishes revocation.

    with pytest.raises(
        PermissionError,
        match="Verifier credential revoked",
    ):

        authenticate(
            case,
            assessment,
            submission,
            registry=registry,
            assessment_time=revoked_at,
        )


def test_concurrent_verification_reconciliation(
    durable_authenticated_case,
):

    case = durable_authenticated_case

    store = case["store"]

    before = _evidence_persistence_inventory(
        case["connection"]
    )

    forensic_before = forensic_snapshot(case)

    adapter_before = case["adapter"].snapshot()

    barrier = Barrier(2)

    def worker():

        with closing(store._connect()) as connection:

            worker_case = dict(
                case,
                connection=connection,
            )

            barrier.wait(timeout=10)

            connection.execute("BEGIN IMMEDIATE")

            try:

                result = reconcile(worker_case)

                connection.commit()

                return "accepted", result

            except PermissionError as exc:

                connection.rollback()

                assert (
                    "Stale durable remediation snapshot"
                    in str(exc)
                )

                return "denied", None

            except BaseException:

                connection.rollback()

                raise

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(2)
        ]

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    assert sorted(
        status for status, _ in results
    ) == ["accepted", "denied"]

    accepted = next(
        result
        for status, result in results
        if status == "accepted"
    )

    assert accepted.state is (
        RemediationState.REQUIRES_RECONCILIATION
    )

    assert store.get_remediation_record(
        accepted.remediation_id
    ) == accepted

    history = store.get_remediation_history(
        accepted.remediation_id
    )

    assert len(history) == 6

    assert history[-1]["previous_state"] == "VERIFYING"

    assert history[-1]["new_state"] == (
        "REQUIRES_RECONCILIATION"
    )

    assert sum(
        item["new_state"] == "REQUIRES_RECONCILIATION"
        for item in history
    ) == 1

    assert_protected_state(
        before,
        _evidence_persistence_inventory(
            case["connection"]
        ),
    )

    assert forensic_snapshot(case) == forensic_before

    assert case["adapter"].snapshot() == adapter_before

    _assert_database_integrity(case["connection"])


def test_injected_verification_reconciliation_failure(
    durable_authenticated_case,
):

    case = durable_authenticated_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    forensic_before = forensic_snapshot(case)

    adapter_before = case["adapter"].snapshot()

    connection.execute("""
        CREATE TEMP TRIGGER test_assessment_history_failure
        BEFORE INSERT ON remediation_state_history
        WHEN NEW.new_state = 'REQUIRES_RECONCILIATION'
        BEGIN
            SELECT RAISE(
                ABORT,
                'Controlled verification history failure'
            );
        END
    """)

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            sqlite3.IntegrityError,
            match="Controlled verification history failure",
        ):

            reconcile(case)

        assert connection.in_transaction

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        # Even if the caller commits after the injected error,
        # no partial reconciliation mutation may survive.

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    finally:

        connection.execute(
            "DROP TRIGGER test_assessment_history_failure"
        )

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert case["store"].get_remediation_record(
        case["record"].remediation_id
    ) == case["record"]

    assert forensic_snapshot(case) == forensic_before

    assert case["adapter"].snapshot() == adapter_before

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = reconcile(case)

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert result.state is (
        RemediationState.REQUIRES_RECONCILIATION
    )

    assert_protected_state(
        before,
        _evidence_persistence_inventory(connection),
    )

    assert forensic_snapshot(case) == forensic_before

    assert case["adapter"].snapshot() == adapter_before

    _assert_database_integrity(connection)


def test_restart_preserves_verification_uncertainty(
    durable_authenticated_case,
):

    case = durable_authenticated_case

    connection = case["connection"]

    assessment, submissions = complete(case)

    before = _evidence_persistence_inventory(connection)

    forensic_before = forensic_snapshot(case)

    connection.execute("BEGIN IMMEDIATE")

    try:

        run = durable_run(
            case,
            assessment,
            submissions,
        )

        result = reconcile(
            case,
            reason="Verification requires reassessment after restart",
        )

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert result.state is (
        RemediationState.REQUIRES_RECONCILIATION
    )

    database_path = next(
        row[2]
        for row in connection.execute("PRAGMA database_list")
        if row[1] == "main"
    )

    reopened = EventStore(database_path)

    with closing(reopened._connect()) as reopened_connection:

        assert reopened.get_remediation_record(
            result.remediation_id
        ) == result

        history = reopened.get_remediation_history(
            result.remediation_id
        )

        assert len(history) == 6

        assert history[-1]["new_state"] == (
            "REQUIRES_RECONCILIATION"
        )

        worker = dict(
            case,
            store=reopened,
            connection=reopened_connection,
        )

        reopened_connection.execute("BEGIN IMMEDIATE")

        try:

            with pytest.raises(
                PermissionError,
                match="Stale durable remediation snapshot",
            ):

                durable_run(
                    worker,
                    assessment,
                    submissions,
                )

        finally:

            reopened_connection.rollback()

        assert_protected_state(
            before,
            _evidence_persistence_inventory(
                reopened_connection
            ),
        )

        _assert_database_integrity(reopened_connection)

    assert forensic_snapshot(case) == forensic_before

    with pytest.raises(PermissionError):

        authorize_operational_verification(run)


def test_repeated_validation_cannot_authorize_progression(
    durable_authenticated_case,
):

    case = durable_authenticated_case

    connection = case["connection"]

    assessment, submissions = complete(case)

    before = _evidence_persistence_inventory(connection)

    forensic_before = forensic_snapshot(case)

    adapter_before = case["adapter"].snapshot()

    connection.execute("BEGIN IMMEDIATE")

    try:

        first = durable_run(
            case,
            assessment,
            submissions,
        )

        second = durable_run(
            case,
            assessment,
            submissions,
        )

        # Laboratory validation is repeatable and read-only.
        # This explicitly does not claim one-time consumption
        # or a persistent replay-prevention ledger.

        assert first == second

        assert first.run_id == second.run_id

        for value in (
            first,
            second,
            *submissions,
            *(item.result for item in submissions),
        ):

            with pytest.raises(PermissionError):

                authorize_operational_verification(value)

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert case["store"].get_remediation_record(
        case["record"].remediation_id
    ) == case["record"]

    assert case["record"].state is RemediationState.VERIFYING

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert forensic_snapshot(case) == forensic_before

    assert case["adapter"].snapshot() == adapter_before

    _assert_database_integrity(connection)
