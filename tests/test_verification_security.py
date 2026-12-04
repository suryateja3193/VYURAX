"""Integrated security regressions for ACRR authenticated evidence.

All databases, identities, signing keys and evidence artifacts used
here are controlled laboratory fixtures.

These tests do not establish production operational independence,
administrative policy provenance or power-loss durability.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from threading import Barrier

import pytest

from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core import verification_binding

from backend.app.core.event_store import EventStore

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
)

from backend.app.models.acrr_models import VerificationType

from test_operation_ownership import (
    database,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)

from test_verification_binding import (
    binding_case,
    make_evidence,
    persist,
    commit_evidence,
    validate_run,
    install_complete_run,
)


@pytest.mark.parametrize("mode", [
    "identical",
    "same-category",
    "independent-categories",
])
def test_authenticated_concurrent_submissions(
    binding_case, mode
):
    case = binding_case

    first, first_raw = make_evidence(case)

    if mode == "identical":
        second, second_raw = first, first_raw

    elif mode == "same-category":
        second, second_raw = make_evidence(
            case,
            verification_id="different-evidence-id",
        )

    else:
        second, second_raw = make_evidence(
            case,
            category=VerificationType.SOFTWARE_INTEGRITY,
        )

    barrier = Barrier(2)

    def submit(evidence, raw):
        with closing(case["store"]._connect()) as connection:

            thread_case = dict(
                case,
                connection=connection,
            )

            barrier.wait(timeout=10)

            connection.execute("BEGIN IMMEDIATE")

            try:
                persisted = persist(
                    thread_case,
                    evidence,
                    raw,
                )

                connection.commit()

                return "accepted", persisted.verification_id

            except (
                ValueError,
                PermissionError,
                RuntimeError,
            ) as exc:

                connection.rollback()

                if "already exists" not in str(exc):
                    raise

                return "duplicate", evidence.verification_id

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = (
            executor.submit(
                submit, first, first_raw
            ),
            executor.submit(
                submit, second, second_raw
            ),
        )

        outcomes = [
            future.result(timeout=30)
            for future in futures
        ]

    results = case["store"].get_verification_evidence(
        case["record"].remediation_id
    )

    accepted = [
        identity
        for status, identity in outcomes
        if status == "accepted"
    ]

    duplicates = [
        identity
        for status, identity in outcomes
        if status == "duplicate"
    ]

    if mode == "independent-categories":
        assert len(accepted) == 2
        assert not duplicates
        assert len(results) == 2

    else:
        assert len(accepted) == 1
        assert len(duplicates) == 1
        assert len(results) == 1

    assert {
        item.verification_id
        for item in results
    } == set(accepted)

    _assert_database_integrity(case["connection"])


def test_authenticated_reader_isolation_and_rollback(
    binding_case
):
    case = binding_case

    evidence, raw = make_evidence(case)

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:
        assert persist(
            case, evidence, raw
        ) == evidence

        assert case["store"].get_verification_evidence(
            case["record"].remediation_id
        ) == ()

        current_rows = connection.execute(
            """
            SELECT COUNT(*)
            FROM remediation_verification_evidence
            WHERE remediation_id = ?
            """,
            (case["record"].remediation_id,),
        ).fetchone()[0]

        assert current_rows == 1

    finally:
        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert case["store"].get_verification_evidence(
        case["record"].remediation_id
    ) == ()

    assert commit_evidence(
        case, evidence, raw
    ) == evidence

    assert case["store"].get_verification_evidence(
        case["record"].remediation_id
    ) == (evidence,)

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "revoked",
    "disabled",
    "changed-public-key",
])
def test_complete_run_reauthenticates_current_registry(
    binding_case, mode
):
    case = binding_case

    artifacts = install_complete_run(case)

    original_registry = case["registry"]

    verifier = original_registry.verifiers[0]

    credential = original_registry.credentials[0]

    if mode == "revoked":
        credential = replace(
            credential,
            revoked_at=datetime.now(timezone.utc),
        )

    elif mode == "disabled":
        verifier = replace(
            verifier,
            enabled=False,
        )

    else:
        replacement_key = (
            Ed25519PrivateKey.generate()
        )

        replacement_public_key = (
            replacement_key.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        )

        credential = replace(
            credential,
            public_key=replacement_public_key,
        )

    changed_registry = VerificationAuthorityRegistry(
        (verifier,),
        (credential,),
    )

    changed_case = dict(
        case,
        registry=changed_registry,
    )

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:
        assert len(
            validate_run(case, artifacts)
        ) == 6

        changes_before = connection.total_changes

        with pytest.raises(PermissionError):
            validate_run(changed_case, artifacts)

        assert (
            connection.total_changes
            == changes_before
        )

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:
        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    _assert_database_integrity(connection)


def test_legacy_evidence_cannot_satisfy_authenticated_run(
    binding_case
):
    case = binding_case

    connection = case["connection"]

    artifacts = {}

    categories = tuple(VerificationType)

    for category in categories[:-1]:

        evidence, raw = make_evidence(
            case,
            category=category,
        )

        commit_evidence(case, evidence, raw)

        artifacts[evidence.verification_id] = raw

    evidence, raw = make_evidence(
        case,
        category=categories[-1],
    )

    unauthenticated = replace(
        evidence,
        attestation="legacy-unauthenticated-evidence",
    )

    connection.execute("BEGIN IMMEDIATE")

    try:
        persisted = case["store"]._persist_verification_evidence(
            connection,
            expected_record=case["record"],
            expected_sequence=case["lifecycle_sequence"],
            evidence=unauthenticated,
            context=case["context"],
            expected_verification_run_id=(
                unauthenticated.verification_run_id
            ),
            expected_configuration_digest=(
                case["policy"].configuration_digest
            ),
        )

        assert persisted == unauthenticated

        connection.commit()

    except BaseException:
        connection.rollback()
        raise

    artifacts[unauthenticated.verification_id] = raw

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:
        structural_results = (
            case["store"]._validate_complete_verification_run(
                connection,
                expected_record=case["record"],
                expected_sequence=case["lifecycle_sequence"],
                context=case["context"],
                expected_verification_run_id=(
                    unauthenticated.verification_run_id
                ),
                expected_configuration_digest=(
                    case["policy"].configuration_digest
                ),
            )
        )

        assert len(structural_results) == 6

        changes_before = connection.total_changes

        with pytest.raises(
            PermissionError,
            match="Malformed Ed25519",
        ):
            validate_run(case, artifacts)

        assert (
            connection.total_changes
            == changes_before
        )

    finally:
        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    _assert_database_integrity(connection)


def test_authenticated_submission_rejects_generation_drift(
    binding_case
):
    case = binding_case

    evidence, raw = make_evidence(case)

    connection = case["connection"]

    original = _evidence_persistence_inventory(
        connection
    )

    connection.execute("BEGIN IMMEDIATE")

    try:
        changed = connection.execute(
            """
            UPDATE security_components
            SET component_generation =
                component_generation + 1
            WHERE component_id = ?
            """,
            (case["record"].component_id,),
        )

        assert changed.rowcount == 1

        drifted = _evidence_persistence_inventory(
            connection
        )

        with pytest.raises(
            (
                PermissionError,
                ValueError,
                RuntimeError,
            )
        ):
            persist(case, evidence, raw)

        assert (
            _evidence_persistence_inventory(connection)
            == drifted
        )

    finally:
        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == original
    )

    assert commit_evidence(
        case, evidence, raw
    ) == evidence

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "authentication-failure",
    "evidence-expiration",
])
def test_authenticated_persistence_final_check_is_atomic(
    binding_case, monkeypatch, mode
):
    case = binding_case

    evidence, raw = make_evidence(case)

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    original_authenticate = (
        verification_binding.authenticate_verification_evidence
    )

    calls = []

    def controlled_authentication(*args, **kwargs):

        calls.append(kwargs["assessment_time"])

        if len(calls) == 2:

            count = connection.execute(
                """
                SELECT COUNT(*)
                FROM remediation_verification_evidence
                WHERE verification_id = ?
                """,
                (evidence.verification_id,),
            ).fetchone()[0]

            assert count == 1

            if mode == "authentication-failure":
                raise PermissionError(
                    "Controlled final authentication failure."
                )

            kwargs["assessment_time"] = (
                evidence.expires_at
            )

        return original_authenticate(*args, **kwargs)

    connection.execute("BEGIN IMMEDIATE")

    try:
        with monkeypatch.context() as patch:

            patch.setattr(
                verification_binding,
                "authenticate_verification_evidence",
                controlled_authentication,
            )

            with pytest.raises(PermissionError):
                persist(case, evidence, raw)

        assert len(calls) == 2

        assert connection.in_transaction

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        connection.commit()

    except BaseException:
        connection.rollback()
        raise

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert case["store"].get_verification_evidence(
        case["record"].remediation_id
    ) == ()

    assert commit_evidence(
        case, evidence, raw
    ) == evidence

    _assert_database_integrity(connection)


def test_authenticated_run_reopened_event_store(
    binding_case
):
    case = binding_case

    artifacts = install_complete_run(case)

    connection = case["connection"]

    original_results = (
        case["store"].get_verification_evidence(
            case["record"].remediation_id
        )
    )

    assert len(original_results) == 6

    database_path = next(
        row[2]
        for row in connection.execute(
            "PRAGMA database_list"
        )
        if row[1] == "main"
    )

    assert database_path

    reopened = EventStore(database_path)

    assert reopened is not case["store"]

    assert reopened.get_verification_evidence(
        case["record"].remediation_id
    ) == original_results

    with closing(reopened._connect()) as new_connection:

        reopened_case = dict(
            case,
            store=reopened,
            connection=new_connection,
        )

        before = _evidence_persistence_inventory(
            new_connection
        )

        new_connection.execute("BEGIN IMMEDIATE")

        try:
            changes_before = new_connection.total_changes

            authenticated = validate_run(
                reopened_case,
                artifacts,
            )

            assert len(authenticated) == 6

            assert set(authenticated) == set(
                original_results
            )

            assert (
                new_connection.total_changes
                == changes_before
            )

        finally:
            new_connection.rollback()

        assert (
            _evidence_persistence_inventory(
                new_connection
            ) == before
        )

        _assert_database_integrity(
            new_connection
        )
