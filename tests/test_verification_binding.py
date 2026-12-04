"""Permanent ACRR policy and lifecycle binding regression."""

import hashlib

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from cryptography.hazmat.primitives import serialization

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core.verification_authority import (
    TrustedVerifier,
    VerifierCredential,
    VerificationAuthorityRegistry,
)

from backend.app.core.verification_attestation import (
    canonical_attestation_payload,
)

from backend.app.core.verification_binding import (
    VerificationPolicyBinding,
    derive_verification_run_id,
    persist_authenticated_verification_evidence,
    validate_authenticated_verification_run,
)

from backend.app.models.acrr_models import VerificationType

from test_operation_ownership import (
    database,
    _prepare_evidence_persistence_fixture,
    _verification_evidence_fixture,
    _lifecycle_context,
    _evidence_persistence_inventory,
)


@pytest.fixture
def binding_case(database):

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    context = _lifecycle_context(record)

    now = datetime.now(timezone.utc)

    key = Ed25519PrivateKey.generate()

    public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )

    verifier = TrustedVerifier(
        verifier_id="independent-verifier",
        principal_id="independent-principal",
        controlled_component_ids=frozenset(),
        allowed_categories=frozenset(VerificationType),
        allowed_formations=frozenset({record.formation}),
        allowed_layers=frozenset({record.layer_id}),
    )

    credential = VerifierCredential(
        key_id="independent-key",
        verifier_id=verifier.verifier_id,
        public_key=public_key,
        valid_from=now - timedelta(days=1),
        expires_at=now + timedelta(days=1),
    )

    registry = VerificationAuthorityRegistry(
        (verifier,),
        (credential,),
    )

    policy = VerificationPolicyBinding(
        deployment_id="controlled-deployment",
        policy_version=record.policy_version,
        component_id=record.component_id,
        configuration_digest="c" * 64,
        conflicting_principal_ids=frozenset(),
    )

    return {
        "connection": connection,
        "store": store,
        "record": record,
        "context": context,
        "registry": registry,
        "policy": policy,
        "key": key,
        "lifecycle_sequence": 5,
    }


def make_evidence(
    case,
    category=VerificationType.CONFIGURATION_INTEGRITY,
    **changes,
):
    raw = (
        "controlled-artifact:" + category.value
    ).encode()

    run_id = derive_verification_run_id(
        case["policy"],
        case["record"],
        case["context"],
        lifecycle_sequence=case["lifecycle_sequence"],
    )

    arguments = {
        "verification_id": (
            "authenticated-" + category.value
        ),
        "verification_run_id": run_id,
        "verification_type": category,
        "verifier_id": "independent-verifier",
        "attestation_key_id": "independent-key",
        "configuration_digest": (
            case["policy"].configuration_digest
        ),
        "evidence_digest": hashlib.sha256(raw).hexdigest(),
        "attestation": "unsigned-fixture",
    }

    arguments.update(changes)

    evidence = _verification_evidence_fixture(
        case["record"],
        **arguments,
    )

    evidence = replace(
        evidence,
        attestation=case["key"].sign(
            canonical_attestation_payload(evidence)
        ).hex(),
    )

    return evidence, raw


def persist(case, evidence, raw, **changes):

    arguments = {
        "registry": case["registry"],
        "policy": case["policy"],
        "record": case["record"],
        "context": case["context"],
        "lifecycle_sequence": case["lifecycle_sequence"],
        "evidence": evidence,
        "evidence_bytes": raw,
    }

    arguments.update(changes)

    return persist_authenticated_verification_evidence(
        case["store"],
        case["connection"],
        **arguments,
    )


def commit_evidence(case, evidence, raw):

    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:
        result = persist(case, evidence, raw)

        connection.commit()

    except BaseException:
        connection.rollback()
        raise

    return result


def validate_run(case, artifacts):

    return validate_authenticated_verification_run(
        case["store"],
        case["connection"],
        registry=case["registry"],
        policy=case["policy"],
        record=case["record"],
        context=case["context"],
        lifecycle_sequence=case["lifecycle_sequence"],
        evidence_artifacts=artifacts,
    )


def test_authenticated_evidence_persistence(binding_case):

    case = binding_case

    evidence, raw = make_evidence(case)

    assert commit_evidence(case, evidence, raw) == evidence

    results = case["store"].get_verification_evidence(
        case["record"].remediation_id
    )

    assert results == (evidence,)


def test_authenticated_replay_rejected(binding_case):

    case = binding_case

    evidence, raw = make_evidence(case)

    commit_evidence(case, evidence, raw)

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:
        with pytest.raises(
            (ValueError, PermissionError, RuntimeError),
            match="already exists",
        ):
            persist(case, evidence, raw)

    finally:
        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )


@pytest.mark.parametrize("mode", [
    "wrong-run",
    "wrong-policy",
    "modified-artifact",
    "wrong-sequence",
    "wrong-configuration",
    "conflicting-principal",
])
def test_authenticated_binding_rejects_invalid_submission(
    binding_case, mode
):

    case = binding_case

    evidence, raw = make_evidence(case)

    changes = {}

    if mode == "wrong-run":
        evidence, raw = make_evidence(
            case,
            verification_run_id="unbound-run",
        )

    elif mode == "wrong-policy":
        changes["policy"] = replace(
            case["policy"],
            policy_version="incorrect-policy",
        )

    elif mode == "modified-artifact":
        raw += b"modified"

    elif mode == "wrong-sequence":
        changes["lifecycle_sequence"] = (
            case["lifecycle_sequence"] + 1
        )

    elif mode == "wrong-configuration":
        evidence, raw = make_evidence(
            case,
            configuration_digest="f" * 64,
        )

    else:
        conflicting_policy = replace(
            case["policy"],
            conflicting_principal_ids=frozenset({
                "independent-principal"
            }),
        )

        changed_case = dict(
            case,
            policy=conflicting_policy,
        )

        evidence, raw = make_evidence(changed_case)

        changes["policy"] = conflicting_policy

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:
        with pytest.raises(PermissionError):
            persist(
                case,
                evidence,
                raw,
                **changes,
            )

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:
        connection.rollback()


@pytest.mark.parametrize("mode", [
    "sequence",
    "deployment",
    "configuration",
    "conflict-context",
])
def test_run_identifier_binding(binding_case, mode):

    case = binding_case

    policy = case["policy"]

    sequence = case["lifecycle_sequence"]

    original = derive_verification_run_id(
        policy,
        case["record"],
        case["context"],
        lifecycle_sequence=sequence,
    )

    assert original == derive_verification_run_id(
        policy,
        case["record"],
        case["context"],
        lifecycle_sequence=sequence,
    )

    if mode == "sequence":
        sequence += 1

    elif mode == "deployment":
        policy = replace(
            policy,
            deployment_id="different-deployment",
        )

    elif mode == "configuration":
        policy = replace(
            policy,
            configuration_digest="f" * 64,
        )

    else:
        policy = replace(
            policy,
            conflicting_principal_ids=frozenset({
                "different-principal"
            }),
        )

    modified = derive_verification_run_id(
        policy,
        case["record"],
        case["context"],
        lifecycle_sequence=sequence,
    )

    assert len(original) == len(modified) == 64
    assert original != modified


def install_complete_run(case):

    artifacts = {}

    for category in VerificationType:

        evidence, raw = make_evidence(
            case,
            category=category,
        )

        commit_evidence(case, evidence, raw)

        artifacts[evidence.verification_id] = raw

    return artifacts


def test_complete_authenticated_run(binding_case):

    case = binding_case

    artifacts = install_complete_run(case)

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:
        changes_before = connection.total_changes

        results = validate_run(case, artifacts)

        assert len(results) == 6

        assert {
            item.verification_type
            for item in results
        } == set(VerificationType)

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


@pytest.mark.parametrize("mode", [
    "missing",
    "extra",
    "modified",
])
def test_complete_run_rejects_invalid_artifacts(
    binding_case, mode
):

    case = binding_case

    artifacts = install_complete_run(case)

    identity = next(iter(artifacts))

    if mode == "missing":
        del artifacts[identity]

    elif mode == "extra":
        artifacts["unrelated-artifact"] = b"unrelated"

    else:
        artifacts[identity] += b"modified"

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:
        with pytest.raises(PermissionError):
            validate_run(case, artifacts)

    finally:
        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )


def test_authenticated_persistence_caller_rollback(
    binding_case
):

    case = binding_case

    evidence, raw = make_evidence(case)

    connection = case["connection"]

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:
        assert persist(case, evidence, raw) == evidence

    finally:
        connection.rollback()

    assert (
        _evidence_persistence_inventory(connection)
        == before
    )

    assert commit_evidence(
        case, evidence, raw
    ) == evidence


def test_authenticated_persistence_requires_transaction(
    binding_case
):

    case = binding_case

    evidence, raw = make_evidence(case)

    assert not case["connection"].in_transaction

    with pytest.raises(RuntimeError):
        persist(case, evidence, raw)
