"""Permanent authenticated laboratory assessment regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core.assessment_integration import (
    LaboratoryAssessmentAttestation,
    LaboratoryAssessmentSubmission,
    authenticate_laboratory_assessment,
    authorize_operational_verification,
    canonical_laboratory_attestation_payload,
    reconcile_uncertain_verification,
    validate_complete_laboratory_assessment,
    validate_durable_complete_laboratory_run,
)

from backend.app.core.assessment_policy import (
    LaboratoryAssessmentPolicy,
    SoftwareReference,
)

from backend.app.core.remediation_integration import (
    validate_simulated_remediation_result,
)

from backend.app.core.verification_authority import (
    VerificationAuthorityRegistry,
    VerifierCredential,
)

from backend.app.core.verification_binding import (
    VerificationPolicyBinding,
)

from backend.app.models.acrr_models import (
    RemediationState,
    VerificationOutcome,
    VerificationType,
)

from test_quarantine_policy import quarantine_case
from test_forensic_evidence import evidence_case
from test_remediation_execution import remediation_case

from test_remediation_execution import (
    apply as apply_remediation,
)

from test_assessment_policy import (
    assessment_case,
    build,
)

from test_assessment_execution import (
    create_observation,
    evaluate,
    execution_arguments,
)

from test_remediation_integration import (
    durable_remediation_case,
)

from test_operation_ownership import (
    database,
    _persist_lifecycle,
    _lifecycle_context,
    _evidence_persistence_inventory,
    _assert_database_integrity,
)


def provision(case):

    case = dict(case)

    key = Ed25519PrivateKey.generate()

    now = case["assessment_time"]

    credential = VerifierCredential(
        key_id="laboratory-assessment-key",
        verifier_id=case["verifier"].verifier_id,
        public_key=key.public_key().public_bytes_raw(),
        valid_from=now - timedelta(seconds=30),
        expires_at=now + timedelta(minutes=15),
    )

    case.update({
        "key": key,
        "credential": credential,
        "registry": VerificationAuthorityRegistry(
            verifiers=(case["verifier"],),
            credentials=(credential,),
        ),
    })

    return case


@pytest.fixture
def authenticated_case(assessment_case):

    return provision(assessment_case)


def arguments(case):

    result = execution_arguments(case)

    result.pop("verifier")

    result["registry"] = case["registry"]

    return result


def submit(case, category, findings=None):

    assessment, scope, observation = create_observation(
        case,
        category,
        findings,
    )

    result = evaluate(
        case,
        assessment,
        scope,
        observation,
    )

    signed_at = case["assessment_time"]

    key_id = case["credential"].key_id

    signature = case["key"].sign(
        canonical_laboratory_attestation_payload(
            result,
            key_id=key_id,
            signed_at=signed_at,
        )
    )

    submission = LaboratoryAssessmentSubmission(
        scope=scope,
        observation=observation,
        result=result,
        attestation=LaboratoryAssessmentAttestation(
            result_id=result.result_id,
            key_id=key_id,
            signed_at=signed_at,
            signature=signature,
        ),
    )

    return assessment, submission


def authenticate(case, assessment, submission, **changes):

    binding = arguments(case)

    binding.update(changes)

    return authenticate_laboratory_assessment(
        submission,
        assessment,
        **binding,
    )


def complete(case):

    assessment = build(case)

    submissions = tuple(
        submit(case, category)[1]
        for category in VerificationType
    )

    return assessment, submissions


def registry_for(case, *, credential=None, verifier=None):

    if credential is None:
        credential = case["credential"]

    if verifier is None:
        verifier = case["verifier"]

    return VerificationAuthorityRegistry(
        verifiers=(verifier,),
        credentials=(credential,),
    )


@pytest.mark.parametrize(
    "category",
    tuple(VerificationType),
)
def test_authenticated_laboratory_category(
    authenticated_case,
    category,
):

    case = authenticated_case

    assessment, submission = submit(case, category)

    result = authenticate(
        case,
        assessment,
        submission,
    )

    assert result == submission.result

    assert result.outcome is VerificationOutcome.PASSED

    assert result.category is category

    assert canonical_laboratory_attestation_payload(
        result,
        key_id=submission.attestation.key_id,
        signed_at=submission.attestation.signed_at,
    ).startswith(
        b"VYURAX:LAB:ASSESSMENT:ATTESTATION:V1\x00"
    )

    with pytest.raises(PermissionError):

        authorize_operational_verification(submission)


@pytest.mark.parametrize("mode", [
    "wrong-signature",
    "wrong-public-key",
    "unknown-key",
    "unknown-verifier",
    "disabled-verifier",
    "different-principal",
    "expired-key",
    "revoked-key",
    "not-yet-valid",
    "future-signature",
    "expired-assessment",
    "different-signing-domain",
])
def test_invalid_assessment_attestation(
    authenticated_case,
    mode,
):

    case = authenticated_case

    assessment, submission = submit(
        case,
        VerificationType.CONFIGURATION_INTEGRITY,
    )

    credential = case["credential"]
    verifier = case["verifier"]

    changes = {}

    if mode == "wrong-signature":

        signature = submission.attestation.signature

        submission = replace(
            submission,
            attestation=replace(
                submission.attestation,
                signature=bytes([signature[0] ^ 1]) + signature[1:],
            ),
        )

    elif mode == "wrong-public-key":

        other_key = Ed25519PrivateKey.generate()

        changes["registry"] = registry_for(
            case,
            credential=replace(
                credential,
                public_key=other_key.public_key().public_bytes_raw(),
            ),
        )

    elif mode == "unknown-key":

        submission = replace(
            submission,
            attestation=replace(
                submission.attestation,
                key_id="unknown-key",
            ),
        )

    elif mode == "unknown-verifier":

        changes["registry"] = VerificationAuthorityRegistry(
            verifiers=(),
            credentials=(),
        )

    elif mode == "disabled-verifier":

        changes["registry"] = registry_for(
            case,
            verifier=replace(
                verifier,
                enabled=False,
            ),
        )

    elif mode == "different-principal":

        changes["registry"] = registry_for(
            case,
            verifier=replace(
                verifier,
                principal_id="different-principal",
            ),
        )

    elif mode == "expired-key":

        changes["registry"] = registry_for(
            case,
            credential=replace(
                credential,
                expires_at=case["assessment_time"],
            ),
        )

    elif mode == "revoked-key":

        changes["registry"] = registry_for(
            case,
            credential=replace(
                credential,
                revoked_at=case["assessment_time"],
            ),
        )

    elif mode == "not-yet-valid":

        changes["registry"] = registry_for(
            case,
            credential=replace(
                credential,
                valid_from=(
                    case["assessment_time"]
                    + timedelta(seconds=1)
                ),
            ),
        )

    elif mode == "future-signature":

        signed_at = (
            case["assessment_time"]
            + timedelta(seconds=1)
        )

        signature = case["key"].sign(
            canonical_laboratory_attestation_payload(
                submission.result,
                key_id=credential.key_id,
                signed_at=signed_at,
            )
        )

        submission = replace(
            submission,
            attestation=replace(
                submission.attestation,
                signed_at=signed_at,
                signature=signature,
            ),
        )

    elif mode == "expired-assessment":

        changes["assessment_time"] = assessment.expires_at

    else:

        payload = canonical_laboratory_attestation_payload(
            submission.result,
            key_id=credential.key_id,
            signed_at=submission.attestation.signed_at,
        )

        signature = case["key"].sign(
            b"DIFFERENT:ATTESTATION:DOMAIN\x00" + payload
        )

        submission = replace(
            submission,
            attestation=replace(
                submission.attestation,
                signature=signature,
            ),
        )

    with pytest.raises(PermissionError):

        authenticate(
            case,
            assessment,
            submission,
            **changes,
        )


def test_attestation_result_substitution(
    authenticated_case,
):

    case = authenticated_case

    assessment, submission = submit(
        case,
        VerificationType.FUNCTIONAL_HEALTH,
    )

    result = replace(
        submission.result,
        reference_digest="f" * 64,
    )

    with pytest.raises(PermissionError):

        replace(
            submission,
            result=result,
        )

    substituted = replace(
        submission,
        result=result,
        attestation=replace(
            submission.attestation,
            result_id=result.result_id,
        ),
    )

    with pytest.raises(PermissionError):

        authenticate(
            case,
            assessment,
            substituted,
        )


def test_complete_authenticated_assessment(
    authenticated_case,
):

    case = authenticated_case

    assessment, submissions = complete(case)

    run = validate_complete_laboratory_assessment(
        submissions,
        assessment,
        **arguments(case),
    )

    assert len(run.result_ids) == 6

    assert run.assessment_id == assessment.assessment_id

    assert run.policy_digest == assessment.policy_digest

    assert run == validate_complete_laboratory_assessment(
        tuple(reversed(submissions)),
        assessment,
        **arguments(case),
    )

    assert len(run.run_id) == 64

    with pytest.raises(FrozenInstanceError):

        run.result_ids = ()

    with pytest.raises(PermissionError):

        authorize_operational_verification(run)


@pytest.mark.parametrize("mode", [
    "missing-category",
    "duplicate-category",
    "mutable-inventory",
    "failed-result",
    "inconclusive-result",
    "expired-run",
])
def test_incomplete_or_invalid_assessment_run(
    authenticated_case,
    mode,
):

    case = authenticated_case

    assessment, submissions = complete(case)

    binding = arguments(case)

    if mode == "missing-category":

        submissions = submissions[:-1]

    elif mode == "duplicate-category":

        submissions = submissions[:-1] + (
            submissions[0],
        )

    elif mode == "mutable-inventory":

        submissions = list(submissions)

    elif mode in (
        "failed-result",
        "inconclusive-result",
    ):

        original = submissions[0]

        finding = original.observation.findings[0]

        if mode == "failed-result":

            value = (
                False
                if type(finding.value) is bool
                else (
                    "f" * 64
                    if finding.value != "f" * 64
                    else "e" * 64
                )
            )

        else:

            value = None

        findings = (
            replace(finding, value=value),
        ) + original.observation.findings[1:]

        _, replacement = submit(
            case,
            original.result.category,
            findings,
        )

        # A genuinely signed non-passing result is authentic,
        # but must not qualify for successful complete-run validation.

        authenticated = authenticate(
            case,
            assessment,
            replacement,
        )

        assert authenticated.outcome is not (
            VerificationOutcome.PASSED
        )

        submissions = (
            replacement,
        ) + submissions[1:]

    else:

        binding["assessment_time"] = assessment.expires_at

    with pytest.raises(PermissionError):

        validate_complete_laboratory_assessment(
            submissions,
            assessment,
            **binding,
        )


@pytest.fixture
def durable_authenticated_case(
    durable_remediation_case,
):

    case = dict(durable_remediation_case)

    connection = case["connection"]
    store = case["store"]

    remediation_plan = case["plan"]

    receipt = apply_remediation(
        case,
        remediation_plan,
    )

    observation = validate_simulated_remediation_result(
        remediation_plan,
        receipt,
        expected_before=case["before"],
        observed_after=case["adapter"].snapshot(),
        observer_id="remediation-observer",
        assessment_time=datetime.now(timezone.utc),
    )

    # Continue the existing disposable laboratory lifecycle.
    # The remediation fixture is already at sequence 3.
    # No operational verification authorization is established.
    record = case["record"]

    assert record.state is RemediationState.EVIDENCE_PRESERVED

    history = store.get_remediation_history(
        record.remediation_id
    )

    assert len(history) == 3

    assert tuple(
        item["new_state"] for item in history
    ) == (
        "PREPARED",
        "QUARANTINED",
        "EVIDENCE_PRESERVED",
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        record = _persist_lifecycle(
            store,
            connection,
            record,
            sequence=3,
            target=RemediationState.REMEDIATING,
        )

        record = _persist_lifecycle(
            store,
            connection,
            record,
            sequence=4,
            target=RemediationState.VERIFYING,
        )

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    assert record.state is RemediationState.VERIFYING

    history = store.get_remediation_history(
        record.remediation_id
    )

    assert len(history) == 5

    assert tuple(
        item["new_state"] for item in history
    ) == (
        "PREPARED",
        "QUARANTINED",
        "EVIDENCE_PRESERVED",
        "REMEDIATING",
        "VERIFYING",
    )

    _assert_database_integrity(connection)

    actors = frozenset({
        observation.executor_id,
        observation.observer_id,
    })

    binding = VerificationPolicyBinding(
        deployment_id=remediation_plan.deployment_id,
        policy_version=record.policy_version,
        component_id=record.component_id,
        configuration_digest=(
            remediation_plan.approved_configuration_digest
        ),
        conflicting_principal_ids=actors,
    )

    policy = LaboratoryAssessmentPolicy(
        binding=binding,
        target=remediation_plan.target,
        software_references=(
            SoftwareReference("synthetic-library", "a" * 64),
        ),
        required_credential_ids=frozenset({
            "synthetic-credential",
        }),
        required_health_checks=frozenset({
            "synthetic-health",
        }),
        required_security_checks=frozenset({
            "synthetic-security",
        }),
        remediation_actor_ids=actors,
    )

    from backend.app.core.verification_authority import (
        TrustedVerifier,
    )

    verifier = TrustedVerifier(
        verifier_id="independent-laboratory-verifier",
        principal_id="independent-laboratory-principal",
        controlled_component_ids=frozenset(),
        allowed_categories=frozenset(VerificationType),
        allowed_formations=frozenset({record.formation}),
        allowed_layers=frozenset({record.layer_id}),
    )

    case.update({
        "record": record,
        "context": _lifecycle_context(record),
        "assessment_policy": policy,
        "remediation_plan": remediation_plan,
        "observation": observation,
        "verifier": verifier,
        "assessment_time": datetime.now(timezone.utc),
    })

    return provision(case)


def durable_run(case, assessment, submissions, **changes):

    binding = arguments(case)

    binding.update(changes)

    return validate_durable_complete_laboratory_run(
        case["store"],
        case["connection"],
        submissions,
        assessment,
        **binding,
    )


def reconcile(case, **changes):

    binding = {
        "record": case["record"],
        "lifecycle_sequence": 5,
        "actor_id": "verification-reconciliation-operator",
        "reason": "Independent assessment outcome uncertain",
    }

    binding.update(changes)

    return reconcile_uncertain_verification(
        case["store"],
        case["connection"],
        **binding,
    )


def test_durable_authenticated_run_is_read_only(
    durable_authenticated_case,
):

    case = durable_authenticated_case

    connection = case["connection"]

    assessment, submissions = complete(case)

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:

        run = durable_run(
            case,
            assessment,
            submissions,
        )

        assert len(run.result_ids) == 6

        with pytest.raises(PermissionError):

            authorize_operational_verification(run)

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

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "stale-record",
    "wrong-sequence",
    "missing-ownership",
    "no-transaction",
    "foreign-keys-disabled",
])
def test_durable_assessment_context_rejection(
    durable_authenticated_case,
    mode,
):

    case = durable_authenticated_case

    connection = case["connection"]

    assessment, submissions = complete(case)

    changes = {}

    expected = PermissionError

    if mode == "foreign-keys-disabled":

        connection.execute(
            "PRAGMA foreign_keys = OFF"
        )

    if mode != "no-transaction":

        connection.execute("BEGIN IMMEDIATE")

    try:

        if mode == "stale-record":

            changes["record"] = replace(
                case["record"],
                reason="Substituted laboratory snapshot",
            )

        elif mode == "wrong-sequence":

            changes["lifecycle_sequence"] = 6

        elif mode == "missing-ownership":

            connection.execute(
                "DELETE FROM component_operation_claims"
            )

        else:

            expected = RuntimeError

        before = _evidence_persistence_inventory(
            connection
        )

        with pytest.raises(expected):

            durable_run(
                case,
                assessment,
                submissions,
                **changes,
            )

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

    finally:

        if connection.in_transaction:

            connection.rollback()

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )


@pytest.mark.parametrize("mode", [
    "commit",
    "rollback",
])
def test_verification_uncertainty_preserves_ownership(
    durable_authenticated_case,
    mode,
):

    case = durable_authenticated_case

    connection = case["connection"]

    before = _evidence_persistence_inventory(
        connection
    )

    connection.execute("BEGIN IMMEDIATE")

    try:

        result = reconcile(case)

        assert result.state is (
            RemediationState.REQUIRES_RECONCILIATION
        )

        assert result.failure_reason.startswith(
            "Verification uncertainty:"
        )

        after = _evidence_persistence_inventory(
            connection
        )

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
        result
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

    _assert_database_integrity(connection)


def test_reconciliation_invalidates_durable_run(
    durable_authenticated_case,
):

    case = durable_authenticated_case

    connection = case["connection"]

    assessment, submissions = complete(case)

    connection.execute("BEGIN IMMEDIATE")

    try:

        run = durable_run(
            case,
            assessment,
            submissions,
        )

        reconcile(case)

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    connection.execute("BEGIN IMMEDIATE")

    try:

        with pytest.raises(
            PermissionError,
            match="Stale durable remediation",
        ):

            durable_run(
                case,
                assessment,
                submissions,
            )

        with pytest.raises(PermissionError):

            authorize_operational_verification(run)

    finally:

        connection.rollback()
