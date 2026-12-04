"""Permanent evidence and approval generation-consistency tests.

These tests establish identity and generation consistency only.
Successful matching does not establish operational authorization.
"""

from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256

import pytest

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.event_store import EventStore

from backend.app.models.acrr_models import (
    ApprovalDecision,
    ReintegrationApproval,
    RemediationRecord,
    RemediationState,
    TrustVerificationResult,
    VerificationOutcome,
    VerificationType,
)

from backend.app.core.trust_generation import (
    build_trust_generation_context,
    validate_remediation_generation,
    validate_evidence_generation,
    validate_approval_generation,
)


NOW = datetime(
    2026, 1, 1, 12, 0,
    tzinfo=timezone.utc,
)

STRATEGY_DIGEST = sha256(
    b"synthetic-strategy-configuration"
).hexdigest()

COMPONENT_DIGEST = sha256(
    b"synthetic-component-configuration"
).hexdigest()

EVIDENCE_DIGEST = sha256(
    b"synthetic-verification-evidence"
).hexdigest()

APPROVAL_DIGEST = sha256(
    b"synthetic-approval-bound-evidence"
).hexdigest()

ALTERNATE_DIGEST = sha256(
    b"alternate-approval-bound-evidence"
).hexdigest()


class StringSubclass(str):
    pass


@pytest.fixture(params=tuple(Formation))
def formation(request):
    return request.param


@pytest.fixture(params=tuple(VerificationType))
def verification_type(request):
    return request.param


@pytest.fixture(autouse=True)
def prevent_database_access(monkeypatch):

    def forbidden_connection(*args, **kwargs):

        pytest.fail(
            "Trust-generation validation attempted database access"
        )

    monkeypatch.setattr(
        EventStore,
        "_connect",
        forbidden_connection,
    )


@pytest.fixture
def baseline(formation, verification_type):

    assert len({
        STRATEGY_DIGEST,
        COMPONENT_DIGEST,
        EVIDENCE_DIGEST,
        APPROVAL_DIGEST,
        ALTERNATE_DIGEST,
    }) == 5

    target_id = f"{formation.value}-target"

    active_id = f"{formation.value}-active"

    target = SecurityComponent(
        component_id=target_id,
        layer_id=1,
        formation=formation,
        function="external_perimeter_defense",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.FENCED,
        standby_for=active_id,
        config_verified=False,
        component_generation=5,
    )

    active = SecurityComponent(
        component_id=active_id,
        layer_id=1,
        formation=formation,
        function="external_perimeter_defense",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
        config_verified=True,
        component_generation=3,
    )

    revision = {
        "formation": formation.value,
        "layer_id": 1,
        "strategy_generation": 7,
        "active_strategy_id": "strategy-test",
        "configuration_digest": STRATEGY_DIGEST,
        "updated_at": NOW.isoformat(),
    }

    context = build_trust_generation_context(
        target,
        active,
        revision,
        policy_version="policy-v1",
    )

    common = {
        "remediation_id": "remediation-test",
        "component_id": target_id,
        "active_component_id": active_id,
        "component_generation": 5,
        "active_component_generation": 3,
        "strategy_generation": 7,
        "policy_version": "policy-v1",
    }

    record = RemediationRecord(
        **common,
        recovery_id="recovery-test",
        formation=formation.value,
        layer_id=1,
        function="external_perimeter_defense",
        state=RemediationState.AWAITING_APPROVAL,
        reason="Permanent trust-generation regression",
        created_at=NOW - timedelta(minutes=20),
        updated_at=NOW - timedelta(minutes=10),
    )

    evidence = TrustVerificationResult(
        **common,
        verification_id="verification-test",
        verification_run_id="run-test",
        verification_type=verification_type,
        verifier_id="verifier-test",
        result=VerificationOutcome.PASSED,
        configuration_digest=COMPONENT_DIGEST,
        evidence_digest=EVIDENCE_DIGEST,
        attestation_key_id="attestation-key-test",
        attestation="synthetic-attestation",
        verified_at=NOW - timedelta(minutes=15),
        expires_at=NOW + timedelta(hours=1),
    )

    approval = ReintegrationApproval(
        **common,
        approval_id="approval-test",
        verification_run_id="run-test",
        operator_id="operator-test",
        decision=ApprovalDecision.APPROVED,
        configuration_digest=COMPONENT_DIGEST,
        evidence_digest=APPROVAL_DIGEST,
        authorization_key_id="authorization-key-test",
        authorization_proof="synthetic-authorization",
        approved_at=NOW - timedelta(minutes=10),
        expires_at=NOW + timedelta(minutes=30),
        reason="Permanent approval-generation regression",
    )

    def snapshot():

        return (
            asdict(target),
            asdict(active),
            dict(revision),
            asdict(context),
            asdict(record),
            asdict(evidence),
            asdict(approval),
        )

    before = snapshot()

    assert approval.is_available_at(NOW) is True

    yield record, evidence, approval, context

    # Executed after every parameterized test.

    assert snapshot() == before

    assert target.status is ComponentStatus.FENCED
    assert target.config_verified is False

    assert active.status is ComponentStatus.HEALTHY
    assert active.config_verified is True

    assert approval.consumed_at is None
    assert approval.revoked_at is None
    assert approval.is_available_at(NOW) is True


def evidence_check(
    record,
    evidence,
    context,
    *,
    run_id="run-test",
    digest=COMPONENT_DIGEST,
):

    return validate_evidence_generation(
        record,
        evidence,
        context,
        expected_verification_run_id=run_id,
        expected_configuration_digest=digest,
    )


def approval_check(
    record,
    evidence,
    approval,
    context,
    *,
    run_id="run-test",
    digest=COMPONENT_DIGEST,
):

    return validate_approval_generation(
        record,
        evidence,
        approval,
        context,
        expected_verification_run_id=run_id,
        expected_configuration_digest=digest,
    )


# ==============================================
# 2. SHARED BINDING MISMATCH CASES
# ==============================================

COMMON_MISMATCHES = (
    pytest.param(
        "component_id", "different-target",
        id="target-identity",
    ),
    pytest.param(
        "active_component_id", "different-active",
        id="active-identity",
    ),
    pytest.param(
        "component_generation", 4,
        id="historical-target-generation",
    ),
    pytest.param(
        "component_generation", 6,
        id="future-target-generation",
    ),
    pytest.param(
        "active_component_generation", 2,
        id="historical-active-generation",
    ),
    pytest.param(
        "active_component_generation", 4,
        id="future-active-generation",
    ),
    pytest.param(
        "strategy_generation", 6,
        id="historical-strategy-generation",
    ),
    pytest.param(
        "strategy_generation", 8,
        id="future-strategy-generation",
    ),
    pytest.param(
        "policy_version", "policy-v2",
        id="policy-version",
    ),
)

TRUST_MISMATCHES = COMMON_MISMATCHES + (
    pytest.param(
        "remediation_id", "different-remediation",
        id="remediation-identity",
    ),
    pytest.param(
        "verification_run_id", "different-run",
        id="verification-run",
    ),
    pytest.param(
        "configuration_digest", STRATEGY_DIGEST,
        id="configuration-digest",
    ),
)

REMEDIATION_MISMATCHES = COMMON_MISMATCHES + (
    pytest.param(
        "formation", "opposite-formation",
        id="formation",
    ),
    pytest.param(
        "layer_id", 2,
        id="layer",
    ),
    pytest.param(
        "function", "different-function",
        id="function",
    ),
)


# ==============================================
# 3. EVIDENCE CONSISTENCY
# ==============================================

def test_matching_evidence_generation(baseline):

    record, evidence, _, context = baseline

    assert validate_remediation_generation(
        record, context
    ) is True

    assert evidence_check(
        record, evidence, context
    ) is True

    assert evidence.configuration_digest != (
        context.strategy_configuration_digest
    )


@pytest.mark.parametrize(
    "field,value",
    TRUST_MISMATCHES,
)
def test_evidence_binding_mismatch_rejected(
    baseline,
    field,
    value,
):

    record, evidence, _, context = baseline

    candidate = replace(
        evidence,
        **{field: value},
    )

    before = asdict(candidate)

    with pytest.raises(
        ValueError,
        match=rf"{field} mismatch",
    ):

        evidence_check(
            record,
            candidate,
            context,
        )

    assert asdict(candidate) == before


@pytest.mark.parametrize(
    "field,value",
    REMEDIATION_MISMATCHES,
)
def test_remediation_binding_mismatch_rejected(
    baseline,
    field,
    value,
):

    record, evidence, _, context = baseline

    if field == "formation":

        value = (
            "secondary"
            if record.formation == "primary"
            else "primary"
        )

    candidate = replace(
        record,
        **{field: value},
    )

    before = asdict(candidate)

    with pytest.raises(
        ValueError,
        match=rf"Remediation {field} mismatch",
    ):

        evidence_check(
            candidate,
            evidence,
            context,
        )

    assert asdict(candidate) == before


# ==============================================
# 4. EXPECTED EVIDENCE BINDING ARGUMENTS
# ==============================================

INVALID_RUN_IDS = (
    pytest.param("", id="empty"),
    pytest.param("   ", id="whitespace-only"),
    pytest.param(" run-test", id="leading-whitespace"),
    pytest.param("run-test ", id="trailing-whitespace"),
    pytest.param(
        "run" + chr(0) + "test",
        id="embedded-nul",
    ),
    pytest.param(b"run-test", id="bytes"),
    pytest.param(
        StringSubclass("run-test"),
        id="string-subclass",
    ),
    pytest.param(chr(0xD800), id="invalid-unicode"),
)

INVALID_DIGESTS = (
    pytest.param("", id="empty"),
    pytest.param("a" * 63, id="short"),
    pytest.param("a" * 65, id="long"),
    pytest.param("A" * 64, id="uppercase"),
    pytest.param("g" * 64, id="nonhexadecimal"),
    pytest.param("a" * 63 + " ", id="whitespace"),
    pytest.param(b"a" * 64, id="bytes"),
    pytest.param(True, id="boolean"),
    pytest.param(None, id="null"),
    pytest.param(
        StringSubclass("a" * 64),
        id="string-subclass",
    ),
)


@pytest.mark.parametrize("run_id", INVALID_RUN_IDS)
def test_invalid_expected_run_rejected(
    baseline,
    run_id,
):

    record, evidence, _, context = baseline

    with pytest.raises(
        ValueError,
        match="expected_verification_run_id",
    ):

        evidence_check(
            record,
            evidence,
            context,
            run_id=run_id,
        )


@pytest.mark.parametrize("digest", INVALID_DIGESTS)
def test_invalid_expected_configuration_digest_rejected(
    baseline,
    digest,
):

    record, evidence, _, context = baseline

    with pytest.raises(
        ValueError,
        match="expected_configuration_digest",
    ):

        evidence_check(
            record,
            evidence,
            context,
            digest=digest,
        )


@pytest.mark.parametrize(
    "position,message",
    (
        pytest.param(
            0, "Expected a RemediationRecord",
            id="missing-remediation",
        ),
        pytest.param(
            1, "Expected a TrustVerificationResult",
            id="missing-evidence",
        ),
        pytest.param(
            2, "Expected a TrustGenerationContext",
            id="missing-context",
        ),
    ),
)
def test_invalid_evidence_interface_argument_rejected(
    baseline,
    position,
    message,
):

    record, evidence, _, context = baseline

    arguments = [record, evidence, context]

    arguments[position] = None

    with pytest.raises(ValueError, match=message):

        evidence_check(*arguments)


# ==============================================
# 5. EVIDENCE RESPONSIBILITY SEPARATION
# ==============================================

@pytest.mark.parametrize(
    "mode",
    (
        "failed-outcome",
        "inconclusive-outcome",
        "expired",
        "future-dated",
    ),
)
def test_evidence_matching_does_not_establish_authorization(
    baseline,
    mode,
):

    record, evidence, _, context = baseline

    if mode == "failed-outcome":

        candidate = replace(
            evidence,
            result=VerificationOutcome.FAILED,
        )

        assert candidate.result is VerificationOutcome.FAILED

    elif mode == "inconclusive-outcome":

        candidate = replace(
            evidence,
            result=VerificationOutcome.INCONCLUSIVE,
        )

        assert candidate.result is VerificationOutcome.INCONCLUSIVE

    elif mode == "expired":

        candidate = replace(
            evidence,
            verified_at=NOW - timedelta(hours=2),
            expires_at=NOW - timedelta(hours=1),
        )

        assert candidate.expires_at < NOW

    elif mode == "future-dated":

        candidate = replace(
            evidence,
            verified_at=NOW + timedelta(hours=1),
            expires_at=NOW + timedelta(hours=2),
        )

        assert candidate.verified_at > NOW

    else:

        raise AssertionError(mode)

    before = asdict(candidate)

    # True means generation consistency only.

    assert evidence_check(
        record,
        candidate,
        context,
    ) is True

    assert asdict(candidate) == before


# ==============================================
# 6. APPROVAL CONSISTENCY
# ==============================================

def test_matching_approval_generation(baseline):

    record, evidence, approval, context = baseline

    assert approval_check(
        record,
        evidence,
        approval,
        context,
    ) is True

    assert approval.configuration_digest == (
        evidence.configuration_digest
    )

    assert approval.configuration_digest != (
        context.strategy_configuration_digest
    )

    # A single evidence digest is not assumed to be
    # the aggregate approval-bound evidence digest.

    assert approval.evidence_digest != (
        evidence.evidence_digest
    )


@pytest.mark.parametrize(
    "field,value",
    TRUST_MISMATCHES,
)
def test_approval_binding_mismatch_rejected(
    baseline,
    field,
    value,
):

    record, evidence, approval, context = baseline

    candidate = replace(
        approval,
        **{field: value},
    )

    before = asdict(candidate)

    with pytest.raises(
        ValueError,
        match=rf"Reintegration approval {field} mismatch",
    ):

        approval_check(
            record,
            evidence,
            candidate,
            context,
        )

    assert asdict(candidate) == before


# ==============================================
# 7. UPSTREAM APPROVAL BINDING PROTECTION
# ==============================================

@pytest.mark.parametrize(
    "mode,message",
    (
        pytest.param(
            "stale-remediation",
            "Remediation component_generation mismatch",
            id="stale-remediation",
        ),
        pytest.param(
            "stale-evidence",
            "Verification evidence strategy_generation mismatch",
            id="stale-evidence",
        ),
        pytest.param(
            "wrong-evidence-run",
            "Verification evidence verification_run_id mismatch",
            id="wrong-evidence-run",
        ),
        pytest.param(
            "wrong-evidence-configuration",
            "Verification evidence configuration_digest mismatch",
            id="wrong-evidence-configuration",
        ),
    ),
)
def test_approval_cannot_bypass_upstream_validation(
    baseline,
    mode,
    message,
):

    record, evidence, approval, context = baseline

    if mode == "stale-remediation":

        record = replace(
            record,
            component_generation=4,
        )

    elif mode == "stale-evidence":

        evidence = replace(
            evidence,
            strategy_generation=6,
        )

    elif mode == "wrong-evidence-run":

        evidence = replace(
            evidence,
            verification_run_id="different-run",
        )

    elif mode == "wrong-evidence-configuration":

        evidence = replace(
            evidence,
            configuration_digest=STRATEGY_DIGEST,
        )

    else:

        raise AssertionError(mode)

    before = (
        asdict(record),
        asdict(evidence),
    )

    with pytest.raises(ValueError, match=message):

        approval_check(
            record,
            evidence,
            approval,
            context,
        )

    assert (
        asdict(record),
        asdict(evidence),
    ) == before


@pytest.mark.parametrize(
    "mode,message",
    (
        pytest.param(
            "missing-approval",
            "Expected a ReintegrationApproval",
            id="missing-approval",
        ),
        pytest.param(
            "wrong-approval-type",
            "Expected a ReintegrationApproval",
            id="wrong-approval-type",
        ),
        pytest.param(
            "invalid-run",
            "expected_verification_run_id",
            id="invalid-run",
        ),
        pytest.param(
            "invalid-digest",
            "expected_configuration_digest",
            id="invalid-digest",
        ),
    ),
)
def test_invalid_approval_interface_argument_rejected(
    baseline,
    mode,
    message,
):

    record, evidence, approval, context = baseline

    kwargs = {}

    if mode == "missing-approval":

        approval = None

    elif mode == "wrong-approval-type":

        approval = evidence

    elif mode == "invalid-run":

        kwargs["run_id"] = ""

    elif mode == "invalid-digest":

        kwargs["digest"] = "A" * 64

    else:

        raise AssertionError(mode)

    with pytest.raises(ValueError, match=message):

        approval_check(
            record,
            evidence,
            approval,
            context,
            **kwargs,
        )


# ==============================================
# 8. APPROVAL RESPONSIBILITY SEPARATION
# ==============================================

@pytest.mark.parametrize(
    "mode",
    (
        "rejected-decision",
        "consumed",
        "revoked",
        "expired",
        "future-dated",
        "aggregate-evidence-digest",
    ),
)
def test_approval_matching_does_not_establish_authorization(
    baseline,
    mode,
):

    record, evidence, approval, context = baseline

    if mode == "rejected-decision":

        candidate = replace(
            approval,
            decision=ApprovalDecision.REJECTED,
        )

    elif mode == "consumed":

        candidate = replace(
            approval,
            consumed_at=NOW - timedelta(minutes=1),
        )

    elif mode == "revoked":

        candidate = replace(
            approval,
            revoked_at=NOW - timedelta(minutes=1),
        )

    elif mode == "expired":

        candidate = replace(
            approval,
            approved_at=NOW - timedelta(hours=2),
            expires_at=NOW - timedelta(hours=1),
        )

    elif mode == "future-dated":

        candidate = replace(
            approval,
            approved_at=NOW + timedelta(hours=1),
            expires_at=NOW + timedelta(hours=2),
        )

    elif mode == "aggregate-evidence-digest":

        candidate = replace(
            approval,
            evidence_digest=ALTERNATE_DIGEST,
        )

    else:

        raise AssertionError(mode)

    if mode == "aggregate-evidence-digest":

        assert candidate.evidence_digest != (
            approval.evidence_digest
        )

    else:

        assert candidate.is_available_at(NOW) is False

    before = asdict(candidate)

    # Binding consistency must not be confused with
    # approval availability or evidence authenticity.

    assert approval_check(
        record,
        evidence,
        candidate,
        context,
    ) is True

    assert asdict(candidate) == before


# ==============================================
# 9. SHARED MALFORMED VERIFICATION RUN
# ==============================================

def test_matching_malformed_run_cannot_bypass_validation(
    baseline,
):

    record, evidence, approval, context = baseline

    malformed_run = "run" + chr(0) + "test"

    malformed_evidence = replace(
        evidence,
        verification_run_id=malformed_run,
    )

    malformed_approval = replace(
        approval,
        verification_run_id=malformed_run,
    )

    assert (
        malformed_evidence.verification_run_id
        == malformed_approval.verification_run_id
        == malformed_run
    )

    before = (
        asdict(malformed_evidence),
        asdict(malformed_approval),
    )

    with pytest.raises(
        ValueError,
        match="expected_verification_run_id",
    ):

        approval_check(
            record,
            malformed_evidence,
            malformed_approval,
            context,
            run_id=malformed_run,
        )

    assert (
        asdict(malformed_evidence),
        asdict(malformed_approval),
    ) == before
