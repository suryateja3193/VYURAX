"""Permanent ACRR generation-range and identifier regression tests."""

from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from hashlib import sha256

import pytest

from backend.app.core.event_store import (
    MAX_COMPONENT_GENERATION,
    MAX_STRATEGY_GENERATION,
)
from backend.app.core.trust_generation import (
    _require_canonical_identifier,
)
from backend.app.models.acrr_models import (
    MAX_ACRR_GENERATION,
    ApprovalDecision,
    ReintegrationApproval,
    RemediationRecord,
    RemediationState,
    TrustVerificationResult,
    VerificationOutcome,
    VerificationType,
)


MAX = (1 << 63) - 1

GENERATION_FIELDS = (
    "component_generation",
    "active_component_generation",
    "strategy_generation",
)


class IntegerSubclass(int):
    """Integer subclass used to verify canonical type enforcement."""


class IntegerEnum(IntEnum):
    ONE = 1


VALID_GENERATIONS = (
    pytest.param(0, id="zero"),
    pytest.param(1, id="one"),
    pytest.param(MAX - 1, id="near-maximum"),
    pytest.param(MAX, id="maximum"),
)


INVALID_GENERATIONS = (
    pytest.param(-1, id="negative"),
    pytest.param(MAX + 1, id="overflow"),
    pytest.param(True, id="boolean-true"),
    pytest.param(False, id="boolean-false"),
    pytest.param(1.0, id="float"),
    pytest.param("1", id="numeric-string"),
    pytest.param(None, id="null"),
    pytest.param(b"1", id="bytes"),
    pytest.param([1], id="list"),
    pytest.param(IntegerSubclass(1), id="integer-subclass"),
    pytest.param(IntegerEnum.ONE, id="integer-enum"),
)


@pytest.fixture(
    params=("remediation", "evidence", "approval"),
)
def generation_model(request):
    """Construct a structurally valid immutable ACRR model."""

    assert (
        MAX_ACRR_GENERATION
        == MAX_COMPONENT_GENERATION
        == MAX_STRATEGY_GENERATION
        == MAX
    )

    now = datetime(
        2026, 1, 1, 12, 0,
        tzinfo=timezone.utc,
    )

    expires = now + timedelta(hours=1)

    configuration_digest = sha256(
        b"synthetic-component-configuration"
    ).hexdigest()

    evidence_digest = sha256(
        b"synthetic-verification-evidence"
    ).hexdigest()

    common = {
        "remediation_id": "remediation-test",
        "component_id": "target-component",
        "active_component_id": "active-component",
        "component_generation": 2,
        "active_component_generation": 3,
        "strategy_generation": 4,
        "policy_version": "policy-v1",
    }

    if request.param == "remediation":

        return RemediationRecord(
            **common,
            recovery_id="recovery-test",
            formation="primary",
            layer_id=1,
            function="external_perimeter_defense",
            state=RemediationState.VERIFYING,
            reason="Permanent generation regression",
            created_at=now,
            updated_at=now,
        )

    if request.param == "evidence":

        return TrustVerificationResult(
            **common,
            verification_id="verification-test",
            verification_run_id="run-test",
            verification_type=(
                VerificationType.CONFIGURATION_INTEGRITY
            ),
            verifier_id="verifier-test",
            result=VerificationOutcome.PASSED,
            configuration_digest=configuration_digest,
            evidence_digest=evidence_digest,
            attestation_key_id="attestation-key-test",
            attestation="synthetic-attestation",
            verified_at=now,
            expires_at=expires,
        )

    if request.param == "approval":

        return ReintegrationApproval(
            **common,
            approval_id="approval-test",
            verification_run_id="run-test",
            operator_id="operator-test",
            decision=ApprovalDecision.APPROVED,
            configuration_digest=configuration_digest,
            evidence_digest=evidence_digest,
            authorization_key_id="authorization-key-test",
            authorization_proof="synthetic-authorization",
            approved_at=now,
            expires_at=expires,
            reason="Permanent generation regression",
        )

    raise AssertionError(
        f"Unexpected fixture parameter: {request.param}"
    )


@pytest.mark.parametrize("field", GENERATION_FIELDS)
@pytest.mark.parametrize("value", VALID_GENERATIONS)
def test_acrr_generation_accepts_valid_integer(
    generation_model,
    field,
    value,
):
    """Valid generation boundaries must remain representable."""

    before = asdict(generation_model)

    candidate = replace(
        generation_model,
        **{field: value},
    )

    expected = {
        **before,
        field: value,
    }

    assert candidate is not generation_model

    assert type(getattr(candidate, field)) is int

    assert asdict(candidate) == expected

    assert asdict(generation_model) == before


@pytest.mark.parametrize("field", GENERATION_FIELDS)
@pytest.mark.parametrize("value", INVALID_GENERATIONS)
def test_acrr_generation_rejects_invalid_integer(
    generation_model,
    field,
    value,
):
    """Malformed or overflowing generations must fail closed."""

    before = asdict(generation_model)

    with pytest.raises(
        ValueError,
        match=(
            rf"{field} must be a non-negative integer "
            "within the SQLite signed 64-bit range"
        ),
    ):

        replace(
            generation_model,
            **{field: value},
        )

    assert asdict(generation_model) == before


@pytest.mark.parametrize(
    "identifier",
    (
        pytest.param(
            chr(0) + "run",
            id="leading-nul",
        ),
        pytest.param(
            "run" + chr(0) + "test",
            id="embedded-nul",
        ),
        pytest.param(
            "run" + chr(0),
            id="trailing-nul",
        ),
    ),
)
def test_trust_identifier_rejects_actual_nul(identifier):
    """Regression for the Step 3I.6 identifier escaping defect."""

    with pytest.raises(
        ValueError,
        match="NUL",
    ):

        _require_canonical_identifier(
            identifier,
            "verification_run_id",
        )


@pytest.mark.parametrize(
    "identifier",
    (
        pytest.param(
            r"run\x00test",
            id="literal-backslash-sequence",
        ),
        pytest.param(
            "run-test",
            id="ordinary-identifier",
        ),
    ),
)
def test_trust_identifier_accepts_canonical_text(identifier):
    """Literal escape sequences must not be confused with NUL."""

    assert _require_canonical_identifier(
        identifier,
        "verification_run_id",
    ) is None
