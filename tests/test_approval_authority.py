"""Permanent approval authority and separation-of-duties tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.approval_authority import (
    ApprovalAuthorityRegistry,
    ApprovalCredential,
    TrustedApprovalOperator,
)

from backend.app.core.verification_authority import (
    TrustedVerifier,
    VerifierCredential,
    VerificationAuthorityRegistry,
)

from backend.app.core.verification_binding import (
    VerificationPolicyBinding,
)

from backend.app.models.acrr_models import (
    ApprovalDecision,
    ReintegrationApproval,
    RemediationRecord,
    RemediationState,
    VerificationType,
)


NOW = datetime(
    2026, 1, 1, 12, 0, tzinfo=timezone.utc
)


@pytest.fixture(params=["primary", "secondary"])
def approval_case(request):

    record = RemediationRecord(
        remediation_id="remediation-1",
        recovery_id="recovery-1",
        component_id="target",
        active_component_id="active",
        formation=request.param,
        layer_id=1,
        function="perimeter",
        state=RemediationState.AWAITING_APPROVAL,
        component_generation=3,
        active_component_generation=2,
        strategy_generation=1,
        policy_version="policy-1",
        reason="Controlled approval fixture",
        created_at=NOW - timedelta(minutes=20),
        updated_at=NOW - timedelta(minutes=5),
    )

    operator = TrustedApprovalOperator(
        operator_id="operator-1",
        principal_id="approval-principal",
        controlled_component_ids=frozenset(),
        allowed_deployments=frozenset({"deployment-1"}),
        allowed_formations=frozenset({request.param}),
        allowed_layers=frozenset({1}),
        allowed_policy_versions=frozenset({"policy-1"}),
        allowed_decisions=frozenset(ApprovalDecision),
    )

    credential = ApprovalCredential(
        key_id="approval-key",
        operator_id=operator.operator_id,
        public_key=b"\x01" * 32,
        valid_from=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=1),
    )

    verifier = TrustedVerifier(
        verifier_id="verifier-1",
        principal_id="verification-principal",
        controlled_component_ids=frozenset(),
        allowed_categories=frozenset(VerificationType),
        allowed_formations=frozenset({request.param}),
        allowed_layers=frozenset({1}),
    )

    verification_credential = VerifierCredential(
        key_id="verification-key",
        verifier_id=verifier.verifier_id,
        public_key=b"\x02" * 32,
        valid_from=NOW - timedelta(days=1),
        expires_at=NOW + timedelta(days=1),
    )

    verification_registry = VerificationAuthorityRegistry(
        (verifier,),
        (verification_credential,),
    )

    policy = VerificationPolicyBinding(
        deployment_id="deployment-1",
        policy_version=record.policy_version,
        component_id=record.component_id,
        configuration_digest="a" * 64,
        conflicting_principal_ids=frozenset({
            "remediation-principal",
        }),
    )

    approval = ReintegrationApproval(
        approval_id="approval-1",
        remediation_id=record.remediation_id,
        verification_run_id="b" * 64,
        component_id=record.component_id,
        active_component_id=record.active_component_id,
        operator_id=operator.operator_id,
        decision=ApprovalDecision.APPROVED,
        component_generation=record.component_generation,
        active_component_generation=record.active_component_generation,
        strategy_generation=record.strategy_generation,
        configuration_digest=policy.configuration_digest,
        evidence_digest="c" * 64,
        policy_version=record.policy_version,
        authorization_key_id=credential.key_id,
        authorization_proof="synthetic-not-authenticated",
        approved_at=NOW - timedelta(minutes=1),
        expires_at=NOW + timedelta(minutes=10),
        reason="Controlled authorization decision",
    )

    return {
        "record": record,
        "operator": operator,
        "credential": credential,
        "approval": approval,
        "policy": policy,
        "verification_registry": verification_registry,
    }


def authorize(case, *, registry=None, **changes):

    if registry is None:

        registry = ApprovalAuthorityRegistry(
            (case["operator"],),
            (case["credential"],),
        )

    arguments = {
        "policy": case["policy"],
        "verification_registry": (
            case["verification_registry"]
        ),
        "participating_verifier_ids": frozenset({
            "verifier-1",
        }),
        "conflicting_principal_ids": frozenset({
            "execution-principal",
        }),
        "assessment_time": NOW,
    }

    arguments.update(changes)

    return registry.authorize_decision(
        case["record"],
        case["approval"],
        **arguments,
    )


@pytest.mark.parametrize("decision", list(ApprovalDecision))
def test_authorized_operator_decision(approval_case, decision):

    case = approval_case

    case["approval"] = replace(
        case["approval"],
        decision=decision,
    )

    assert authorize(case) == case["credential"]


@pytest.mark.parametrize("mode", [
    "unknown-operator",
    "disabled-operator",
    "unknown-key",
    "wrong-key-owner",
    "expired-key",
    "future-key",
    "revoked-key",
    "unauthorized-decision",
    "unauthorized-deployment",
    "unauthorized-formation",
    "unauthorized-layer",
    "unauthorized-policy",
    "target-controlled",
    "active-controlled",
    "target-principal",
    "active-principal",
    "remediation-principal",
    "execution-principal",
    "verifier-identity",
    "verifier-principal",
    "verification-key-id",
    "verification-public-key",
    "unknown-participant",
    "wrong-remediation",
    "wrong-generation",
    "wrong-policy",
    "wrong-configuration",
    "wrong-lifecycle",
    "expired-approval",
    "future-approval",
    "consumed-approval",
    "revoked-approval",
])
def test_approval_authority_rejects_unauthorized_decision(
    approval_case, mode
):

    case = approval_case

    operator = case["operator"]

    credential = case["credential"]

    approval = case["approval"]

    record = case["record"]

    changes = {}

    extra_operators = ()

    if mode == "unknown-operator":

        approval = replace(
            approval, operator_id="unknown"
        )

    elif mode == "disabled-operator":

        operator = replace(operator, enabled=False)

    elif mode == "unknown-key":

        approval = replace(
            approval,
            authorization_key_id="unknown-key",
        )

    elif mode == "wrong-key-owner":

        other = replace(
            operator,
            operator_id="other-operator",
            principal_id="other-principal",
        )

        extra_operators = (other,)

        credential = replace(
            credential,
            operator_id=other.operator_id,
        )

    elif mode == "expired-key":

        credential = replace(
            credential, expires_at=NOW
        )

    elif mode == "future-key":

        credential = replace(
            credential,
            valid_from=NOW + timedelta(seconds=1),
        )

    elif mode == "revoked-key":

        credential = replace(
            credential, revoked_at=NOW
        )

    elif mode == "unauthorized-decision":

        operator = replace(
            operator,
            allowed_decisions=frozenset({
                ApprovalDecision.REJECTED,
            }),
        )

    elif mode == "unauthorized-deployment":

        operator = replace(
            operator,
            allowed_deployments=frozenset({
                "other-deployment",
            }),
        )

    elif mode == "unauthorized-formation":

        operator = replace(
            operator,
            allowed_formations=frozenset({
                "secondary"
                if record.formation == "primary"
                else "primary",
            }),
        )

    elif mode == "unauthorized-layer":

        operator = replace(
            operator,
            allowed_layers=frozenset({2}),
        )

    elif mode == "unauthorized-policy":

        operator = replace(
            operator,
            allowed_policy_versions=frozenset({
                "other-policy",
            }),
        )

    elif mode in (
        "target-controlled",
        "active-controlled",
    ):

        component = (
            record.component_id
            if mode == "target-controlled"
            else record.active_component_id
        )

        operator = replace(
            operator,
            controlled_component_ids=frozenset({
                component,
            }),
        )

    elif mode == "target-principal":

        operator = replace(
            operator,
            principal_id=record.component_id,
        )

    elif mode == "active-principal":

        operator = replace(
            operator,
            principal_id=record.active_component_id,
        )

    elif mode == "remediation-principal":

        operator = replace(
            operator,
            principal_id="remediation-principal",
        )

    elif mode == "execution-principal":

        operator = replace(
            operator,
            principal_id="execution-principal",
        )

    elif mode == "verifier-identity":

        operator = replace(
            operator,
            principal_id="verifier-1",
        )

    elif mode == "verifier-principal":

        operator = replace(
            operator,
            principal_id="verification-principal",
        )

    elif mode == "verification-key-id":

        credential = replace(
            credential,
            key_id="verification-key",
        )

        approval = replace(
            approval,
            authorization_key_id="verification-key",
        )

    elif mode == "verification-public-key":

        credential = replace(
            credential,
            public_key=(
                case["verification_registry"]
                .credentials[0].public_key
            ),
        )

    elif mode == "unknown-participant":

        changes["participating_verifier_ids"] = (
            frozenset({"unknown-verifier"})
        )

    elif mode == "wrong-remediation":

        approval = replace(
            approval,
            remediation_id="other-remediation",
        )

    elif mode == "wrong-generation":

        approval = replace(
            approval,
            component_generation=(
                record.component_generation + 1
            ),
        )

    elif mode == "wrong-policy":

        approval = replace(
            approval,
            policy_version="other-policy",
        )

    elif mode == "wrong-configuration":

        approval = replace(
            approval,
            configuration_digest="f" * 64,
        )

    elif mode == "wrong-lifecycle":

        case["record"] = replace(
            record,
            state=RemediationState.VERIFYING,
        )

    elif mode == "expired-approval":

        approval = replace(
            approval, expires_at=NOW
        )

    elif mode == "future-approval":

        approval = replace(
            approval,
            approved_at=NOW + timedelta(seconds=1),
        )

    elif mode == "consumed-approval":

        approval = replace(
            approval, consumed_at=NOW
        )

    elif mode == "revoked-approval":

        approval = replace(
            approval, revoked_at=NOW
        )

    else:

        raise AssertionError(mode)

    case["approval"] = approval

    registry = ApprovalAuthorityRegistry(
        (operator,) + extra_operators,
        (credential,),
    )

    with pytest.raises(PermissionError):

        authorize(
            case,
            registry=registry,
            **changes,
        )


@pytest.mark.parametrize("mode", [
    "duplicate-operator",
    "duplicate-principal",
    "cross-identity-alias",
    "duplicate-key-id",
    "duplicate-public-key",
    "orphan-credential",
])
def test_approval_registry_rejects_identity_conflicts(
    approval_case, mode
):

    operator = approval_case["operator"]

    credential = approval_case["credential"]

    operators = (operator,)

    credentials = (credential,)

    if mode == "duplicate-operator":

        operators += (operator,)

    elif mode == "duplicate-principal":

        operators += (
            replace(
                operator,
                operator_id="other-operator",
            ),
        )

    elif mode == "cross-identity-alias":

        operators += (
            replace(
                operator,
                operator_id=operator.principal_id,
                principal_id="other-principal",
            ),
        )

    elif mode == "duplicate-key-id":

        credentials += (
            replace(
                credential,
                public_key=b"\x03" * 32,
            ),
        )

    elif mode == "duplicate-public-key":

        credentials += (
            replace(
                credential,
                key_id="other-key",
            ),
        )

    else:

        credentials = (
            replace(
                credential,
                operator_id="unknown-operator",
            ),
        )

    with pytest.raises(ValueError):

        ApprovalAuthorityRegistry(
            operators,
            credentials,
        )


@pytest.mark.parametrize("mode", [
    "empty-operator",
    "nul-principal",
    "surrogate-principal",
    "mutable-component-scope",
    "empty-deployment-scope",
    "empty-policy-scope",
    "invalid-formation",
    "boolean-layer",
    "string-decision",
    "empty-decision-scope",
    "invalid-enabled",
    "short-public-key",
    "zero-public-key",
    "mutable-public-key",
    "invalid-key-period",
    "naive-key-time",
])
def test_approval_authority_rejects_malformed_provisioning(
    approval_case, mode
):

    operator = approval_case["operator"]

    credential = approval_case["credential"]

    with pytest.raises(ValueError):

        if mode == "empty-operator":

            replace(operator, operator_id="")

        elif mode == "nul-principal":

            replace(operator, principal_id="invalid\x00")

        elif mode == "surrogate-principal":

            replace(operator, principal_id="\ud800")

        elif mode == "mutable-component-scope":

            replace(
                operator,
                controlled_component_ids=set(),
            )

        elif mode == "empty-deployment-scope":

            replace(
                operator,
                allowed_deployments=frozenset(),
            )

        elif mode == "empty-policy-scope":

            replace(
                operator,
                allowed_policy_versions=frozenset(),
            )

        elif mode == "invalid-formation":

            replace(
                operator,
                allowed_formations=frozenset({"other"}),
            )

        elif mode == "boolean-layer":

            replace(
                operator,
                allowed_layers=frozenset({True}),
            )

        elif mode == "string-decision":

            replace(
                operator,
                allowed_decisions=frozenset({"APPROVED"}),
            )

        elif mode == "empty-decision-scope":

            replace(
                operator,
                allowed_decisions=frozenset(),
            )

        elif mode == "invalid-enabled":

            replace(operator, enabled=1)

        elif mode == "short-public-key":

            replace(
                credential,
                public_key=b"\x01" * 31,
            )

        elif mode == "zero-public-key":

            replace(
                credential,
                public_key=bytes(32),
            )

        elif mode == "mutable-public-key":

            replace(
                credential,
                public_key=bytearray(32),
            )

        elif mode == "invalid-key-period":

            replace(
                credential,
                expires_at=credential.valid_from,
            )

        else:

            replace(
                credential,
                valid_from=NOW.replace(tzinfo=None),
            )


def test_empty_approval_registry_denies_authorization(
    approval_case,
):

    registry = ApprovalAuthorityRegistry((), ())

    with pytest.raises(PermissionError):

        authorize(
            approval_case,
            registry=registry,
        )


def test_approval_registry_immutability(approval_case):

    registry = ApprovalAuthorityRegistry(
        (approval_case["operator"],),
        (approval_case["credential"],),
    )

    with pytest.raises(FrozenInstanceError):

        registry.operators = ()

    with pytest.raises(FrozenInstanceError):

        registry.operators[0].enabled = False

    with pytest.raises(FrozenInstanceError):

        registry.credentials[0].public_key = b"\x03" * 32


@pytest.mark.parametrize("mode", [
    "empty-participants",
    "mutable-participants",
    "mutable-conflicts",
    "naive-assessment-time",
])
def test_approval_authority_requires_valid_conflict_context(
    approval_case, mode
):

    changes = {}

    if mode == "empty-participants":

        changes["participating_verifier_ids"] = (
            frozenset()
        )

    elif mode == "mutable-participants":

        changes["participating_verifier_ids"] = {
            "verifier-1",
        }

    elif mode == "mutable-conflicts":

        changes["conflicting_principal_ids"] = set()

    else:

        changes["assessment_time"] = NOW.replace(
            tzinfo=None
        )

    with pytest.raises(ValueError):

        authorize(approval_case, **changes)


@pytest.mark.parametrize("boundary", [
    "credential-expiration",
    "approval-expiration",
])
def test_approval_authority_expiration_boundaries(
    approval_case, boundary
):

    case = approval_case

    expiration = NOW + timedelta(microseconds=1)

    if boundary == "credential-expiration":

        case["credential"] = replace(
            case["credential"],
            expires_at=expiration,
        )

    else:

        case["approval"] = replace(
            case["approval"],
            expires_at=expiration,
        )

    assert authorize(case) == case["credential"]

    with pytest.raises(PermissionError):

        authorize(
            case,
            assessment_time=expiration,
        )


def test_nonparticipating_verifier_role_remains_separate(
    approval_case,
):

    case = approval_case

    registry = case["verification_registry"]

    unrelated = replace(
        registry.verifiers[0],
        verifier_id="unrelated-verifier",
        principal_id=case["operator"].principal_id,
    )

    case["verification_registry"] = (
        VerificationAuthorityRegistry(
            registry.verifiers + (unrelated,),
            registry.credentials,
        )
    )

    with pytest.raises(
        PermissionError,
        match="identity separation",
    ):

        authorize(case)


def test_multiple_approval_credentials_preserve_ownership(
    approval_case,
):

    case = approval_case

    additional = replace(
        case["credential"],
        key_id="additional-approval-key",
        public_key=b"\x03" * 32,
    )

    registry = ApprovalAuthorityRegistry(
        (case["operator"],),
        (case["credential"], additional),
    )

    case["approval"] = replace(
        case["approval"],
        authorization_key_id=additional.key_id,
    )

    assert authorize(
        case,
        registry=registry,
    ) == additional


def test_approval_registry_rejects_mutable_inventory(
    approval_case,
):

    with pytest.raises(ValueError):

        ApprovalAuthorityRegistry(
            [approval_case["operator"]],
            (approval_case["credential"],),
        )

    with pytest.raises(ValueError):

        ApprovalAuthorityRegistry(
            (approval_case["operator"],),
            [approval_case["credential"]],
        )
