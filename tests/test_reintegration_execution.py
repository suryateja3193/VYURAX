"""Permanent simulation-only reintegration execution regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import timedelta

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core.approval_authority import (
    ApprovalAuthorityRegistry,
)

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
)

from backend.app.core.quarantine_policy import IsolationMode

from backend.app.core.reintegration_execution import (
    LaboratoryReintegrationAuthorization,
    SimulatedReintegrationAdapter,
    SimulatedReintegrationResource,
    authenticate_reintegration_authorization,
    authorize_operational_reintegration_execution,
    canonical_reintegration_authorization_payload,
    inventory_digest,
)

from backend.app.models.acrr_models import ApprovalDecision

from test_quarantine_policy import quarantine_case
from test_forensic_evidence import evidence_case
from test_remediation_execution import remediation_case
from test_assessment_policy import assessment_case

from test_assessment_integration import authenticated_case

from test_reintegration_policy import (
    reintegration_case,
    build,
    plan_arguments,
)


@pytest.fixture
def execution_case(reintegration_case):

    case = dict(reintegration_case)

    key = Ed25519PrivateKey.generate()

    credential = replace(
        case["approval_credential"],
        public_key=key.public_key().public_bytes_raw(),
    )

    registry = ApprovalAuthorityRegistry(
        operators=(case["approval_operator"],),
        credentials=(credential,),
    )

    case.update({
        "approval_key": key,
        "approval_credential": credential,
        "approval_registry": registry,
    })

    plan = build(case)

    resources = [
        SimulatedReintegrationResource(
            resource_id=plan.target_resource_id,
            configuration_digest=plan.configuration_digest,
            component=plan.target,
        ),
        SimulatedReintegrationResource(
            resource_id=plan.active_resource_id,
            configuration_digest="a" * 64,
            component=plan.active_partner,
        ),
    ]

    for identity in sorted(
        case["reintegration_policy"].protected_resource_ids
        - {
            plan.target_resource_id,
            plan.active_resource_id,
        }
    ):

        resources.append(
            SimulatedReintegrationResource(
                resource_id=identity,
                configuration_digest="b" * 64,
            )
        )

    resources.append(
        SimulatedReintegrationResource(
            resource_id="unrelated-laboratory-resource",
            configuration_digest="c" * 64,
        )
    )

    resources = tuple(resources)

    case.update({
        "plan": plan,
        "resources": resources,
        "reintegration_adapter": (
            SimulatedReintegrationAdapter(resources)
        ),
    })

    return case


def authorization(case, **changes):

    plan = case["plan"]

    values = {
        "plan_id": plan.plan_id,
        "operator_id": plan.operator_id,
        "principal_id": plan.operator_principal_id,
        "key_id": case["approval_credential"].key_id,
        "decision": ApprovalDecision.APPROVED,
        "signed_at": case["assessment_time"],
        "expires_at": plan.expires_at,
        "signature": bytes(64),
    }

    values.update(changes)

    unsigned = LaboratoryReintegrationAuthorization(
        **values
    )

    return replace(
        unsigned,
        signature=case["approval_key"].sign(
            canonical_reintegration_authorization_payload(
                unsigned
            )
        ),
    )


def execute(case, approved=None, **changes):

    if approved is None:
        approved = authorization(case)

    arguments = plan_arguments(case)

    arguments.update(changes)

    return case["reintegration_adapter"].execute(
        case["plan"],
        approved,
        **arguments,
    )


def test_simulated_reintegration_transition(execution_case):

    case = execution_case

    adapter = case["reintegration_adapter"]

    plan = case["plan"]

    approved = authorization(case)

    before = adapter.snapshot()

    authenticated = (
        authenticate_reintegration_authorization(
            approved,
            plan,
            **plan_arguments(case),
        )
    )

    assert authenticated == approved

    receipt = execute(case, approved)

    after = adapter.snapshot()

    prior = {
        item.resource_id: item
        for item in before
    }

    current = {
        item.resource_id: item
        for item in after
    }

    assert prior.keys() == current.keys()

    restored = current[plan.target_resource_id]

    assert restored.component.role is ComponentRole.STANDBY

    assert restored.component.status is ComponentStatus.HEALTHY

    assert restored.component.config_verified is True

    assert restored.component.component_generation == (
        plan.target.component_generation + 1
    )

    assert restored.component.standby_for == (
        plan.active_partner.component_id
    )

    assert restored.component.formation == plan.target.formation

    assert restored.component.layer_id == plan.target.layer_id

    assert restored.component.function == plan.target.function

    assert restored.configuration_digest == (
        plan.configuration_digest
    )

    for identity in prior:

        if identity != plan.target_resource_id:
            assert prior[identity] == current[identity]

    assert receipt.mode is IsolationMode.SIMULATION

    assert receipt.plan_id == plan.plan_id

    assert receipt.authorization_id == approved.authorization_id

    assert receipt.before_inventory_digest == (
        inventory_digest(before)
    )

    assert receipt.after_inventory_digest == (
        inventory_digest(after)
    )

    assert receipt.resulting_generation == (
        plan.proposed_target_generation
    )

    assert adapter.get_receipt(plan.plan_id) == receipt

    assert len(receipt.receipt_id) == 64

    with pytest.raises(FrozenInstanceError):
        receipt.resulting_generation = 0

    with pytest.raises(PermissionError):
        authorize_operational_reintegration_execution(
            receipt
        )

    with pytest.raises(PermissionError):
        authorize_operational_reintegration_execution(
            approved
        )


@pytest.mark.parametrize("mode", [
    "wrong-signature",
    "unknown-key",
    "wrong-plan",
    "rejected",
    "wrong-operator",
    "revoked-key",
    "future-signature",
    "wrong-domain",
])
def test_invalid_reintegration_authorization(
    execution_case,
    mode,
):

    case = execution_case

    adapter = case["reintegration_adapter"]

    before = adapter.snapshot()

    approved = authorization(case)

    changes = {}

    if mode == "wrong-signature":

        signature = approved.signature

        approved = replace(
            approved,
            signature=(
                bytes([signature[0] ^ 1])
                + signature[1:]
            ),
        )

    elif mode == "unknown-key":

        approved = authorization(
            case,
            key_id="unknown-approval-key",
        )

    elif mode == "wrong-plan":

        approved = authorization(
            case,
            plan_id=(
                "f" * 64
                if case["plan"].plan_id != "f" * 64
                else "e" * 64
            ),
        )

    elif mode == "rejected":

        approved = authorization(
            case,
            decision=ApprovalDecision.REJECTED,
        )

    elif mode == "wrong-operator":

        approved = authorization(
            case,
            operator_id="other-operator",
        )

    elif mode == "revoked-key":

        credential = replace(
            case["approval_credential"],
            revoked_at=case["assessment_time"],
        )

        changes["approval_registry"] = (
            ApprovalAuthorityRegistry(
                operators=(case["approval_operator"],),
                credentials=(credential,),
            )
        )

    elif mode == "future-signature":

        approved = authorization(
            case,
            signed_at=(
                case["assessment_time"]
                + timedelta(seconds=1)
            ),
        )

    else:

        approved = replace(
            approved,
            signature=case["approval_key"].sign(
                b"DIFFERENT:LABORATORY:DOMAIN\x00"
                + canonical_reintegration_authorization_payload(
                    approved
                )
            ),
        )

    with pytest.raises(PermissionError):

        execute(
            case,
            approved,
            **changes,
        )

    assert adapter.snapshot() == before

    assert adapter.get_receipt(
        case["plan"].plan_id
    ) is None


@pytest.mark.parametrize("mode", [
    "duplicate-resource",
    "duplicate-component",
    "missing-active",
    "changed-target-configuration",
    "changed-active-generation",
])
def test_simulated_inventory_rejection(
    execution_case,
    mode,
):

    case = execution_case

    plan = case["plan"]

    resources = case["resources"]

    if mode == "duplicate-resource":

        with pytest.raises(ValueError):

            SimulatedReintegrationAdapter(
                resources + (resources[0],)
            )

        return

    if mode == "duplicate-component":

        with pytest.raises(ValueError):

            SimulatedReintegrationAdapter(
                resources + (
                    replace(
                        resources[0],
                        resource_id="duplicate-component-resource",
                    ),
                )
            )

        return

    if mode == "missing-active":

        resources = tuple(
            item
            for item in resources
            if item.resource_id != plan.active_resource_id
        )

    elif mode == "changed-target-configuration":

        resources = tuple(
            replace(
                item,
                configuration_digest=(
                    "f" * 64
                    if item.configuration_digest != "f" * 64
                    else "e" * 64
                ),
            )
            if item.resource_id == plan.target_resource_id
            else item
            for item in resources
        )

    else:

        resources = tuple(
            replace(
                item,
                component=replace(
                    item.component,
                    component_generation=(
                        item.component.component_generation + 1
                    ),
                ),
            )
            if item.resource_id == plan.active_resource_id
            else item
            for item in resources
        )

    adapter = SimulatedReintegrationAdapter(
        resources
    )

    case = dict(
        case,
        reintegration_adapter=adapter,
    )

    before = adapter.snapshot()

    with pytest.raises(PermissionError):

        execute(case)

    assert adapter.snapshot() == before

    assert adapter.get_receipt(plan.plan_id) is None


def test_reintegration_repeated_execution(execution_case):

    case = execution_case

    adapter = case["reintegration_adapter"]

    approved = authorization(case)

    first = execute(case, approved)

    after = adapter.snapshot()

    repeated = execute(case, approved)

    assert repeated == first

    assert adapter.snapshot() == after

    different = authorization(
        case,
        expires_at=(
            approved.expires_at
            - timedelta(microseconds=1)
        ),
    )

    assert different.authorization_id != (
        approved.authorization_id
    )

    with pytest.raises(
        PermissionError,
        match="Conflicting repeated reintegration",
    ):

        execute(case, different)

    assert adapter.snapshot() == after

    assert adapter.get_receipt(
        case["plan"].plan_id
    ) == first


def test_reintegration_authorization_expiration(
    execution_case,
):

    case = execution_case

    adapter = case["reintegration_adapter"]

    approved = authorization(
        case,
        expires_at=(
            case["assessment_time"]
            + timedelta(seconds=1)
        ),
    )

    before = adapter.snapshot()

    with pytest.raises(PermissionError):

        execute(
            case,
            approved,
            assessment_time=approved.expires_at,
        )

    assert adapter.snapshot() == before

    assert adapter.get_receipt(
        case["plan"].plan_id
    ) is None


def test_reintegration_preserves_original_security_state(
    execution_case,
):

    case = execution_case

    target_before = replace(
        case["target_component"]
    )

    active_before = replace(
        case["active_component"]
    )

    forensic_before = tuple(
        case["repository"].read(
            item.artifact_id,
            expected_head=item.custody_head,
        )
        for item in case["checkpoints"]
    )

    remediation_before = case["adapter"].snapshot()

    record_before = case["record"]

    approved = authorization(case)

    receipt = execute(case, approved)

    assert case["target_component"] == target_before

    assert target_before.status is ComponentStatus.FENCED

    assert not target_before.config_verified

    assert case["active_component"] == active_before

    assert case["record"] == record_before

    assert case["adapter"].snapshot() == remediation_before

    assert forensic_before == tuple(
        case["repository"].read(
            item.artifact_id,
            expected_head=item.custody_head,
        )
        for item in case["checkpoints"]
    )

    with pytest.raises(PermissionError):

        replace(
            approved,
            mode=IsolationMode.ENFORCEMENT,
        )

    with pytest.raises(PermissionError):

        replace(
            receipt,
            mode=IsolationMode.ENFORCEMENT,
        )

    with pytest.raises(PermissionError):

        authorize_operational_reintegration_execution(
            receipt
        )
