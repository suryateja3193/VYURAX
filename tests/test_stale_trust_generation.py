"""Permanent cross-module stale trust-generation regression tests.

These tests exercise actual persistent component and strategy
generation changes. Matching synthetic evidence and approvals
does not establish operational authorization.
"""

from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256

import pytest

from backend.app.core.component_manager import (
    ComponentManager,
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

CHANGED_STRATEGY_DIGEST = sha256(
    b"changed-strategy-configuration"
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

VALIDATION_KWARGS = {
    "expected_verification_run_id": "run-test",
    "expected_configuration_digest": COMPONENT_DIGEST,
}

PATTERNS = (
    "target-trust-invalidation",
    "active-status-change",
    "active-trust-invalidation",
    "strategy-configuration-change",
    "forced-strategy-advancement",
    "strategy-binding-invalidation",
    "historical-strategy-recurrence",
    "policy-version-change",
    "noop-preservation",
)


@pytest.fixture(params=tuple(Formation))
def formation(request):
    return request.param


def persisted_component(store, component_id):

    rows = store.get_components(component_id)

    assert len(rows) == 1

    row = rows[0]

    return SecurityComponent(
        component_id=row["component_id"],
        layer_id=row["layer_id"],
        formation=Formation(row["formation"]),
        function=row["function"],
        role=ComponentRole(row["role"]),
        status=ComponentStatus(row["status"]),
        standby_for=row["standby_for"],
        config_verified=row["config_verified"],
        component_generation=row["component_generation"],
    )


def read_context(
    store,
    identity,
    target_id,
    active_id,
    policy_version,
):

    return build_trust_generation_context(
        persisted_component(store, target_id),
        persisted_component(store, active_id),
        store.get_strategy_revision(*identity),
        policy_version=policy_version,
    )


def generations(context):

    return (
        context.component_generation,
        context.active_component_generation,
        context.strategy_generation,
    )


def advance(
    store,
    identity,
    generation,
    strategy_id,
    digest,
    *,
    force=False,
):

    return store.advance_strategy_revision(
        *identity,
        expected_generation=generation,
        active_strategy_id=strategy_id,
        configuration_digest=digest,
        force_advance=force,
    )


def validate_all(record, evidence, approval, context):

    assert validate_remediation_generation(
        record, context
    ) is True

    assert validate_evidence_generation(
        record,
        evidence,
        context,
        **VALIDATION_KWARGS,
    ) is True

    assert validate_approval_generation(
        record,
        evidence,
        approval,
        context,
        **VALIDATION_KWARGS,
    ) is True


def make_trust_records(
    formation,
    target_id,
    active_id,
):

    common = {
        "remediation_id": "remediation-test",
        "component_id": target_id,
        "active_component_id": active_id,
        "component_generation": 0,
        "active_component_generation": 0,
        "strategy_generation": 1,
        "policy_version": "policy-v1",
    }

    record = RemediationRecord(
        **common,
        recovery_id="recovery-test",
        formation=formation.value,
        layer_id=1,
        function="external_perimeter_defense",
        state=RemediationState.AWAITING_APPROVAL,
        reason="Permanent stale trust regression",
        created_at=NOW,
        updated_at=NOW,
    )

    evidence = TrustVerificationResult(
        **common,
        verification_id="verification-test",
        verification_run_id="run-test",
        verification_type=(
            VerificationType.CONFIGURATION_INTEGRITY
        ),
        verifier_id="verifier-test",
        result=VerificationOutcome.PASSED,
        configuration_digest=COMPONENT_DIGEST,
        evidence_digest=EVIDENCE_DIGEST,
        attestation_key_id="attestation-key-test",
        attestation="synthetic-attestation",
        verified_at=NOW,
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
        approved_at=NOW,
        expires_at=NOW + timedelta(hours=1),
        reason="Permanent stale trust regression",
    )

    return record, evidence, approval


# ==============================================
# 2. CROSS-MODULE INTEGRATION MATRIX
# ==============================================

@pytest.mark.parametrize("pattern", PATTERNS)
def test_persistent_generation_changes_invalidate_historical_trust(
    tmp_path,
    formation,
    pattern,
):

    path = tmp_path / "stale-trust.sqlite3"

    store = EventStore(path)

    manager = ComponentManager(event_store=store)

    active_id = f"{formation.value}-active"
    target_id = f"{formation.value}-target"

    identity = (formation.value, 1)

    opposite = (
        "secondary"
        if formation is Formation.PRIMARY
        else "primary"
    )

    unrelated_identity = (opposite, 8)

    manager.register(
        SecurityComponent(
            component_id=active_id,
            layer_id=1,
            formation=formation,
            function="external_perimeter_defense",
            role=ComponentRole.ACTIVE,
            status=ComponentStatus.HEALTHY,
            config_verified=True,
        )
    )

    manager.register(
        SecurityComponent(
            component_id=target_id,
            layer_id=1,
            formation=formation,
            function="external_perimeter_defense",
            role=ComponentRole.STANDBY,
            status=ComponentStatus.FENCED,
            standby_for=active_id,
            config_verified=False,
        )
    )

    store.initialize_strategy_revision(*identity)

    initial_revision = advance(
        store,
        identity,
        0,
        "strategy-a",
        STRATEGY_DIGEST,
    )

    unrelated = store.initialize_strategy_revision(
        *unrelated_identity
    )

    context = read_context(
        store,
        identity,
        target_id,
        active_id,
        "policy-v1",
    )

    assert generations(context) == (0, 0, 1)

    record, evidence, approval = make_trust_records(
        formation,
        target_id,
        active_id,
    )

    def snapshot_models():

        return (
            asdict(record),
            asdict(evidence),
            asdict(approval),
            asdict(context),
        )

    original_models = snapshot_models()

    before_components = store.get_components()
    before_revisions = store.get_strategy_revisions()
    before_journal = store.get_recovery_records()

    assert len(before_components) == 2

    validate_all(record, evidence, approval, context)

    expected_generations = (0, 0, 1)
    policy_version = "policy-v1"
    mismatch = None

    # ==========================================
    # 3. ACTUAL GENERATION MUTATIONS
    # ==========================================

    if pattern == "target-trust-invalidation":

        manager.invalidate_component_trust(
            target_id,
            expected_generation=0,
        )

        expected_generations = (1, 0, 1)
        mismatch = "component_generation"

    elif pattern == "active-status-change":

        manager.update_component_status(
            active_id,
            ComponentStatus.DEGRADED,
            expected_generation=0,
        )

        expected_generations = (0, 1, 1)
        mismatch = "active_component_generation"

    elif pattern == "active-trust-invalidation":

        manager.invalidate_component_trust(
            active_id,
            expected_generation=0,
        )

        expected_generations = (0, 1, 1)
        mismatch = "active_component_generation"

    elif pattern == "strategy-configuration-change":

        advance(
            store,
            identity,
            1,
            "strategy-a",
            CHANGED_STRATEGY_DIGEST,
        )

        expected_generations = (0, 0, 2)
        mismatch = "strategy_generation"

    elif pattern == "forced-strategy-advancement":

        advance(
            store,
            identity,
            1,
            "strategy-a",
            STRATEGY_DIGEST,
            force=True,
        )

        expected_generations = (0, 0, 2)
        mismatch = "strategy_generation"

    elif pattern == "strategy-binding-invalidation":

        invalidated = advance(
            store,
            identity,
            1,
            None,
            None,
        )

        assert invalidated["strategy_generation"] == 2
        assert invalidated["active_strategy_id"] is None
        assert invalidated["configuration_digest"] is None

    elif pattern == "historical-strategy-recurrence":

        intermediate = advance(
            store,
            identity,
            1,
            "strategy-b",
            CHANGED_STRATEGY_DIGEST,
        )

        assert intermediate["strategy_generation"] == 2

        restored = advance(
            store,
            identity,
            2,
            "strategy-a",
            STRATEGY_DIGEST,
        )

        assert restored["strategy_generation"] == 3

        assert restored["active_strategy_id"] == (
            initial_revision["active_strategy_id"]
        )

        assert restored["configuration_digest"] == (
            initial_revision["configuration_digest"]
        )

        expected_generations = (0, 0, 3)
        mismatch = "strategy_generation"

    elif pattern == "policy-version-change":

        # Policy persistence is outside this milestone.
        # Simulate a new authoritative policy selection.

        policy_version = "policy-v2"
        mismatch = "policy_version"

    elif pattern == "noop-preservation":

        manager.update_component_status(
            target_id,
            ComponentStatus.FENCED,
            expected_generation=0,
        )

        manager.update_component_status(
            active_id,
            ComponentStatus.HEALTHY,
            expected_generation=0,
        )

        assert advance(
            store,
            identity,
            1,
            "strategy-a",
            STRATEGY_DIGEST,
        ) == initial_revision

        assert store.get_components() == before_components

        assert store.get_strategy_revisions() == before_revisions

    else:

        raise AssertionError(pattern)

    # ==========================================
    # 4. REOPEN AND VERIFY DURABLE STATE
    # ==========================================

    reopened = EventStore(path)

    assert reopened.get_components() == store.get_components()

    assert reopened.get_strategy_revisions() == (
        store.get_strategy_revisions()
    )

    for component_id in (target_id, active_id):

        assert manager.get_component_snapshot(
            component_id
        ) == persisted_component(
            reopened, component_id
        )

    if pattern in (
        "target-trust-invalidation",
        "active-status-change",
        "active-trust-invalidation",
        "policy-version-change",
    ):

        assert reopened.get_strategy_revisions() == (
            before_revisions
        )

    if pattern in (
        "strategy-configuration-change",
        "forced-strategy-advancement",
        "strategy-binding-invalidation",
        "historical-strategy-recurrence",
        "policy-version-change",
    ):

        assert reopened.get_components() == before_components

    components_after = reopened.get_components()
    revisions_after = reopened.get_strategy_revisions()

    def current_context():

        return read_context(
            reopened,
            identity,
            target_id,
            active_id,
            policy_version,
        )

    # ==========================================
    # 5. HISTORICAL BINDING REJECTION
    # ==========================================

    if pattern == "strategy-binding-invalidation":

        with pytest.raises(
            ValueError,
            match="(?i)strategy binding is unknown",
        ):

            current_context()

    else:

        current = current_context()

        assert generations(current) == expected_generations

        if pattern == "noop-preservation":

            assert current == context

            validate_all(
                record,
                evidence,
                approval,
                current,
            )

        else:

            assert mismatch is not None

            # All three interfaces reject the old bindings
            # when compared with updated snapshots.

            with pytest.raises(
                ValueError,
                match=rf"Remediation {mismatch} mismatch",
            ):

                validate_remediation_generation(
                    record,
                    current,
                )

            with pytest.raises(
                ValueError,
                match=rf"Remediation {mismatch} mismatch",
            ):

                validate_evidence_generation(
                    record,
                    evidence,
                    current,
                    **VALIDATION_KWARGS,
                )

            with pytest.raises(
                ValueError,
                match=rf"Remediation {mismatch} mismatch",
            ):

                validate_approval_generation(
                    record,
                    evidence,
                    approval,
                    current,
                    **VALIDATION_KWARGS,
                )

            bindings = {
                "component_generation": (
                    current.component_generation
                ),
                "active_component_generation": (
                    current.active_component_generation
                ),
                "strategy_generation": (
                    current.strategy_generation
                ),
                "policy_version": current.policy_version,
            }

            # Synthetic matching controls only.
            # These do not represent new verified evidence
            # or newly authenticated operator authorization.

            matching_record = replace(record, **bindings)
            matching_evidence = replace(evidence, **bindings)
            matching_approval = replace(approval, **bindings)

            with pytest.raises(
                ValueError,
                match=(
                    rf"Verification evidence {mismatch} mismatch"
                ),
            ):

                validate_evidence_generation(
                    matching_record,
                    evidence,
                    current,
                    **VALIDATION_KWARGS,
                )

            with pytest.raises(
                ValueError,
                match=(
                    rf"Reintegration approval {mismatch} mismatch"
                ),
            ):

                validate_approval_generation(
                    matching_record,
                    matching_evidence,
                    approval,
                    current,
                    **VALIDATION_KWARGS,
                )

            validate_all(
                matching_record,
                matching_evidence,
                matching_approval,
                current,
            )

    # ==========================================
    # 6. HISTORICAL CONTEXT BOUNDARY
    # ==========================================

    # Historical records still match historical contexts.
    # The utilities cannot independently establish freshness.

    validate_all(
        record,
        evidence,
        approval,
        context,
    )

    assert snapshot_models() == original_models

    # ==========================================
    # 7. STATE PRESERVATION
    # ==========================================

    assert reopened.get_components() == components_after

    assert reopened.get_strategy_revisions() == revisions_after

    target = persisted_component(reopened, target_id)

    assert target.role is ComponentRole.STANDBY
    assert target.status is ComponentStatus.FENCED
    assert target.config_verified is False
    assert target.standby_for == active_id

    assert approval.consumed_at is None
    assert approval.revoked_at is None

    assert reopened.get_strategy_revision(
        *unrelated_identity
    ) == unrelated

    assert reopened.get_recovery_records() == before_journal

    final_store = EventStore(path)

    assert final_store.get_components() == components_after

    assert final_store.get_strategy_revisions() == revisions_after

    assert final_store.get_recovery_records() == before_journal
