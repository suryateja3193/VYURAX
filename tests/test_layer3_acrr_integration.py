from contextlib import closing
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import runpy
import sqlite3

import pytest

from backend.app.core.event_store import EventStore

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole as CR,
    ComponentStatus as CS,
    Formation as F,
    SecurityComponent,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState as S,
)

from backend.app.core.layer3_identity_telemetry import (
    IdentityEventCategory as C,
    IdentityEventOutcome as V,
    IdentityTelemetryBatch,
    TelemetryAvailability as A,
    TelemetryEnvelope,
    event_fingerprint,
)

from backend.app.core import layer3_acrr_integration as engine

from backend.app.core.layer3_acrr_integration import (
    Layer3RemediationRequest,
    IdentityRemediationAction as Action,
    IdentityRemediationOutcome as O,
    IdentityRemediationReason as R,
    assess_layer3_remediation_reference,
)


H = runpy.run_path(
    str(Path(__file__).with_name("test_layer3_identity_telemetry.py"))
)


def now():
    return datetime.now(timezone.utc)


def laboratory(
    tmp_path,
    formation=F.PRIMARY,
    reversed_roles=False,
    prepare=True,
):
    """Isolated synthetic recovery and actual ACRR preparation fixture."""

    path = tmp_path / "layer3-acrr-fixture.sqlite3"
    store = EventStore(path)
    manager = ComponentManager(event_store=store)

    prefix = f"L3-{formation.value.upper()}"

    target_id = prefix + (
        "-STANDBY" if reversed_roles else "-ACTIVE"
    )

    active_id = prefix + (
        "-ACTIVE" if reversed_roles else "-STANDBY"
    )

    source = SecurityComponent(
        component_id=target_id,
        layer_id=3,
        formation=formation,
        function="identity_access_reference",
        role=CR.ACTIVE,
        status=CS.COMPROMISED,
        config_verified=False,
    )

    replacement = SecurityComponent(
        component_id=active_id,
        layer_id=3,
        formation=formation,
        function=source.function,
        role=CR.STANDBY,
        status=CS.HEALTHY,
        standby_for=target_id,
        config_verified=True,
    )

    manager.register_many([source, replacement])

    assert store.create_recovery_record(
        recovery_id="recovery-1",
        active_component_id=target_id,
        standby_component_id=active_id,
        formation=formation.value,
        layer_id=3,
        previous_status="compromised",
        reason="Synthetic isolated recovery fixture",
    ) is True

    # Synthetic post-recovery state, only in this test database.
    # This does not represent execution of external recovery.

    stamp = now().isoformat()

    with closing(sqlite3.connect(path)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")

        with connection:
            columns = {
                row[1]
                for row in connection.execute(
                    "PRAGMA table_info(recovery_journal)"
                )
            }

            if "completed_at" in columns:
                connection.execute(
                    """
                    UPDATE recovery_journal
                    SET state='COMPLETED',
                        updated_at=?,
                        completed_at=?
                    WHERE recovery_id='recovery-1'
                    """,
                    (stamp, stamp),
                )
            else:
                connection.execute(
                    """
                    UPDATE recovery_journal
                    SET state='COMPLETED', updated_at=?
                    WHERE recovery_id='recovery-1'
                    """,
                    (stamp,),
                )

            connection.execute(
                """
                DELETE FROM component_operation_claims
                WHERE recovery_id='recovery-1'
                """
            )

            connection.execute(
                """
                UPDATE security_components
                SET role='standby',
                    status='fenced',
                    standby_for=?,
                    config_verified=0,
                    component_generation=1,
                    updated_at=?
                WHERE component_id=?
                """,
                (active_id, stamp, target_id),
            )

            connection.execute(
                """
                UPDATE security_components
                SET role='active',
                    status='healthy',
                    standby_for=NULL,
                    config_verified=1,
                    component_generation=1,
                    updated_at=?
                WHERE component_id=?
                """,
                (stamp, active_id),
            )

    store.initialize_strategy_revision(
        formation.value, 3
    )

    store.advance_strategy_revision(
        formation.value,
        3,
        expected_generation=0,
        active_strategy_id="identity-strategy",
        configuration_digest="a"*64,
    )

    context = TrustGenerationContext(
        component_id=target_id,
        active_component_id=active_id,
        formation=formation.value,
        layer_id=3,
        function=source.function,
        component_generation=1,
        active_component_generation=1,
        strategy_generation=1,
        active_strategy_id="identity-strategy",
        strategy_configuration_digest="a"*64,
        policy_version="identity-policy-v1",
    )

    timestamp = now()

    remediation = RemediationRecord(
        remediation_id="remediation-1",
        recovery_id="recovery-1",
        component_id=context.component_id,
        active_component_id=context.active_component_id,
        formation=context.formation,
        layer_id=context.layer_id,
        function=context.function,
        state=S.PREPARED,
        component_generation=context.component_generation,
        active_component_generation=context.active_component_generation,
        strategy_generation=context.strategy_generation,
        policy_version=context.policy_version,
        reason="Isolated identity remediation review",
        created_at=timestamp,
        updated_at=timestamp,
        completed_at=None,
        failure_reason=None,
    )

    if prepare:
        assert store.create_remediation_record(
            remediation,
            context,
            actor_id="laboratory-operator",
        ) is True

    inventory = H["inventory_at"]()
    timestamp = now()

    event = H["event"](
        inventory,
        category=C.AUTHENTICATION,
        outcome=V.FAILED,
        occurred_at=timestamp,
        observed_at=timestamp,
    )

    request = Layer3RemediationRequest(
        remediation_id=remediation.remediation_id,
        context=context,
        subject=event.subject,
        action=Action.REVIEW_ONLY,
        event_id=event.event_id,
        origin_reference=event.origin_reference,
        evidence_sha256=event_fingerprint(event),
        observed_at=timestamp,
    )

    return path, {
        "request": request,
        "telemetry": H["batch"](event),
        "inventory": inventory,
        "evaluated_at": timestamp,
    }, event


def evaluate(path, values, **changes):
    arguments = {**values, **changes}

    with closing(sqlite3.connect(
        path.as_uri()+"?mode=ro",
        uri=True,
    )) as connection:
        connection.row_factory = sqlite3.Row

        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")

        before = connection.total_changes

        result = assess_layer3_remediation_reference(
            connection=connection,
            **arguments,
        )

        assert connection.total_changes == before
        assert connection.in_transaction

        assert connection.execute(
            "PRAGMA query_only"
        ).fetchone()[0] == 1

        connection.rollback()

        return result


def restricted(result):
    for name in (
        "access_granted",
        "account_suspended",
        "credential_revoked",
        "sessions_terminated",
        "privileges_restored",
        "trust_restored",
        "remediation_executed",
        "journal_mutated",
        "ownership_acquired",
        "durable_idempotency_enforced",
        "identity_evidence_provenance_authenticated",
        "identity_operation_binding_authenticated",
        "snapshot_provenance_authenticated",
        "external_remediation_verified",
        "operationally_authorized",
        "operational_execution_authorized",
    ):
        assert getattr(result, name) is False

    assert result.human_review_required is True
    assert result.fresh_authentication_required is True
    assert result.fresh_authorization_required is True


def reviewable(result):
    assert result.outcome is O.REVIEWABLE_REFERENCE
    assert result.reason is R.REFERENCE_ONLY
    assert result.recorded_state is S.PREPARED
    assert result.reference_fingerprint is not None
    assert len(result.reference_fingerprint) == 64
    assert result.history_entries == 1
    assert result.ownership_reference_verified is True
    assert result.generation_reference_verified is True
    assert result.evidence_reference_verified is True

    restricted(result)


def blocked(result, reason, outcome=O.REJECTED):
    assert result.outcome is outcome
    assert result.reason is reason
    assert result.reference_fingerprint is None
    assert result.requested_action is None
    assert result.evidence_reference_verified is False

    restricted(result)


@pytest.mark.parametrize("formation", list(F))
@pytest.mark.parametrize("reversed_roles", [False, True])
@pytest.mark.parametrize(
    "action",
    [
        Action.REVIEW_ONLY,
        Action.ACCOUNT_SUSPENSION_REFERENCE,
        Action.CREDENTIAL_REVOCATION_REFERENCE,
    ],
)
def test_reviewable_reference(
    tmp_path, formation, reversed_roles, action
):
    path, values, event = laboratory(
        tmp_path,
        formation,
        reversed_roles=reversed_roles,
    )

    request = replace(values["request"], action=action)

    result = evaluate(path, values, request=request)

    reviewable(result)

    assert result.requested_action is action
    assert result.evidence_sha256 == event_fingerprint(event)


def test_trust_restoration_prohibited(tmp_path):
    path, values, _ = laboratory(tmp_path)

    request = replace(
        values["request"],
        action=Action.TRUST_RESTORATION_REFERENCE,
    )

    blocked(
        evaluate(path, values, request=request),
        R.TRUST_RESTORATION_PROHIBITED,
    )


def test_missing_remediation(tmp_path):
    path, values, _ = laboratory(
        tmp_path, prepare=False
    )

    blocked(
        evaluate(path, values),
        R.REMEDIATION_MISSING,
        O.UNKNOWN,
    )


def test_unknown_remediation_id(tmp_path):
    path, values, _ = laboratory(tmp_path)

    request = replace(
        values["request"],
        remediation_id="unknown-remediation",
    )

    blocked(
        evaluate(path, values, request=request),
        R.REMEDIATION_MISSING,
        O.UNKNOWN,
    )


@pytest.mark.parametrize("layer", [1, 2, 4, 5, 6, 7, 8])
def test_cross_layer_context_rejected(tmp_path, layer):
    path, values, _ = laboratory(tmp_path)

    request = values["request"]

    changed = replace(
        request,
        context=replace(
            request.context,
            layer_id=layer,
        ),
    )

    blocked(
        evaluate(path, values, request=changed),
        R.SCOPE_MISMATCH,
    )


def test_cross_formation_context_rejected(tmp_path):
    path, values, _ = laboratory(tmp_path)

    request = values["request"]

    changed = replace(
        request,
        context=replace(
            request.context,
            formation="secondary",
        ),
    )

    blocked(
        evaluate(path, values, request=changed),
        R.SCOPE_MISMATCH,
    )


@pytest.mark.parametrize(
    "field",
    [
        "component_generation",
        "active_component_generation",
        "strategy_generation",
    ],
)
def test_generation_binding(tmp_path, field):
    path, values, _ = laboratory(tmp_path)

    request = values["request"]

    changed = replace(
        request,
        context=replace(
            request.context,
            **{field: 2},
        ),
    )

    blocked(
        evaluate(path, values, request=changed),
        R.GENERATION_BINDING_MISMATCH,
    )


def test_policy_version_binding(tmp_path):
    path, values, _ = laboratory(tmp_path)

    request = values["request"]

    changed = replace(
        request,
        context=replace(
            request.context,
            policy_version="different-policy",
        ),
    )

    blocked(
        evaluate(path, values, request=changed),
        R.GENERATION_BINDING_MISMATCH,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("active_strategy_id", "different-strategy"),
        ("strategy_configuration_digest", "b"*64),
    ],
)
def test_current_strategy_binding(tmp_path, field, value):
    path, values, _ = laboratory(tmp_path)

    request = values["request"]

    changed = replace(
        request,
        context=replace(
            request.context,
            **{field: value},
        ),
    )

    blocked(
        evaluate(path, values, request=changed),
        R.BASELINE_INVALID,
    )


def test_missing_durable_claim(tmp_path):
    path, values, _ = laboratory(tmp_path)

    with closing(sqlite3.connect(path)) as connection:
        with connection:
            connection.execute(
                """
                DELETE FROM component_operation_claims
                WHERE remediation_id='remediation-1'
                """
            )

    blocked(
        evaluate(path, values),
        R.OWNERSHIP_UNVERIFIED,
    )


def test_malformed_history_rejected(tmp_path):
    path, values, _ = laboratory(tmp_path)

    # Verify the real append-only protection first.
    before = snapshot(path)

    with closing(sqlite3.connect(path)) as connection:
        with pytest.raises(
            sqlite3.IntegrityError,
            match="Remediation history records are append-only",
        ):
            with connection:
                connection.execute(
                    """
                    DELETE FROM remediation_state_history
                    WHERE remediation_id='remediation-1'
                    """
                )

    assert snapshot(path) == before

    # Construct an intentionally incomplete, in-memory
    # projection for testing the real journal validator.
    # No trigger is removed from the actual fixture.
    with closing(sqlite3.connect(
        ":memory:", uri=True
    )) as connection:
        connection.execute(
            "ATTACH DATABASE ? AS fixture",
            (path.as_uri() + "?mode=ro",),
        )

        connection.execute(
            """
            CREATE TABLE remediation_journal AS
            SELECT * FROM fixture.remediation_journal
            """
        )

        connection.execute(
            """
            CREATE TABLE remediation_state_history AS
            SELECT * FROM fixture.remediation_state_history
            WHERE 0
            """
        )

        connection.commit()
        connection.execute("DETACH DATABASE fixture")

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")

        assert connection.execute(
            "SELECT COUNT(*) FROM remediation_journal"
        ).fetchone()[0] == 1

        assert connection.execute(
            "SELECT COUNT(*) FROM remediation_state_history"
        ).fetchone()[0] == 0

        changes = connection.total_changes

        blocked(
            assess_layer3_remediation_reference(
                connection=connection,
                **values,
            ),
            R.JOURNAL_INVALID,
        )

        assert connection.total_changes == changes
        assert connection.in_transaction

        connection.rollback()

    assert snapshot(path) == before


def test_changed_component_generation_rejected(tmp_path):
    path, values, _ = laboratory(tmp_path)

    with closing(sqlite3.connect(path)) as connection:
        with connection:
            connection.execute(
                """
                UPDATE security_components
                SET component_generation=2
                WHERE component_id=?
                """,
                (values["request"].context.component_id,),
            )

    result = evaluate(path, values)

    assert result.outcome is O.REJECTED
    assert result.reference_fingerprint is None
    restricted(result)


def test_missing_telemetry(tmp_path):
    path, values, _ = laboratory(tmp_path)

    blocked(
        evaluate(path, values, telemetry=None),
        R.EVIDENCE_UNAVAILABLE,
        O.UNKNOWN,
    )


@pytest.mark.parametrize(
    "availability",
    [A.UNKNOWN, A.UNAVAILABLE],
)
def test_unknown_or_unavailable_evidence(
    tmp_path, availability
):
    path, values, _ = laboratory(tmp_path)

    blocked(
        evaluate(
            path,
            values,
            telemetry=IdentityTelemetryBatch(availability),
        ),
        R.EVIDENCE_UNAVAILABLE,
        O.UNKNOWN,
    )


def test_invalid_evidence_fingerprint(tmp_path):
    path, values, event = laboratory(tmp_path)

    tampered = IdentityTelemetryBatch(
        A.AVAILABLE,
        (TelemetryEnvelope(event, "0"*64),),
    )

    blocked(
        evaluate(path, values, telemetry=tampered),
        R.EVIDENCE_REJECTED,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("event_id", "different-event"),
        ("origin_reference", "different-origin"),
        ("evidence_sha256", "f"*64),
    ],
)
def test_evidence_reference_binding(
    tmp_path, field, value
):
    path, values, _ = laboratory(tmp_path)

    changed = replace(
        values["request"],
        **{field: value},
    )

    blocked(
        evaluate(path, values, request=changed),
        R.EVIDENCE_BINDING_MISMATCH,
    )


def test_subject_binding(tmp_path):
    path, values, _ = laboratory(tmp_path)

    request = values["request"]

    changed = replace(
        request,
        subject=replace(
            request.subject,
            identity_id="different-identity",
        ),
    )

    blocked(
        evaluate(path, values, request=changed),
        R.EVIDENCE_BINDING_MISMATCH,
    )


def test_successful_authentication_is_not_threat_evidence(tmp_path):
    path, values, event = laboratory(tmp_path)

    changed_event = replace(
        event,
        outcome=V.SUCCEEDED,
    )

    request = replace(
        values["request"],
        evidence_sha256=event_fingerprint(changed_event),
    )

    blocked(
        evaluate(
            path,
            values,
            request=request,
            telemetry=H["batch"](changed_event),
        ),
        R.NO_RECOGNIZED_INDICATOR,
    )


def test_generic_authorization_denial_not_sufficient(tmp_path):
    path, values, event = laboratory(tmp_path)

    changed_event = replace(
        event,
        category=C.AUTHORIZATION,
        outcome=V.DENIED,
    )

    request = replace(
        values["request"],
        evidence_sha256=event_fingerprint(changed_event),
    )

    blocked(
        evaluate(
            path,
            values,
            request=request,
            telemetry=H["batch"](changed_event),
        ),
        R.NO_RECOGNIZED_INDICATOR,
    )


@pytest.mark.parametrize(
    "category",
    [
        C.AUTHENTICATION,
        C.PRIVILEGE,
        C.POLICY_VALIDATION,
        C.LIFECYCLE,
        C.SESSION,
    ],
)
def test_existing_indicator_categories_revalidated(
    tmp_path, category
):
    path, values, event = laboratory(tmp_path)

    changed_event = replace(
        event,
        category=category,
    )

    request = replace(
        values["request"],
        evidence_sha256=event_fingerprint(changed_event),
    )

    result = evaluate(
        path,
        values,
        request=request,
        telemetry=H["batch"](changed_event),
    )

    reviewable(result)


def test_duplicate_evidence_does_not_change_reference(tmp_path):
    path, values, event = laboratory(tmp_path)

    first = evaluate(path, values)

    second = evaluate(
        path,
        values,
        telemetry=H["batch"](event, event, event),
    )

    assert first == second
    reviewable(first)


@pytest.mark.parametrize("seconds", [300, 301, 600])
def test_stale_request(tmp_path, seconds):
    path, values, _ = laboratory(tmp_path)

    blocked(
        evaluate(
            path,
            values,
            evaluated_at=(
                values["evaluated_at"]
                + timedelta(seconds=seconds)
            ),
        ),
        R.STALE_REFERENCE,
    )


def test_future_request(tmp_path):
    path, values, _ = laboratory(tmp_path)

    blocked(
        evaluate(
            path,
            values,
            evaluated_at=(
                values["evaluated_at"]
                - timedelta(seconds=1)
            ),
        ),
        R.FUTURE_REFERENCE,
    )


def test_future_evidence_relative_to_reference(tmp_path):
    path, values, event = laboratory(tmp_path)

    timestamp = values["evaluated_at"] + timedelta(seconds=1)

    changed_event = replace(
        event,
        occurred_at=timestamp,
        observed_at=timestamp,
    )

    request = replace(
        values["request"],
        evidence_sha256=event_fingerprint(changed_event),
    )

    blocked(
        evaluate(
            path,
            values,
            request=request,
            telemetry=H["batch"](changed_event),
            evaluated_at=timestamp,
        ),
        R.FUTURE_REFERENCE,
    )


@pytest.mark.parametrize(
    "foreign_keys,query_only,transaction,row_factory",
    [
        (False, True, True, True),
        (True, False, True, True),
        (True, True, False, True),
        (True, True, True, False),
    ],
)
def test_read_only_transaction_required(
    tmp_path,
    foreign_keys,
    query_only,
    transaction,
    row_factory,
):
    path, values, _ = laboratory(tmp_path)

    with closing(sqlite3.connect(path)) as connection:
        if row_factory:
            connection.row_factory = sqlite3.Row

        connection.execute(
            f"PRAGMA foreign_keys={int(foreign_keys)}"
        )

        connection.execute(
            f"PRAGMA query_only={int(query_only)}"
        )

        if transaction:
            connection.execute("BEGIN")

        blocked(
            assess_layer3_remediation_reference(
                connection=connection,
                **values,
            ),
            R.READ_ONLY_CONTEXT_REQUIRED,
            O.UNKNOWN,
        )


@pytest.mark.parametrize("invalid", [None, True, {}, "connection"])
def test_invalid_connection(tmp_path, invalid):
    _, values, _ = laboratory(tmp_path)

    blocked(
        assess_layer3_remediation_reference(
            connection=invalid,
            **values,
        ),
        R.READ_ONLY_CONTEXT_REQUIRED,
        O.UNKNOWN,
    )


def test_missing_database_schema(tmp_path):
    _, values, _ = laboratory(tmp_path)

    with closing(sqlite3.connect(":memory:")) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")

        blocked(
            assess_layer3_remediation_reference(
                connection=connection,
                **values,
            ),
            R.STORAGE_UNAVAILABLE,
            O.UNKNOWN,
        )


@pytest.mark.parametrize(
    "field",
    ["remediation_id", "event_id", "origin_reference"],
)
@pytest.mark.parametrize(
    "invalid",
    [None, True, 1, "", "*", "invalid space", "x"*129],
)
def test_invalid_reference_identifiers(
    tmp_path, field, invalid
):
    _, values, _ = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(
            values["request"],
            **{field: invalid},
        )


@pytest.mark.parametrize(
    "invalid",
    [None, True, "a"*63, "g"*64, "A"*64, "a"*65],
)
def test_invalid_evidence_digest(tmp_path, invalid):
    _, values, _ = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(
            values["request"],
            evidence_sha256=invalid,
        )


@pytest.mark.parametrize(
    "field",
    ["context", "subject", "action"],
)
@pytest.mark.parametrize(
    "invalid",
    [None, True, {}, "reference"],
)
def test_invalid_reference_models(tmp_path, field, invalid):
    _, values, _ = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(
            values["request"],
            **{field: invalid},
        )


def test_naive_observation_rejected(tmp_path):
    _, values, _ = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(
            values["request"],
            observed_at=values["evaluated_at"].replace(
                tzinfo=None
            ),
        )


def test_naive_evaluation_rejected(tmp_path):
    path, values, _ = laboratory(tmp_path)

    with pytest.raises(ValueError):
        evaluate(
            path,
            values,
            evaluated_at=values["evaluated_at"].replace(
                tzinfo=None
            ),
        )


def test_deterministic_reference_fingerprint(tmp_path):
    path, values, _ = laboratory(tmp_path)

    first = evaluate(path, values)
    second = evaluate(path, values)

    assert first == second
    reviewable(first)


def test_distinct_requested_actions_distinct_fingerprints(tmp_path):
    path, values, _ = laboratory(tmp_path)

    request = values["request"]

    first = evaluate(
        path,
        values,
        request=replace(
            request,
            action=Action.ACCOUNT_SUSPENSION_REFERENCE,
        ),
    )

    second = evaluate(
        path,
        values,
        request=replace(
            request,
            action=Action.CREDENTIAL_REVOCATION_REFERENCE,
        ),
    )

    reviewable(first)
    reviewable(second)

    assert first.reference_fingerprint != second.reference_fingerprint


def snapshot(path):
    with closing(sqlite3.connect(
        path.as_uri()+"?mode=ro",
        uri=True,
    )) as connection:
        return tuple(connection.iterdump())


def test_no_persistent_changes_or_consumption(tmp_path):
    path, values, _ = laboratory(tmp_path)

    before = snapshot(path)
    revision = values["inventory"].revision

    first = evaluate(path, values)
    second = evaluate(path, values)

    reviewable(first)

    assert first == second
    assert snapshot(path) == before
    assert values["inventory"].revision == revision


def test_no_actual_remediation_creation(tmp_path, monkeypatch):
    path, values, _ = laboratory(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected remediation creation")

    monkeypatch.setattr(
        EventStore,
        "create_remediation_record",
        forbidden,
    )

    reviewable(evaluate(path, values))


def test_ownership_participant_mismatch(tmp_path, monkeypatch):
    path, values, _ = laboratory(tmp_path)

    monkeypatch.setattr(
        engine,
        "require_operation_claims",
        lambda *args: ("different-component",),
    )

    blocked(
        evaluate(path, values),
        R.OWNERSHIP_UNVERIFIED,
    )


def test_upstream_authority_mismatch(tmp_path, monkeypatch):
    path, values, _ = laboratory(tmp_path)

    upstream = engine.classify_identity_threats(
        values["telemetry"],
        values["inventory"],
        values["evaluated_at"],
    )

    object.__setattr__(
        upstream,
        "operational_execution_authorized",
        True,
    )

    monkeypatch.setattr(
        engine,
        "classify_identity_threats",
        lambda *args: upstream,
    )

    blocked(
        evaluate(path, values),
        R.UPSTREAM_RESTRICTION_MISMATCH,
    )


@pytest.mark.parametrize(
    "state",
    [
        S.QUARANTINED,
        S.EVIDENCE_PRESERVED,
        S.REMEDIATING,
        S.VERIFYING,
        S.AWAITING_APPROVAL,
        S.REINTEGRATING,
        S.REQUIRES_RECONCILIATION,
    ],
)
def test_nonprepared_outcomes(
    tmp_path, monkeypatch, state
):
    path, values, _ = laboratory(tmp_path)

    # Simulate a validated journal reader output to test
    # classification independently of lifecycle persistence.

    original = EventStore._read_validated_remediation

    def supplied_state(connection, remediation_id):
        item, history = original(connection, remediation_id)

        return replace(
            item,
            state=state,
            failure_reason=(
                "Synthetic uncertain remediation outcome"
                if state is S.REQUIRES_RECONCILIATION
                else None
            ),
        ), history

    monkeypatch.setattr(
        EventStore,
        "_read_validated_remediation",
        staticmethod(supplied_state),
    )

    result = evaluate(path, values)

    expected = (
        O.RECONCILIATION_REQUIRED
        if state is S.REQUIRES_RECONCILIATION
        else O.NON_PREPARED_REFERENCE
    )

    assert result.outcome is expected
    assert result.recorded_state is state
    assert result.reference_fingerprint is None
    assert result.requested_action is None
    assert result.ownership_reference_verified is True

    restricted(result)


def test_result_immutable(tmp_path):
    path, values, _ = laboratory(tmp_path)

    result = evaluate(path, values)

    with pytest.raises(FrozenInstanceError):
        result.account_suspended = True


def test_no_credential_material_or_execution_adapter(tmp_path):
    path, values, _ = laboratory(tmp_path)

    result = evaluate(path, values)
    reviewable(result)

    for name in (
        "credentials",
        "password",
        "token",
        "private_key",
        "command",
        "execution_adapter",
    ):
        assert not hasattr(result, name)
