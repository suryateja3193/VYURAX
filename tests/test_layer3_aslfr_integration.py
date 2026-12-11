from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

from backend.app.core.event_store import EventStore

from backend.app.core.component_manager import (
    MAX_COMPONENT_GENERATION,
    ComponentManager,
    ComponentRole as CR,
    ComponentStatus as CS,
    Formation as F,
    SecurityComponent,
)

from backend.app.core import layer3_aslfr_integration as engine

from backend.app.core.layer3_aslfr_integration import (
    Layer3RecoveryRequest,
    RecoveryReferenceOutcome as O,
    RecoveryReferenceReason as R,
    assess_layer3_recovery_reference,
)


def now():
    return datetime.now(timezone.utc)


def laboratory(
    tmp_path,
    formation=F.PRIMARY,
    *,
    source_status=CS.COMPROMISED,
    standby_status=CS.HEALTHY,
    standby_verified=True,
    reversed_roles=False,
    prepare=True,
):
    path = tmp_path / "layer3-aslfr-fixture.sqlite3"

    store = EventStore(path)
    manager = ComponentManager(event_store=store)

    prefix = f"L3-{formation.value.upper()}"

    active_id = prefix + (
        "-STANDBY" if reversed_roles else "-ACTIVE"
    )

    standby_id = prefix + (
        "-ACTIVE" if reversed_roles else "-STANDBY"
    )

    common = {
        "layer_id": 3,
        "formation": formation,
        "function": "identity_access_reference",
    }

    active = SecurityComponent(
        component_id=active_id,
        role=CR.ACTIVE,
        status=source_status,
        config_verified=source_status is CS.UNAVAILABLE,
        **common,
    )

    standby = SecurityComponent(
        component_id=standby_id,
        role=CR.STANDBY,
        status=standby_status,
        standby_for=active_id,
        config_verified=standby_verified,
        **common,
    )

    manager.register_many([active, standby])

    if prepare:
        assert store.create_recovery_record(
            recovery_id="recovery-1",
            active_component_id=active_id,
            standby_component_id=standby_id,
            formation=formation.value,
            layer_id=3,
            previous_status=source_status.value,
            reason="Isolated reference regression",
        ) is True

    request = Layer3RecoveryRequest(
        "recovery-1",
        formation,
        active_id,
        standby_id,
        0,
        0,
        now(),
    )

    return path, request


def evaluate(path, request, at=None):
    with closing(sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
    )) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")

        initial_changes = connection.total_changes

        result = assess_layer3_recovery_reference(
            request,
            connection,
            request.observed_at if at is None else at,
        )

        assert connection.total_changes == initial_changes
        assert connection.in_transaction
        assert connection.execute(
            "PRAGMA query_only"
        ).fetchone()[0] == 1

        connection.rollback()

        return result


def assert_restricted(result):
    for field in (
        "access_granted",
        "privileges_restored",
        "trust_restored",
        "sessions_restored",
        "credentials_restored",
        "external_recovery_verified",
        "actual_fencing_verified",
        "recovery_executed",
        "journal_mutated",
        "snapshot_provenance_authenticated",
        "operationally_authorized",
        "operational_execution_authorized",
    ):
        assert getattr(result, field) is False

    for field in (
        "fresh_authentication_required",
        "fresh_authorization_required",
        "current_identity_policy_required",
        "human_review_required",
    ):
        assert getattr(result, field) is True


def assert_blocked(result, reason, outcome=O.REJECTED):
    assert result.outcome is outcome
    assert result.reason is reason
    assert result.candidates == ()
    assert result.ownership_reference_verified is False
    assert result.generation_reference_verified is False
    assert_restricted(result)


def assert_reviewable(result):
    assert result.outcome is O.REVIEWABLE_REFERENCE
    assert result.reason is R.REFERENCE_ONLY
    assert len(result.candidates) == 2
    assert result.ownership_reference_verified is True
    assert result.generation_reference_verified is True
    assert_restricted(result)


@pytest.mark.parametrize("formation", list(F))
@pytest.mark.parametrize(
    "source_status",
    [CS.UNAVAILABLE, CS.COMPROMISED, CS.FENCED],
)
@pytest.mark.parametrize("reversed_roles", [False, True])
def test_detached_same_formation_recovery(
    tmp_path,
    formation,
    source_status,
    reversed_roles,
):
    path, request = laboratory(
        tmp_path,
        formation,
        source_status=source_status,
        reversed_roles=reversed_roles,
    )

    result = evaluate(path, request)

    assert_reviewable(result)

    source, replacement = result.candidates

    assert source.component_id == request.active_component_id
    assert replacement.component_id == request.standby_component_id
    assert source.role is CR.STANDBY
    assert replacement.role is CR.ACTIVE
    assert source.standby_for == replacement.component_id
    assert replacement.standby_for is None
    assert source.generation == replacement.generation == 1

    if source_status in (CS.COMPROMISED, CS.FENCED):
        assert source.status is CS.FENCED

    assert replacement.status is CS.HEALTHY


@pytest.mark.parametrize("formation", list(F))
def test_cross_formation_reference_rejected(tmp_path, formation):
    path, request = laboratory(tmp_path, formation)

    other = (
        F.SECONDARY
        if formation is F.PRIMARY
        else F.PRIMARY
    )

    changed = replace(
        request,
        standby_component_id=(
            f"L3-{other.value.upper()}-STANDBY"
        ),
    )

    assert_blocked(
        evaluate(path, changed),
        R.COMPONENT_SCOPE_MISMATCH,
    )


@pytest.mark.parametrize("layer", [1, 2, 4, 5, 6, 7, 8])
def test_cross_layer_reference_rejected(tmp_path, layer):
    path, request = laboratory(tmp_path)

    changed = replace(
        request,
        standby_component_id=f"L{layer}-PRIMARY-STANDBY",
    )

    assert_blocked(
        evaluate(path, changed),
        R.COMPONENT_SCOPE_MISMATCH,
    )


@pytest.mark.parametrize(
    "field",
    [
        "expected_active_generation",
        "expected_standby_generation",
    ],
)
@pytest.mark.parametrize("generation", [1, 2, MAX_COMPONENT_GENERATION])
def test_generation_binding(tmp_path, field, generation):
    path, request = laboratory(tmp_path)

    changed = replace(request, **{field: generation})

    assert_blocked(
        evaluate(path, changed),
        R.GENERATION_MISMATCH,
    )


def test_unprepared_recovery_has_no_ownership(tmp_path):
    path, request = laboratory(tmp_path, prepare=False)

    assert_blocked(
        evaluate(path, request),
        R.OWNERSHIP_UNVERIFIED,
        O.UNKNOWN,
    )


def test_unknown_recovery_id(tmp_path):
    path, request = laboratory(tmp_path)

    assert_blocked(
        evaluate(
            path,
            replace(request, recovery_id="unknown-recovery"),
        ),
        R.OWNERSHIP_UNVERIFIED,
        O.UNKNOWN,
    )


def test_missing_claim_rejected(tmp_path):
    path, request = laboratory(tmp_path)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            DELETE FROM component_operation_claims
            WHERE component_id=?
            """,
            (request.standby_component_id,),
        )

    assert_blocked(
        evaluate(path, request),
        R.OWNERSHIP_UNVERIFIED,
    )


def test_wrong_recovery_role_binding(tmp_path):
    path, request = laboratory(tmp_path)

    changed = replace(
        request,
        active_component_id=request.standby_component_id,
        standby_component_id=request.active_component_id,
    )

    assert_blocked(
        evaluate(path, changed),
        R.JOURNAL_MISMATCH,
    )


def test_reconciliation_required_is_not_reviewable(tmp_path):
    path, request = laboratory(tmp_path)

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            UPDATE recovery_journal
            SET state='REQUIRES_RECONCILIATION'
            WHERE recovery_id=?
            """,
            (request.recovery_id,),
        )

    assert_blocked(
        evaluate(path, request),
        R.JOURNAL_MISMATCH,
    )


@pytest.mark.parametrize("seconds", [300, 301, 600])
def test_stale_observation_rejected(tmp_path, seconds):
    path, request = laboratory(tmp_path)

    assert_blocked(
        evaluate(
            path,
            request,
            request.observed_at + timedelta(seconds=seconds),
        ),
        R.STALE_EVIDENCE,
    )


def test_future_observation_rejected(tmp_path):
    path, request = laboratory(tmp_path)

    assert_blocked(
        evaluate(
            path,
            request,
            request.observed_at - timedelta(seconds=1),
        ),
        R.FUTURE_EVIDENCE,
    )


def test_stale_journal_cannot_be_refreshed_by_request(tmp_path):
    path, request = laboratory(tmp_path)

    timestamp = (
        request.observed_at - timedelta(seconds=301)
    ).isoformat()

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            UPDATE recovery_journal SET updated_at=?
            WHERE recovery_id=?
            """,
            (timestamp, request.recovery_id),
        )

    assert_blocked(
        evaluate(path, request),
        R.STALE_EVIDENCE,
    )


def test_future_journal_rejected(tmp_path):
    path, request = laboratory(tmp_path)

    timestamp = (
        request.observed_at + timedelta(seconds=1)
    ).isoformat()

    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            UPDATE recovery_journal SET updated_at=?
            WHERE recovery_id=?
            """,
            (timestamp, request.recovery_id),
        )

    assert_blocked(
        evaluate(path, request),
        R.FUTURE_EVIDENCE,
    )


@pytest.mark.parametrize(
    "foreign_keys,query_only,transaction",
    [
        (True, False, True),
        (False, True, True),
        (True, True, False),
    ],
)
def test_read_only_transaction_required(
    tmp_path, foreign_keys, query_only, transaction
):
    path, request = laboratory(tmp_path)

    with closing(sqlite3.connect(path)) as connection:
        connection.execute(
            f"PRAGMA foreign_keys={int(foreign_keys)}"
        )

        connection.execute(
            f"PRAGMA query_only={int(query_only)}"
        )

        if transaction:
            connection.execute("BEGIN")

        result = assess_layer3_recovery_reference(
            request,
            connection,
            request.observed_at,
        )

        assert_blocked(
            result,
            R.READ_ONLY_CONTEXT_REQUIRED,
            O.UNKNOWN,
        )


@pytest.mark.parametrize("invalid", [None, True, {}, "connection"])
def test_invalid_connection_rejected(tmp_path, invalid):
    _, request = laboratory(tmp_path)

    assert_blocked(
        assess_layer3_recovery_reference(
            request,
            invalid,
            request.observed_at,
        ),
        R.READ_ONLY_CONTEXT_REQUIRED,
        O.UNKNOWN,
    )


def test_missing_schema_fails_closed(tmp_path):
    _, request = laboratory(tmp_path)

    with closing(sqlite3.connect(":memory:")) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")

        assert_blocked(
            assess_layer3_recovery_reference(
                request,
                connection,
                request.observed_at,
            ),
            R.STORAGE_EVIDENCE_UNAVAILABLE,
            O.UNKNOWN,
        )


@pytest.mark.parametrize(
    "field",
    [
        "recovery_id",
        "active_component_id",
        "standby_component_id",
    ],
)
@pytest.mark.parametrize(
    "invalid",
    [None, True, 1, "", "*", "invalid space", "x"*129],
)
def test_invalid_request_identifiers(
    tmp_path, field, invalid
):
    _, request = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(request, **{field: invalid})


@pytest.mark.parametrize(
    "field",
    [
        "expected_active_generation",
        "expected_standby_generation",
    ],
)
@pytest.mark.parametrize(
    "invalid",
    [None, True, -1, "1", MAX_COMPONENT_GENERATION+1],
)
def test_invalid_generation_values(
    tmp_path, field, invalid
):
    _, request = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(request, **{field: invalid})


@pytest.mark.parametrize(
    "invalid",
    [None, True, 1, {}, "primary"],
)
def test_invalid_formation(tmp_path, invalid):
    _, request = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(request, formation=invalid)


def test_same_component_cannot_replace_itself(tmp_path):
    _, request = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(
            request,
            standby_component_id=request.active_component_id,
        )


def test_naive_observation_timestamp_rejected(tmp_path):
    _, request = laboratory(tmp_path)

    with pytest.raises(ValueError):
        replace(
            request,
            observed_at=request.observed_at.replace(tzinfo=None),
        )


def test_naive_evaluation_timestamp_rejected(tmp_path):
    path, request = laboratory(tmp_path)

    with pytest.raises(ValueError):
        evaluate(
            path,
            request,
            request.observed_at.replace(tzinfo=None),
        )


@pytest.mark.parametrize("invalid", [None, True, {}, "request"])
def test_invalid_recovery_request(invalid):
    with pytest.raises(ValueError):
        assess_layer3_recovery_reference(
            invalid, None, now()
        )


def test_generation_exhaustion_fails_closed(tmp_path, monkeypatch):
    path, request = laboratory(tmp_path)

    def exhausted(*args, **kwargs):
        raise OverflowError("Generation exhausted")

    monkeypatch.setattr(
        engine.ASLFREngine,
        "_calculate_recovery_generations",
        exhausted,
    )

    assert_blocked(
        evaluate(path, request),
        R.GENERATION_EXHAUSTED,
    )


def test_invalid_candidate_fencing_fails_closed(tmp_path, monkeypatch):
    path, request = laboratory(tmp_path)

    original = engine.ASLFREngine._calculate_recovery_generations

    def invalid_fence(self, *args, **kwargs):
        source, replacement = original(
            self, *args, **kwargs
        )

        return (
            replace(source, status=CS.COMPROMISED),
            replacement,
        )

    monkeypatch.setattr(
        engine.ASLFREngine,
        "_calculate_recovery_generations",
        invalid_fence,
    )

    assert_blocked(
        evaluate(path, request),
        R.FENCING_MISMATCH,
    )


def test_unhealthy_replacement_candidate_rejected(tmp_path, monkeypatch):
    path, request = laboratory(tmp_path)

    original = engine.ASLFREngine._calculate_recovery_generations

    def unhealthy(self, *args, **kwargs):
        source, replacement = original(
            self, *args, **kwargs
        )

        return source, replace(
            replacement,
            status=CS.DEGRADED,
        )

    monkeypatch.setattr(
        engine.ASLFREngine,
        "_calculate_recovery_generations",
        unhealthy,
    )

    assert_blocked(
        evaluate(path, request),
        R.RECOVERY_PAIR_INELIGIBLE,
    )


def test_candidate_generation_mismatch_fails_closed(tmp_path, monkeypatch):
    path, request = laboratory(tmp_path)

    original = engine.ASLFREngine._calculate_recovery_generations

    def invalid_generation(self, *args, **kwargs):
        source, replacement = original(
            self, *args, **kwargs
        )

        return source, replace(
            replacement,
            component_generation=0,
        )

    monkeypatch.setattr(
        engine.ASLFREngine,
        "_calculate_recovery_generations",
        invalid_generation,
    )

    assert_blocked(
        evaluate(path, request),
        R.GENERATION_MISMATCH,
    )


def test_ownership_participant_mismatch(tmp_path, monkeypatch):
    path, request = laboratory(tmp_path)

    monkeypatch.setattr(
        engine,
        "require_operation_claims",
        lambda *args: (request.active_component_id,),
    )

    assert_blocked(
        evaluate(path, request),
        R.OWNERSHIP_UNVERIFIED,
    )


def inventory(path):
    tables = (
        "security_components",
        "recovery_journal",
        "component_operation_claims",
    )

    with closing(sqlite3.connect(
        path.as_uri()+"?mode=ro",
        uri=True,
    )) as connection:
        return {
            table: sorted(
                connection.execute(
                    f"SELECT * FROM {table}"
                ).fetchall(),
                key=repr,
            )
            for table in tables
        }


def test_persisted_ownership_and_components_unchanged(tmp_path):
    path, request = laboratory(tmp_path)

    before = inventory(path)

    assert_reviewable(evaluate(path, request))

    assert inventory(path) == before


def test_reference_assessment_deterministic(tmp_path):
    path, request = laboratory(tmp_path)

    first = evaluate(path, request)
    second = evaluate(path, request)

    assert first == second
    assert_reviewable(first)


def test_concurrent_read_only_assessments(tmp_path):
    path, request = laboratory(tmp_path)

    before = inventory(path)

    with ThreadPoolExecutor(max_workers=4) as workers:
        results = tuple(workers.map(
            lambda _: evaluate(path, request),
            range(16),
        ))

    assert all(item == results[0] for item in results)
    assert_reviewable(results[0])

    assert inventory(path) == before


def test_reference_result_is_immutable(tmp_path):
    path, request = laboratory(tmp_path)
    result = evaluate(path, request)

    with pytest.raises(FrozenInstanceError):
        result.operational_execution_authorized = True


def test_candidate_reference_is_immutable(tmp_path):
    path, request = laboratory(tmp_path)

    result = evaluate(path, request)

    with pytest.raises(FrozenInstanceError):
        result.candidates[0].generation = 500


def test_no_privilege_or_credential_transfer(tmp_path):
    path, request = laboratory(tmp_path)

    result = evaluate(path, request)

    assert_reviewable(result)

    for item in result.candidates:
        for attribute in (
            "credentials",
            "password",
            "token",
            "roles",
            "privileges",
            "session",
            "config_verified",
            "execution_adapter",
        ):
            assert not hasattr(item, attribute)


def test_no_live_recovery_method_called(tmp_path, monkeypatch):
    path, request = laboratory(tmp_path)

    def forbidden(*args, **kwargs):
        pytest.fail("Live recovery or publication attempted")

    for name in (
        "_publish_committed_recovery",
        "_persist_component_transition",
        "_update_recovery_journal",
    ):
        if hasattr(engine.ASLFREngine, name):
            monkeypatch.setattr(
                engine.ASLFREngine, name, forbidden
            )

    assert_reviewable(evaluate(path, request))
