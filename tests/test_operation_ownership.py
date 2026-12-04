"""Shared ownership transaction contracts."""

from contextlib import closing

import pytest

from backend.app.core.event_store import EventStore
from backend.app.core.operation_ownership import (
    acquire_operation_claims as acquire,
    require_operation_claims as require,
    release_operation_claims as release,
)

NOW = "2026-12-04T00:00:00+00:00"


@pytest.fixture(params=["primary", "secondary"])
def database(tmp_path, request):
    store = EventStore(tmp_path / "ownership.sqlite3")

    with closing(store._connect()) as connection:
        connection.executemany(
            """
            INSERT INTO security_components (
                component_id, layer_id, formation, function,
                role, status, standby_for, config_verified,
                updated_at, component_generation
            ) VALUES (?, 1, ?, 'external_perimeter_defense',
                      ?, ?, ?, ?, ?, ?)
            """,
            [
                ("active", request.param, "active",
                 "healthy", None, 1, NOW, 2),
                ("target", request.param, "standby",
                 "fenced", "active", 0, NOW, 3),
            ],
        )

        connection.execute(
            """
            INSERT INTO recovery_journal (
                recovery_id, active_component_id,
                standby_component_id, formation, layer_id,
                previous_status, state, reason, created_at, updated_at
            ) VALUES ('historical', 'target', 'active', ?, 1,
                      'compromised', 'COMPLETED', 'fixture', ?, ?)
            """,
            (request.param, NOW, NOW),
        )

        yield connection, request.param


def parent(connection, formation, kind):
    if kind == "ASLFR":
        connection.execute(
            """
            INSERT INTO recovery_journal (
                recovery_id, active_component_id,
                standby_component_id, formation, layer_id,
                previous_status, state, reason, created_at, updated_at
            ) VALUES ('recovery', 'active', 'target', ?, 1,
                      'unavailable', 'PREPARED', 'fixture', ?, ?)
            """,
            (formation, NOW, NOW),
        )
        return "recovery"

    connection.execute(
        """
        INSERT INTO remediation_journal (
            remediation_id, recovery_id, component_id,
            active_component_id, formation, layer_id, function,
            state, component_generation, active_component_generation,
            strategy_generation, policy_version, reason,
            created_at, updated_at
        ) VALUES (
            'remediation', 'historical', 'target', 'active', ?, 1,
            'external_perimeter_defense', 'PREPARED',
            3, 2, 1, 'policy-v1', 'fixture', ?, ?
        )
        """,
        (formation, NOW, NOW),
    )
    return "remediation"


def finish(connection, kind, operation_id):
    if kind == "ASLFR":
        connection.execute(
            "UPDATE recovery_journal SET state = 'ABORTED' "
            "WHERE recovery_id = ?", (operation_id,)
        )
    else:
        connection.execute(
            "UPDATE remediation_journal "
            "SET state = 'FAILED', failure_reason = 'fixture' "
            "WHERE remediation_id = ?", (operation_id,)
        )


def claims(connection):
    return [
        tuple(row) for row in connection.execute(
            "SELECT * FROM component_operation_claims ORDER BY component_id"
        )
    ]


@pytest.mark.parametrize("kind", ["ASLFR", "ACRR"])
def test_acquisition_replay_and_terminal_release(database, kind):
    connection, formation = database
    connection.execute("BEGIN IMMEDIATE")
    operation_id = parent(connection, formation, kind)

    ids = ("active", "target") if kind == "ASLFR" else ("target",)

    assert acquire(connection, kind, operation_id) == ids
    assert require(connection, kind, operation_id) == ids

    before = claims(connection)
    assert acquire(connection, kind, operation_id) == ids
    assert claims(connection) == before

    with pytest.raises(PermissionError):
        release(connection, kind, operation_id)

    finish(connection, kind, operation_id)
    assert release(connection, kind, operation_id) is True
    assert release(connection, kind, operation_id) is False

    with pytest.raises(PermissionError):
        acquire(connection, kind, operation_id)

    connection.commit()
    assert claims(connection) == []


@pytest.mark.parametrize("owner", ["ASLFR", "ACRR"])
def test_cross_operation_conflict(database, owner):
    connection, formation = database
    rival = "ACRR" if owner == "ASLFR" else "ASLFR"

    connection.execute("BEGIN IMMEDIATE")
    operation_id = parent(connection, formation, owner)
    acquire(connection, owner, operation_id)

    before = claims(connection)
    rival_id = parent(connection, formation, rival)

    with pytest.raises(PermissionError):
        acquire(connection, rival, rival_id)

    assert claims(connection) == before
    connection.rollback()
    assert claims(connection) == []


@pytest.mark.parametrize("kind", ["ASLFR", "ACRR"])
def test_reconciliation_retains_claims(database, kind):
    connection, formation = database
    connection.execute("BEGIN IMMEDIATE")
    operation_id = parent(connection, formation, kind)
    acquire(connection, kind, operation_id)

    before = claims(connection)

    if kind == "ASLFR":
        connection.execute(
            "UPDATE recovery_journal SET state = 'REQUIRES_RECONCILIATION' "
            "WHERE recovery_id = ?", (operation_id,)
        )
    else:
        connection.execute(
            "UPDATE remediation_journal "
            "SET state = 'REQUIRES_RECONCILIATION', "
            "failure_reason = 'uncertain' WHERE remediation_id = ?",
            (operation_id,),
        )

    assert require(connection, kind, operation_id)

    with pytest.raises(PermissionError):
        release(connection, kind, operation_id)

    connection.commit()
    assert claims(connection) == before


@pytest.mark.parametrize("kind", ["ASLFR", "ACRR"])
def test_parent_and_claim_rollback(database, kind):
    connection, formation = database

    connection.execute("BEGIN IMMEDIATE")
    operation_id = parent(connection, formation, kind)
    acquire(connection, kind, operation_id)

    assert claims(connection)
    connection.rollback()

    assert claims(connection) == []

    connection.execute("BEGIN IMMEDIATE")
    with pytest.raises(ValueError):
        acquire(connection, kind, operation_id)
    connection.rollback()


def test_partial_aslfr_claim_is_rejected(database):
    connection, formation = database
    connection.execute("BEGIN IMMEDIATE")
    operation_id = parent(connection, formation, "ASLFR")

    connection.execute(
        """
        INSERT INTO component_operation_claims
        VALUES ('active', 'ASLFR', ?, NULL, ?)
        """, (operation_id, NOW)
    )

    before = claims(connection)

    with pytest.raises(PermissionError):
        acquire(connection, "ASLFR", operation_id)

    with pytest.raises(PermissionError):
        require(connection, "ASLFR", operation_id)

    assert claims(connection) == before
    connection.rollback()


def test_transaction_required(database):
    connection, _ = database

    for operation in (acquire, require, release):
        with pytest.raises(RuntimeError, match="transaction"):
            operation(connection, "ASLFR", "missing")


def test_second_claim_failure_is_atomic(database):
    connection, formation = database
    connection.execute("BEGIN IMMEDIATE")
    operation_id = parent(connection, formation, "ASLFR")

    connection.execute(
        """
        CREATE TRIGGER ignore_second_claim
        BEFORE INSERT ON component_operation_claims
        WHEN NEW.component_id = 'target'
        BEGIN
            SELECT RAISE(IGNORE);
        END
        """
    )

    with pytest.raises(RuntimeError, match="insertion"):
        acquire(connection, "ASLFR", operation_id)

    assert connection.in_transaction
    assert claims(connection) == []
    connection.rollback()


@pytest.fixture(params=["primary", "secondary"])
def live_recovery(tmp_path, request):
    from backend.app.core.component_manager import (
        ComponentManager, SecurityComponent,
        ComponentRole, ComponentStatus, Formation,
    )
    from backend.app.core.aslfr_engine import ASLFREngine

    store = EventStore(tmp_path / "live.sqlite3")
    manager = ComponentManager(event_store=store)

    common = dict(
        layer_id=1,
        formation=Formation(request.param),
        function="external_perimeter_defense",
        config_verified=True,
    )

    manager.register_many([
        SecurityComponent(
            component_id="active",
            role=ComponentRole.ACTIVE,
            status=ComponentStatus.UNAVAILABLE,
            **common,
        ),
        SecurityComponent(
            component_id="target",
            role=ComponentRole.STANDBY,
            status=ComponentStatus.HEALTHY,
            standby_for="active",
            **common,
        ),
    ])

    return store, manager, ASLFREngine(manager)


def durable_claims(store):
    with closing(store._connect()) as connection:
        return claims(connection)


@pytest.mark.parametrize("outcome", [
    "completed", "aborted", "interrupted",
])
def test_aslfr_integrated_claim_lifecycle(live_recovery, outcome):
    store, manager, engine = live_recovery
    calls = []

    def callback(component):
        journal = store.get_recovery_records()
        rows = durable_claims(store)

        assert len(journal) == 1
        assert journal[0]["state"] == "PREPARED"
        assert [row[0] for row in rows] == ["active", "target"]
        assert all(
            row[1] == "ASLFR"
            and row[2] == journal[0]["recovery_id"]
            for row in rows
        )

        with pytest.raises(PermissionError):
            manager.get_authorized_standby("active")

        calls.append(True)

        if outcome == "interrupted":
            raise KeyboardInterrupt("Controlled interruption")

        return outcome == "completed"

    if outcome == "completed":
        assert engine.failover(
            "active", health_check=callback
        ).component_id == "target"

    elif outcome == "aborted":
        with pytest.raises(
            RuntimeError, match="replacement health check failed"
        ):
            engine.failover("active", health_check=callback)

    else:
        with pytest.raises(KeyboardInterrupt):
            engine.failover("active", health_check=callback)

    assert calls == [True]

    state = {
        "completed": "COMPLETED",
        "aborted": "ABORTED",
        "interrupted": "REQUIRES_RECONCILIATION",
    }[outcome]

    assert store.get_recovery_records()[0]["state"] == state
    assert len(durable_claims(store)) == (
        2 if outcome == "interrupted" else 0
    )


def test_acrr_ownership_blocks_aslfr_intent(database):
    connection, formation = database

    connection.execute("BEGIN IMMEDIATE")
    operation_id = parent(connection, formation, "ACRR")
    acquire(connection, "ACRR", operation_id)
    connection.commit()

    path = connection.execute("PRAGMA database_list").fetchone()[2]
    store = EventStore(path)

    before = durable_claims(store)

    with pytest.raises(PermissionError):
        store.create_recovery_record(
            recovery_id="conflicting-recovery",
            active_component_id="active",
            standby_component_id="target",
            formation=formation,
            layer_id=1,
            previous_status="unavailable",
            reason="Ownership conflict regression",
        )

    assert store.get_recovery_record("conflicting-recovery") is None
    assert durable_claims(store) == before

    from backend.app.core.component_manager import ComponentManager

    manager = ComponentManager(event_store=store)
    manager.load_persisted_components()

    with pytest.raises(PermissionError):
        manager.assert_recovery_unrestricted("target")


def test_missing_claim_blocks_recovery_commit(live_recovery):
    store, manager, engine = live_recovery
    before = store.get_components()

    def callback(component):
        with closing(store._connect()) as connection:
            connection.execute(
                "DELETE FROM component_operation_claims "
                "WHERE component_id = 'target'"
            )
        return True

    with pytest.raises(RuntimeError, match="reconciliation"):
        engine.failover("active", health_check=callback)

    assert store.get_components() == before
    assert store.get_recovery_records()[0]["state"] == (
        "REQUIRES_RECONCILIATION"
    )
    assert len(durable_claims(store)) == 1


def test_release_failure_rolls_back_recovery(live_recovery):
    store, manager, engine = live_recovery
    before = store.get_components()

    with closing(store._connect()) as connection:
        connection.execute(
            """
            CREATE TRIGGER ignore_claim_release
            BEFORE DELETE ON component_operation_claims
            WHEN OLD.component_id = 'target'
            BEGIN
                SELECT RAISE(IGNORE);
            END
            """
        )

    with pytest.raises(RuntimeError, match="reconciliation"):
        engine.failover("active", health_check=lambda _: True)

    assert store.get_components() == before
    assert len(durable_claims(store)) == 2
    assert store.get_recovery_records()[0]["state"] == (
        "REQUIRES_RECONCILIATION"
    )


@pytest.mark.parametrize("mode", [
    "normal", "stale-target", "stale-active",
    "stale-strategy", "stale-digest", "unknown-strategy",
    "wrong-recovery", "conflict", "ignore-journal",
    "ignore-history", "ignore-claim", "duplicate",
])
def test_acrr_atomic_preparation(database, mode):
    from dataclasses import replace
    from datetime import datetime
    from backend.app.models.acrr_models import (
        RemediationRecord, RemediationState,
    )
    from backend.app.core.trust_generation import TrustGenerationContext

    connection, formation = database
    path = connection.execute("PRAGMA database_list").fetchone()[2]
    store = EventStore(path)

    connection.execute(
        """
        INSERT INTO defensive_strategy_revisions (
            formation, layer_id, strategy_generation,
            active_strategy_id, configuration_digest, updated_at
        ) VALUES (?, 1, 0, NULL, NULL, ?)
        """, (formation, NOW)
    )

    if mode != "unknown-strategy":
        connection.execute(
            """
            UPDATE defensive_strategy_revisions
            SET strategy_generation = 1,
                active_strategy_id = 'strategy',
                configuration_digest = ?
            WHERE formation = ? AND layer_id = 1
            """, ("a" * 64, formation)
        )

    context = TrustGenerationContext(
        component_id="target",
        active_component_id="active",
        formation=formation,
        layer_id=1,
        function="external_perimeter_defense",
        component_generation=3,
        active_component_generation=2,
        strategy_generation=1,
        active_strategy_id="strategy",
        strategy_configuration_digest="a" * 64,
        policy_version="policy-v1",
    )

    record = RemediationRecord(
        remediation_id="remediation-new",
        recovery_id="historical",
        component_id="target",
        active_component_id="active",
        formation=formation,
        layer_id=1,
        function="external_perimeter_defense",
        state=RemediationState.PREPARED,
        component_generation=3,
        active_component_generation=2,
        strategy_generation=1,
        policy_version="policy-v1",
        reason="Controlled remediation preparation",
        created_at=datetime.fromisoformat(NOW),
        updated_at=datetime.fromisoformat(NOW),
    )

    changes = {
        "stale-target": {"component_generation": 2},
        "stale-active": {"active_component_generation": 1},
        "stale-strategy": {"strategy_generation": 2},
    }

    if mode in changes:
        record = replace(record, **changes[mode])
        context = replace(context, **changes[mode])

    if mode == "stale-digest":
        context = replace(
            context, strategy_configuration_digest="b" * 64
        )

    if mode == "wrong-recovery":
        record = replace(record, recovery_id="missing")

    if mode == "conflict":
        connection.execute("BEGIN IMMEDIATE")
        recovery_id = parent(connection, formation, "ASLFR")
        acquire(connection, "ASLFR", recovery_id)
        connection.commit()

    tables = {
        "ignore-journal": "remediation_journal",
        "ignore-history": "remediation_state_history",
        "ignore-claim": "component_operation_claims",
    }

    if mode in tables:
        connection.execute(
            f"CREATE TRIGGER ignore_write BEFORE INSERT ON {tables[mode]} "
            "BEGIN SELECT RAISE(IGNORE); END"
        )

    def prepare():
        return store.create_remediation_record(
            record, context, actor_id="diagnostic-operator"
        )

    def inventory():
        return {
            table: [
                tuple(row) for row in connection.execute(
                    f"SELECT * FROM {table}"
                )
            ]
            for table in (
                "security_components",
                "recovery_journal",
                "remediation_journal",
                "remediation_state_history",
                "component_operation_claims",
            )
        }

    if mode in ("normal", "duplicate"):
        assert prepare() is True

        rows = claims(connection)
        assert len(rows) == 1
        assert rows[0][:4] == (
            "target", "ACRR", None, "remediation-new"
        )

        assert store.get_operation_restrictions(
            "active", "target"
        ) == {"target"}

        assert connection.execute(
            "SELECT state FROM remediation_journal"
        ).fetchone()[0] == "PREPARED"

        assert connection.execute(
            "SELECT transition_sequence, previous_state, new_state "
            "FROM remediation_state_history"
        ).fetchone()[:] == (1, None, "PREPARED")

        if mode == "duplicate":
            before = inventory()

            with pytest.raises(PermissionError):
                prepare()

            assert inventory() == before

    else:
        before = inventory()
        expected_error = (
            RuntimeError if mode.startswith("ignore-")
            else PermissionError
        )

        with pytest.raises(expected_error):
            prepare()

        assert inventory() == before

    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []


# ============================================================
# STEP 4E: PERMANENT CONCURRENCY AND OWNERSHIP REGRESSION
# ============================================================

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from threading import Barrier

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)
from backend.app.core.trust_generation import (
    TrustGenerationContext,
)


def _ownership_store(connection):
    path = connection.execute(
        "PRAGMA database_list"
    ).fetchone()[2]
    return EventStore(path)


def _ownership_inventory(connection):
    tables = (
        "security_components",
        "recovery_journal",
        "remediation_journal",
        "remediation_state_history",
        "component_operation_claims",
        "defensive_strategy_revisions",
    )
    return {
        table: sorted(
            (
                tuple(row)
                for row in connection.execute(
                    f"SELECT * FROM {table}"
                )
            ),
            key=repr,
        )
        for table in tables
    }


def _install_operational_strategy(connection, formation):
    connection.execute(
        """
        INSERT INTO defensive_strategy_revisions (
            formation, layer_id, strategy_generation,
            active_strategy_id, configuration_digest, updated_at
        ) VALUES (?, 1, 0, NULL, NULL, ?)
        """,
        (formation, NOW),
    )

    connection.execute(
        """
        UPDATE defensive_strategy_revisions
        SET strategy_generation = 1,
            active_strategy_id = 'strategy',
            configuration_digest = ?
        WHERE formation = ? AND layer_id = 1
        """,
        ("a" * 64, formation),
    )


def _prepare_acrr_ownership(store, formation, operation_id):
    context = TrustGenerationContext(
        component_id="target",
        active_component_id="active",
        formation=formation,
        layer_id=1,
        function="external_perimeter_defense",
        component_generation=3,
        active_component_generation=2,
        strategy_generation=1,
        active_strategy_id="strategy",
        strategy_configuration_digest="a" * 64,
        policy_version="policy-v1",
    )

    record = RemediationRecord(
        remediation_id=operation_id,
        recovery_id="historical",
        component_id="target",
        active_component_id="active",
        formation=formation,
        layer_id=1,
        function="external_perimeter_defense",
        state=RemediationState.PREPARED,
        component_generation=3,
        active_component_generation=2,
        strategy_generation=1,
        policy_version="policy-v1",
        reason="Concurrent ownership regression",
        created_at=datetime.fromisoformat(NOW),
        updated_at=datetime.fromisoformat(NOW),
    )

    return store.create_remediation_record(
        record,
        context,
        actor_id="regression-operator",
    )


def _prepare_aslfr_ownership(
    store, formation, operation_id,
    active_id="active", standby_id="target",
):
    # Exercise the durable intent contract, not operational
    # failover eligibility or the engine's health checks.
    return store.create_recovery_record(
        recovery_id=operation_id,
        active_component_id=active_id,
        standby_component_id=standby_id,
        formation=formation,
        layer_id=1,
        previous_status="unavailable",
        reason="Concurrent ownership regression",
    )


def _prepare_ownership(store, formation, kind, operation_id):
    if kind == "ASLFR":
        return _prepare_aslfr_ownership(
            store, formation, operation_id
        )

    return _prepare_acrr_ownership(
        store, formation, operation_id
    )


def _assert_database_integrity(connection):
    assert connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall() == []

    assert [
        tuple(row)
        for row in connection.execute(
            "PRAGMA integrity_check"
        )
    ] == [("ok",)]


@pytest.mark.parametrize(
    "first_kind,second_kind",
    [
        ("ASLFR", "ASLFR"),
        ("ACRR", "ACRR"),
        ("ASLFR", "ACRR"),
    ],
)
def test_concurrent_durable_operation_claims(
    database, first_kind, second_kind
):
    connection, formation = database

    _install_operational_strategy(connection, formation)

    before = _ownership_inventory(connection)

    stores = (
        _ownership_store(connection),
        _ownership_store(connection),
    )

    assert stores[0] is not stores[1]

    barrier = Barrier(2, timeout=15)

    def worker(store, kind, operation_id):
        barrier.wait()

        try:
            result = _prepare_ownership(
                store, formation, kind, operation_id
            )
            assert result is True
            return ("accepted", kind, operation_id)

        except PermissionError as exc:
            assert any(
                phrase in str(exc)
                for phrase in (
                    "unresolved ownership",
                    "already owned",
                    "already claimed",
                )
            ), str(exc)

            return ("rejected", kind, operation_id)

        except ValueError as exc:
            assert kind == "ASLFR"
            assert first_kind == second_kind == "ASLFR"
            assert "violates database constraints" in str(exc)

            return ("rejected", kind, operation_id)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = (
            executor.submit(
                worker, stores[0], first_kind, "race-first"
            ),
            executor.submit(
                worker, stores[1], second_kind, "race-second"
            ),
        )

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    winners = [
        result for result in results
        if result[0] == "accepted"
    ]
    losers = [
        result for result in results
        if result[0] == "rejected"
    ]

    assert len(winners) == 1
    assert len(losers) == 1

    _, winner_kind, winner_id = winners[0]
    _, loser_kind, loser_id = losers[0]

    expected_ids = (
        ("active", "target")
        if winner_kind == "ASLFR"
        else ("target",)
    )

    expected_parent = (
        (winner_id, None)
        if winner_kind == "ASLFR"
        else (None, winner_id)
    )

    durable = claims(connection)

    assert tuple(row[0] for row in durable) == expected_ids
    assert all(row[1] == winner_kind for row in durable)
    assert all(row[2:4] == expected_parent for row in durable)

    recovery_rows = connection.execute(
        """
        SELECT recovery_id, state
        FROM recovery_journal
        WHERE recovery_id != 'historical'
        """
    ).fetchall()

    remediation_rows = connection.execute(
        "SELECT remediation_id, state FROM remediation_journal"
    ).fetchall()

    history_rows = connection.execute(
        """
        SELECT remediation_id, transition_sequence,
               previous_state, new_state
        FROM remediation_state_history
        """
    ).fetchall()

    if winner_kind == "ASLFR":
        assert [tuple(row) for row in recovery_rows] == [
            (winner_id, "PREPARED")
        ]
        assert remediation_rows == []
        assert history_rows == []

    else:
        assert recovery_rows == []
        assert [tuple(row) for row in remediation_rows] == [
            (winner_id, "PREPARED")
        ]
        assert [tuple(row) for row in history_rows] == [
            (winner_id, 1, None, "PREPARED")
        ]

    assert connection.execute(
        "SELECT 1 FROM recovery_journal WHERE recovery_id = ?",
        (loser_id,),
    ).fetchone() is None

    assert connection.execute(
        """
        SELECT 1 FROM remediation_journal
        WHERE remediation_id = ?
        """,
        (loser_id,),
    ).fetchone() is None

    after = _ownership_inventory(connection)

    for table in (
        "security_components",
        "defensive_strategy_revisions",
    ):
        assert after[table] == before[table]

    reopened = _ownership_store(connection)

    with closing(reopened._connect()) as reopened_connection:
        assert _ownership_inventory(reopened_connection) == after

        reopened_connection.execute("BEGIN IMMEDIATE")

        assert require(
            reopened_connection, winner_kind, winner_id
        ) == expected_ids

        reopened_connection.rollback()

        _assert_database_integrity(reopened_connection)


def test_concurrent_disjoint_formation_ownership(database):
    connection, formation = database

    other = (
        "secondary" if formation == "primary" else "primary"
    )

    connection.executemany(
        """
        INSERT INTO security_components (
            component_id, layer_id, formation, function,
            role, status, standby_for, config_verified,
            updated_at, component_generation
        ) VALUES (?, 1, ?, 'external_perimeter_defense',
                  ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                "other-active", other, "active",
                "unavailable", None, 1, NOW, 0,
            ),
            (
                "other-target", other, "standby",
                "healthy", "other-active", 1, NOW, 0,
            ),
        ],
    )

    stores = (
        _ownership_store(connection),
        _ownership_store(connection),
    )

    barrier = Barrier(2, timeout=15)

    def worker(store, form, operation_id, active, target):
        barrier.wait()

        return _prepare_aslfr_ownership(
            store, form, operation_id, active, target
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(
            worker, stores[0], formation,
            "first-formation", "active", "target",
        )

        second = executor.submit(
            worker, stores[1], other,
            "second-formation", "other-active", "other-target",
        )

        assert first.result(timeout=30) is True
        assert second.result(timeout=30) is True

    assert [row[:4] for row in claims(connection)] == [
        ("active", "ASLFR", "first-formation", None),
        ("other-active", "ASLFR", "second-formation", None),
        ("other-target", "ASLFR", "second-formation", None),
        ("target", "ASLFR", "first-formation", None),
    ]

    _assert_database_integrity(connection)


@pytest.mark.parametrize("kind", ["ASLFR", "ACRR"])
def test_reconciliation_ownership_survives_reopen(
    database, kind
):
    connection, formation = database

    connection.execute("BEGIN IMMEDIATE")

    operation_id = parent(connection, formation, kind)
    expected_ids = acquire(connection, kind, operation_id)

    if kind == "ASLFR":
        connection.execute(
            """
            UPDATE recovery_journal
            SET state = 'REQUIRES_RECONCILIATION'
            WHERE recovery_id = ?
            """,
            (operation_id,),
        )
    else:
        connection.execute(
            """
            UPDATE remediation_journal
            SET state = 'REQUIRES_RECONCILIATION',
                failure_reason = 'controlled uncertainty'
            WHERE remediation_id = ?
            """,
            (operation_id,),
        )

    connection.commit()

    before = _ownership_inventory(connection)
    reopened = _ownership_store(connection)

    assert reopened.get_operation_restrictions(
        "active", "target"
    ) == set(expected_ids)

    with closing(reopened._connect()) as restored:
        assert _ownership_inventory(restored) == before

        restored.execute("BEGIN IMMEDIATE")

        assert require(
            restored, kind, operation_id
        ) == expected_ids

        with pytest.raises(PermissionError):
            release(restored, kind, operation_id)

        restored.rollback()

        assert _ownership_inventory(restored) == before

        _assert_database_integrity(restored)


@pytest.mark.parametrize("kind", ["ASLFR", "ACRR"])
def test_terminal_nonowner_cannot_release_claims(
    database, kind
):
    connection, formation = database

    connection.execute("BEGIN IMMEDIATE")

    if kind == "ASLFR":
        rival_kind = "ACRR"
        rival_id = parent(connection, formation, rival_kind)
        finish(connection, rival_kind, rival_id)

    else:
        rival_kind = "ASLFR"
        rival_id = "historical"

    operation_id = parent(connection, formation, kind)
    expected_ids = acquire(connection, kind, operation_id)

    before = claims(connection)

    assert release(
        connection, rival_kind, rival_id
    ) is False

    assert claims(connection) == before

    with pytest.raises(PermissionError):
        release(connection, kind, operation_id)

    assert require(
        connection, kind, operation_id
    ) == expected_ids

    connection.commit()

    assert claims(connection) == before
    _assert_database_integrity(connection)


@pytest.mark.parametrize("kind", ["ASLFR", "ACRR"])
def test_legacy_unclaimed_journal_blocks_rival(
    database, kind
):
    connection, formation = database

    _install_operational_strategy(connection, formation)

    connection.execute("BEGIN IMMEDIATE")
    parent(connection, formation, kind)
    connection.commit()

    assert claims(connection) == []

    before = _ownership_inventory(connection)

    reopened = _ownership_store(connection)

    expected = (
        {"active", "target"}
        if kind == "ASLFR"
        else {"target"}
    )

    assert reopened.get_operation_restrictions(
        "active", "target"
    ) == expected

    rival_kind = (
        "ACRR" if kind == "ASLFR" else "ASLFR"
    )

    with pytest.raises(PermissionError):
        _prepare_ownership(
            reopened, formation, rival_kind, "legacy-rival"
        )

    assert _ownership_inventory(connection) == before

    _assert_database_integrity(connection)
