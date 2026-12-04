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


# ============================================================
# STEP 5B: DURABLE REMEDIATION RETRIEVAL
# ============================================================

def _prepare_retrieval_fixture(database):
    connection, formation = database

    _install_operational_strategy(connection, formation)

    store = _ownership_store(connection)

    assert _prepare_acrr_ownership(
        store, formation, "retrieval-test"
    ) is True

    return connection, store


def test_validated_remediation_retrieval(database):
    connection, store = _prepare_retrieval_fixture(database)

    before = _ownership_inventory(connection)

    record = store.get_remediation_record("retrieval-test")
    history = store.get_remediation_history("retrieval-test")

    assert type(record) is RemediationRecord
    assert record.state is RemediationState.PREPARED
    assert record.remediation_id == "retrieval-test"

    assert len(history) == 1
    assert history[0]["transition_sequence"] == 1
    assert history[0]["previous_state"] is None
    assert history[0]["new_state"] == "PREPARED"

    history[0]["reason"] = "Detached modification"

    assert store.get_remediation_history(
        "retrieval-test"
    )[0]["reason"] == record.reason

    reopened = _ownership_store(connection)

    assert reopened.get_remediation_record(
        "retrieval-test"
    ) == record

    assert _ownership_inventory(connection) == before


def test_missing_remediation_retrieval(database):
    connection, _ = database

    store = _ownership_store(connection)

    before = _ownership_inventory(connection)

    assert store.get_remediation_record("missing") is None
    assert store.get_remediation_history("missing") == ()

    assert _ownership_inventory(connection) == before


@pytest.mark.parametrize("invalid", [
    None, "", " ", " invalid", "invalid ", 123, "a\x00b",
])
def test_invalid_remediation_retrieval_identity(
    database, invalid
):
    connection, _ = database

    store = _ownership_store(connection)

    before = _ownership_inventory(connection)

    for method in (
        store.get_remediation_record,
        store.get_remediation_history,
    ):
        with pytest.raises(ValueError):
            method(invalid)

    assert _ownership_inventory(connection) == before


@pytest.mark.parametrize("mode", [
    "state-mismatch",
    "timestamp-mismatch",
    "invalid-timestamp",
    "illegal-transition",
    "missing-history",
    "history-time-regression",
])
def test_invalid_durable_remediation_history(database, mode):
    connection, store = _prepare_retrieval_fixture(database)

    if mode == "state-mismatch":
        connection.execute(
            "UPDATE remediation_journal "
            "SET state = 'QUARANTINED' "
            "WHERE remediation_id = 'retrieval-test'"
        )

    elif mode == "timestamp-mismatch":
        connection.execute(
            "UPDATE remediation_journal "
            "SET updated_at = '2026-12-04T01:00:00+00:00' "
            "WHERE remediation_id = 'retrieval-test'"
        )

    elif mode == "invalid-timestamp":
        connection.execute(
            "UPDATE remediation_journal "
            "SET updated_at = 'invalid' "
            "WHERE remediation_id = 'retrieval-test'"
        )

    elif mode == "missing-history":
        # Create a synthetic incomplete record using the
        # isolated fixture, not by disabling history protection.
        connection.execute(
            "INSERT INTO remediation_journal "
            "SELECT 'incomplete', recovery_id, component_id, "
            "active_component_id, formation, layer_id, function, "
            "'FAILED', component_generation, "
            "active_component_generation, strategy_generation, "
            "policy_version, reason, created_at, updated_at, "
            "NULL, 'Synthetic incomplete record' "
            "FROM remediation_journal "
            "WHERE remediation_id = 'retrieval-test'"
        )

    else:
        next_state = (
            "VERIFYING"
            if mode == "illegal-transition"
            else "QUARANTINED"
        )

        next_time = (
            NOW
            if mode == "illegal-transition"
            else "2026-12-03T23:59:59+00:00"
        )

        connection.execute(
            """
            INSERT INTO remediation_state_history (
                remediation_id, transition_sequence,
                previous_state, new_state,
                reason, actor_id, created_at
            ) VALUES (
                'retrieval-test', 2, 'PREPARED',
                ?, 'Synthetic invalid history',
                'test-operator', ?
            )
            """,
            (next_state, next_time),
        )

        connection.execute(
            "UPDATE remediation_journal SET state = ? "
            "WHERE remediation_id = 'retrieval-test'",
            (next_state,),
        )

    operation_id = (
        "incomplete"
        if mode == "missing-history"
        else "retrieval-test"
    )

    before = _ownership_inventory(connection)

    for method in (
        store.get_remediation_record,
        store.get_remediation_history,
    ):
        with pytest.raises(
            RuntimeError,
            match="Invalid durable remediation",
        ):
            method(operation_id)

    assert _ownership_inventory(connection) == before
    _assert_database_integrity(connection)


# ============================================================
# STEP 5C: TRANSACTIONAL LIFECYCLE PERSISTENCE
# ============================================================

def _lifecycle_context(record):
    return TrustGenerationContext(
        component_id=record.component_id,
        active_component_id=record.active_component_id,
        formation=record.formation,
        layer_id=record.layer_id,
        function=record.function,
        component_generation=record.component_generation,
        active_component_generation=record.active_component_generation,
        strategy_generation=record.strategy_generation,
        active_strategy_id="strategy",
        strategy_configuration_digest="a" * 64,
        policy_version=record.policy_version,
    )


def _persist_lifecycle(
    store,
    connection,
    record,
    sequence=1,
    target=RemediationState.QUARANTINED,
    **changes,
):
    arguments = {
        "expected_record": record,
        "expected_sequence": sequence,
        "context": _lifecycle_context(record),
        "target_state": target,
        "actor_id": "transaction-regression-operator",
        "reason": "Controlled persistence regression",
    }

    arguments.update(changes)

    return store._persist_remediation_transition(
        connection,
        **arguments,
    )


def test_atomic_early_lifecycle_progression(database):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    before = _ownership_inventory(connection)

    targets = (
        RemediationState.QUARANTINED,
        RemediationState.EVIDENCE_PRESERVED,
        RemediationState.REMEDIATING,
        RemediationState.VERIFYING,
    )

    for sequence, target in enumerate(targets, 1):
        connection.execute("BEGIN IMMEDIATE")

        previous = record

        record = _persist_lifecycle(
            store,
            connection,
            previous,
            sequence=sequence,
            target=target,
        )

        assert connection.in_transaction
        assert record.state is target
        assert record.updated_at >= previous.updated_at

        # The helper must not commit the caller transaction.
        assert store.get_remediation_record(
            record.remediation_id
        ) == previous

        connection.commit()

        assert store.get_remediation_record(
            record.remediation_id
        ) == record

        history = store.get_remediation_history(
            record.remediation_id
        )

        assert len(history) == sequence + 1

        assert history[-1]["previous_state"] == previous.state.value
        assert history[-1]["new_state"] == target.value

    after = _ownership_inventory(connection)

    for table in (
        "security_components",
        "recovery_journal",
        "component_operation_claims",
        "defensive_strategy_revisions",
    ):
        assert after[table] == before[table]

    assert len(store.get_remediation_history(
        record.remediation_id
    )) == 5

    assert store.get_operation_restrictions(
        "active", "target"
    ) == {"target"}

    reopened = _ownership_store(connection)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == record

    _assert_database_integrity(connection)


def test_lifecycle_caller_rollback(database):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    updated = _persist_lifecycle(store, connection, record)

    assert updated.state is RemediationState.QUARANTINED

    assert connection.in_transaction

    connection.rollback()

    assert _ownership_inventory(connection) == before

    assert store.get_remediation_record(
        record.remediation_id
    ) == record


@pytest.mark.parametrize("mode", [
    "no-transaction",
    "foreign-keys-disabled",
    "stale-record",
    "stale-sequence",
    "missing-claim",
    "stale-component",
    "stale-active",
    "stale-strategy",
    "invalid-actor",
    "invalid-reason",
    "invalid-sequence",
    "invalid-target-type",
])
def test_lifecycle_transaction_prerequisites(database, mode):
    from dataclasses import replace

    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    changes = {}

    if mode == "foreign-keys-disabled":
        connection.execute("PRAGMA foreign_keys = OFF")

    elif mode == "stale-record":
        changes["expected_record"] = replace(
            record,
            reason="Different immutable snapshot",
        )

    elif mode == "stale-sequence":
        changes["expected_sequence"] = 2

    elif mode == "missing-claim":
        connection.execute(
            "DELETE FROM component_operation_claims "
            "WHERE component_id = 'target'"
        )

    elif mode in ("stale-component", "stale-active"):
        component = (
            "target" if mode == "stale-component" else "active"
        )

        connection.execute(
            "UPDATE security_components "
            "SET component_generation = component_generation + 1 "
            "WHERE component_id = ?",
            (component,),
        )

    elif mode == "stale-strategy":
        connection.execute(
            "UPDATE defensive_strategy_revisions "
            "SET strategy_generation = strategy_generation + 1, "
            "configuration_digest = ?",
            ("b" * 64,),
        )

    elif mode == "invalid-actor":
        changes["actor_id"] = " invalid"

    elif mode == "invalid-reason":
        changes["reason"] = ""

    elif mode == "invalid-sequence":
        changes["expected_sequence"] = True

    elif mode == "invalid-target-type":
        changes["target_state"] = "QUARANTINED"

    before = _ownership_inventory(connection)

    if mode != "no-transaction":
        connection.execute("BEGIN IMMEDIATE")

    expected_exception = (
        RuntimeError
        if mode in ("no-transaction", "foreign-keys-disabled")
        else ValueError
        if mode.startswith("invalid-")
        else PermissionError
    )

    with pytest.raises(expected_exception):
        _persist_lifecycle(
            store,
            connection,
            record,
            **changes,
        )

    assert _ownership_inventory(connection) == before

    if mode != "no-transaction":
        assert connection.in_transaction
        connection.rollback()

    if mode == "foreign-keys-disabled":
        connection.execute("PRAGMA foreign_keys = ON")

    _assert_database_integrity(connection)


@pytest.mark.parametrize("target", [
    RemediationState.PREPARED,
    RemediationState.EVIDENCE_PRESERVED,
    RemediationState.REMEDIATING,
    RemediationState.VERIFYING,
    RemediationState.AWAITING_APPROVAL,
    RemediationState.REINTEGRATING,
    RemediationState.COMPLETED,
    RemediationState.FAILED,
    RemediationState.REQUIRES_RECONCILIATION,
])
def test_early_persistence_rejects_forbidden_transition(
    database, target
):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        PermissionError,
        match="outside early persistence scope",
    ):
        _persist_lifecycle(
            store,
            connection,
            record,
            target=target,
        )

    assert connection.in_transaction
    assert _ownership_inventory(connection) == before

    connection.rollback()


@pytest.mark.parametrize("failure", [
    "journal-ignore",
    "history-ignore",
    "journal-abort",
    "history-abort",
])
def test_lifecycle_savepoint_failure_atomicity(database, failure):
    import sqlite3

    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    table = (
        "remediation_journal"
        if failure.startswith("journal")
        else "remediation_state_history"
    )

    event = (
        "UPDATE"
        if failure.startswith("journal")
        else "INSERT"
    )

    action = (
        "RAISE(IGNORE)"
        if failure.endswith("ignore")
        else "RAISE(ABORT, 'controlled lifecycle failure')"
    )

    connection.execute(
        f"""
        CREATE TEMP TRIGGER lifecycle_failure
        BEFORE {event} ON {table}
        BEGIN
            SELECT {action};
        END
        """
    )

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    exception = (
        RuntimeError
        if failure.endswith("ignore")
        else sqlite3.IntegrityError
    )

    with pytest.raises(exception):
        _persist_lifecycle(store, connection, record)

    assert connection.in_transaction
    assert _ownership_inventory(connection) == before

    # Committing after a helper failure must not persist
    # a partial journal/history transition.
    connection.commit()

    assert _ownership_inventory(connection) == before

    connection.execute("DROP TRIGGER lifecycle_failure")

    connection.execute("BEGIN IMMEDIATE")

    updated = _persist_lifecycle(store, connection, record)

    assert updated.state is RemediationState.QUARANTINED

    connection.commit()

    _assert_database_integrity(connection)


def test_concurrent_lifecycle_transition_serialization(database):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    before = _ownership_inventory(connection)

    stores = (
        _ownership_store(connection),
        _ownership_store(connection),
    )

    barrier = Barrier(2, timeout=15)

    def worker(worker_store):
        barrier.wait()

        with closing(worker_store._connect()) as worker_connection:
            worker_connection.execute("BEGIN IMMEDIATE")

            try:
                result = _persist_lifecycle(
                    worker_store,
                    worker_connection,
                    record,
                )

                worker_connection.commit()

                return "accepted", result

            except PermissionError as exc:
                worker_connection.rollback()

                assert "Stale remediation record" in str(exc)

                return "rejected", None

            except BaseException:
                worker_connection.rollback()
                raise

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(worker, item)
            for item in stores
        ]

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    assert sorted(
        result[0] for result in results
    ) == ["accepted", "rejected"]

    current = store.get_remediation_record(
        record.remediation_id
    )

    assert current.state is RemediationState.QUARANTINED

    assert len(store.get_remediation_history(
        record.remediation_id
    )) == 2

    after = _ownership_inventory(connection)

    for table in (
        "security_components",
        "component_operation_claims",
        "defensive_strategy_revisions",
        "recovery_journal",
    ):
        assert after[table] == before[table]

    _assert_database_integrity(connection)


# ============================================================
# STEP 5D: CONSERVATIVE RECONCILIATION PERSISTENCE
# ============================================================

def _persist_uncertainty(
    store,
    connection,
    record,
    sequence=1,
    **changes,
):
    arguments = {
        "expected_record": record,
        "expected_sequence": sequence,
        "actor_id": "reconciliation-regression-operator",
        "reason": "Controlled uncertain remediation outcome",
    }

    arguments.update(changes)

    return store._persist_remediation_reconciliation(
        connection,
        **arguments,
    )


def _advance_reconciliation_fixture(
    connection, store, record, count
):
    targets = (
        RemediationState.QUARANTINED,
        RemediationState.EVIDENCE_PRESERVED,
        RemediationState.REMEDIATING,
        RemediationState.VERIFYING,
    )

    for sequence, target in enumerate(targets[:count], 1):
        connection.execute("BEGIN IMMEDIATE")

        record = _persist_lifecycle(
            store,
            connection,
            record,
            sequence=sequence,
            target=target,
        )

        connection.commit()

    return record


@pytest.mark.parametrize("progression", range(5))
def test_reconciliation_from_early_lifecycle(database, progression):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    record = _advance_reconciliation_fixture(
        connection, store, record, progression
    )

    sequence = progression + 1

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    updated = _persist_uncertainty(
        store,
        connection,
        record,
        sequence=sequence,
    )

    assert connection.in_transaction

    assert updated.state is RemediationState.REQUIRES_RECONCILIATION
    assert updated.failure_reason
    assert updated.completed_at is None
    assert updated.updated_at >= record.updated_at

    assert store.get_remediation_record(
        record.remediation_id
    ) == record

    connection.commit()

    history = store.get_remediation_history(
        record.remediation_id
    )

    assert len(history) == sequence + 1
    assert history[-1]["previous_state"] == record.state.value
    assert history[-1]["new_state"] == "REQUIRES_RECONCILIATION"
    assert history[-1]["reason"] == updated.failure_reason

    after = _ownership_inventory(connection)

    for table in (
        "security_components",
        "recovery_journal",
        "component_operation_claims",
        "defensive_strategy_revisions",
    ):
        assert before[table] == after[table]

    reopened = _ownership_store(connection)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == updated

    assert reopened.get_operation_restrictions(
        "active", "target"
    ) == {"target"}

    _assert_database_integrity(connection)


@pytest.mark.parametrize("drift", [
    "target",
    "active",
    "strategy",
    "target-exhausted",
])
def test_reconciliation_preserves_stale_generations(database, drift):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    if drift == "strategy":
        connection.execute(
            "UPDATE defensive_strategy_revisions "
            "SET strategy_generation = strategy_generation + 1, "
            "configuration_digest = ?",
            ("b" * 64,),
        )

    elif drift == "target-exhausted":
        connection.execute(
            "UPDATE security_components "
            "SET component_generation = ? "
            "WHERE component_id = 'target'",
            ((1 << 63) - 1,),
        )

    else:
        connection.execute(
            "UPDATE security_components "
            "SET component_generation = component_generation + 1 "
            "WHERE component_id = ?",
            (drift,),
        )

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    updated = _persist_uncertainty(store, connection, record)

    connection.commit()

    assert updated.state is RemediationState.REQUIRES_RECONCILIATION

    for field in (
        "component_generation",
        "active_component_generation",
        "strategy_generation",
    ):
        assert getattr(updated, field) == getattr(record, field)

    after = _ownership_inventory(connection)

    for table in (
        "security_components",
        "component_operation_claims",
        "defensive_strategy_revisions",
        "recovery_journal",
    ):
        assert after[table] == before[table]

    assert store.get_operation_restrictions(
        "target"
    ) == {"target"}

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "no-transaction",
    "foreign-keys-disabled",
    "stale-record",
    "stale-sequence",
    "missing-claim",
    "invalid-actor",
    "invalid-reason",
    "invalid-sequence",
    "missing-record",
    "terminal-record",
])
def test_reconciliation_rejects_invalid_prerequisites(database, mode):
    from dataclasses import replace

    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    changes = {}

    if mode == "foreign-keys-disabled":
        connection.execute("PRAGMA foreign_keys = OFF")

    elif mode == "stale-record":
        changes["expected_record"] = replace(
            record, reason="Different immutable snapshot"
        )

    elif mode == "stale-sequence":
        changes["expected_sequence"] = 2

    elif mode == "missing-claim":
        connection.execute(
            "DELETE FROM component_operation_claims "
            "WHERE component_id = 'target'"
        )

    elif mode == "invalid-actor":
        changes["actor_id"] = " invalid"

    elif mode == "invalid-reason":
        changes["reason"] = " "

    elif mode == "invalid-sequence":
        changes["expected_sequence"] = True

    elif mode == "missing-record":
        changes["expected_record"] = replace(
            record, remediation_id="missing"
        )

    elif mode == "terminal-record":
        changes["expected_record"] = replace(
            record,
            state=RemediationState.FAILED,
            failure_reason="Controlled terminal snapshot",
        )

    before = _ownership_inventory(connection)

    if mode != "no-transaction":
        connection.execute("BEGIN IMMEDIATE")

    exception = (
        RuntimeError
        if mode in ("no-transaction", "foreign-keys-disabled")
        else ValueError
        if mode.startswith("invalid-")
        else PermissionError
    )

    with pytest.raises(exception):
        _persist_uncertainty(
            store, connection, record, **changes
        )

    assert _ownership_inventory(connection) == before

    if mode != "no-transaction":
        assert connection.in_transaction
        connection.rollback()

    if mode == "foreign-keys-disabled":
        connection.execute("PRAGMA foreign_keys = ON")

    _assert_database_integrity(connection)


def test_reconciliation_caller_rollback(database):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    updated = _persist_uncertainty(store, connection, record)

    assert updated.state is RemediationState.REQUIRES_RECONCILIATION
    assert connection.in_transaction

    connection.rollback()

    assert _ownership_inventory(connection) == before

    assert store.get_remediation_record(
        record.remediation_id
    ) == record


def test_reconciliation_replay_preserves_history(database):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    connection.execute("BEGIN IMMEDIATE")

    updated = _persist_uncertainty(store, connection, record)

    connection.commit()

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    assert _persist_uncertainty(
        store, connection, updated, sequence=2
    ) == updated

    assert _ownership_inventory(connection) == before

    with pytest.raises(PermissionError):
        _persist_uncertainty(
            store,
            connection,
            updated,
            sequence=2,
            reason="Replacement reconciliation reason",
        )

    with pytest.raises(PermissionError):
        _persist_uncertainty(store, connection, record)

    connection.commit()

    assert _ownership_inventory(connection) == before

    assert len(store.get_remediation_history(
        record.remediation_id
    )) == 2


@pytest.mark.parametrize("failure", [
    "journal-ignore",
    "journal-abort",
    "history-ignore",
    "history-abort",
])
def test_reconciliation_savepoint_atomicity(database, failure):
    import sqlite3

    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    table = (
        "remediation_journal"
        if failure.startswith("journal")
        else "remediation_state_history"
    )

    event = (
        "UPDATE"
        if failure.startswith("journal")
        else "INSERT"
    )

    action = (
        "RAISE(IGNORE)"
        if failure.endswith("ignore")
        else "RAISE(ABORT, 'controlled reconciliation failure')"
    )

    connection.execute(
        f"""
        CREATE TEMP TRIGGER reconciliation_failure
        BEFORE {event} ON {table}
        BEGIN
            SELECT {action};
        END
        """
    )

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    exception = (
        RuntimeError
        if failure.endswith("ignore")
        else sqlite3.IntegrityError
    )

    with pytest.raises(exception):
        _persist_uncertainty(store, connection, record)

    assert connection.in_transaction
    assert _ownership_inventory(connection) == before

    connection.commit()

    assert _ownership_inventory(connection) == before

    connection.execute("DROP TRIGGER reconciliation_failure")

    connection.execute("BEGIN IMMEDIATE")

    updated = _persist_uncertainty(store, connection, record)

    connection.commit()

    assert updated.state is RemediationState.REQUIRES_RECONCILIATION

    _assert_database_integrity(connection)


def test_concurrent_reconciliation_serialization(database):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    stores = (
        _ownership_store(connection),
        _ownership_store(connection),
    )

    barrier = Barrier(2, timeout=15)

    def worker(worker_store):
        barrier.wait()

        with closing(worker_store._connect()) as worker_connection:
            worker_connection.execute("BEGIN IMMEDIATE")

            try:
                result = _persist_uncertainty(
                    worker_store, worker_connection, record
                )

                worker_connection.commit()

                return "accepted", result

            except PermissionError as exc:
                worker_connection.rollback()

                assert "Stale remediation record" in str(exc)

                return "rejected", None

            except BaseException:
                worker_connection.rollback()
                raise

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(worker, item)
            for item in stores
        ]

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    assert sorted(
        result[0] for result in results
    ) == ["accepted", "rejected"]

    current = store.get_remediation_record(record.remediation_id)

    assert current.state is RemediationState.REQUIRES_RECONCILIATION

    assert len(store.get_remediation_history(
        record.remediation_id
    )) == 2

    assert store.get_operation_restrictions(
        "target"
    ) == {"target"}

    _assert_database_integrity(connection)


# ============================================================
# STEP 5D: CONTROLLED TERMINAL FAILURE PERSISTENCE
# ============================================================

def _persist_failure(
    store,
    connection,
    record,
    sequence=1,
    **changes,
):
    arguments = {
        "expected_record": record,
        "expected_sequence": sequence,
        "context": _lifecycle_context(record),
        "actor_id": "failure-regression-operator",
        "reason": "Controlled definitive remediation failure",
    }

    arguments.update(changes)

    return store._persist_remediation_failure(
        connection, **arguments
    )


@pytest.mark.parametrize("progression", range(5))
def test_terminal_failure_from_early_lifecycle(
    database, progression
):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    record = _advance_reconciliation_fixture(
        connection, store, record, progression
    )

    sequence = progression + 1

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    failed = _persist_failure(
        store, connection, record, sequence=sequence
    )

    assert connection.in_transaction
    assert failed.state is RemediationState.FAILED
    assert failed.completed_at is None
    assert failed.failure_reason

    assert store.get_remediation_record(
        record.remediation_id
    ) == record

    connection.commit()

    history = store.get_remediation_history(
        record.remediation_id
    )

    assert len(history) == sequence + 1
    assert history[-1]["new_state"] == "FAILED"
    assert history[-1]["previous_state"] == record.state.value
    assert history[-1]["reason"] == failed.failure_reason

    after = _ownership_inventory(connection)

    for table in (
        "security_components",
        "recovery_journal",
        "defensive_strategy_revisions",
    ):
        assert after[table] == before[table]

    assert not connection.execute(
        "SELECT 1 FROM component_operation_claims "
        "WHERE remediation_id = ?",
        (record.remediation_id,),
    ).fetchall()

    target = connection.execute(
        "SELECT role, status, config_verified "
        "FROM security_components "
        "WHERE component_id = 'target'"
    ).fetchone()

    assert tuple(target) == ("standby", "fenced", 0)

    reopened = _ownership_store(connection)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == failed

    assert reopened.get_operation_restrictions(
        "target"
    ) == set()

    # Terminal outcomes remain immutable.
    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(PermissionError):
        _persist_failure(
            store,
            connection,
            failed,
            sequence=sequence + 1,
        )

    with pytest.raises(PermissionError):
        _persist_uncertainty(
            store,
            connection,
            failed,
            sequence=sequence + 1,
        )

    connection.rollback()

    assert _ownership_inventory(connection) == after

    _assert_database_integrity(connection)


def test_terminal_failure_from_reconciliation(database):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    connection.execute("BEGIN IMMEDIATE")

    uncertain = _persist_uncertainty(
        store, connection, record
    )

    connection.commit()

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    failed = _persist_failure(
        store, connection, uncertain, sequence=2
    )

    connection.commit()

    assert failed.state is RemediationState.FAILED

    history = store.get_remediation_history(
        record.remediation_id
    )

    assert len(history) == 3

    assert [entry["new_state"] for entry in history] == [
        "PREPARED",
        "REQUIRES_RECONCILIATION",
        "FAILED",
    ]

    assert history[1]["reason"] == uncertain.failure_reason

    after = _ownership_inventory(connection)

    for table in (
        "security_components",
        "recovery_journal",
        "defensive_strategy_revisions",
    ):
        assert after[table] == before[table]

    assert store.get_operation_restrictions(
        "target"
    ) == set()

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "no-transaction",
    "foreign-keys-disabled",
    "stale-record",
    "stale-sequence",
    "missing-claim",
    "stale-target",
    "stale-active",
    "stale-strategy",
])
def test_terminal_failure_rejects_invalid_prerequisites(
    database, mode
):
    from dataclasses import replace

    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    changes = {}

    if mode == "foreign-keys-disabled":
        connection.execute("PRAGMA foreign_keys = OFF")

    elif mode == "stale-record":
        changes["expected_record"] = replace(
            record, reason="Different immutable snapshot"
        )

    elif mode == "stale-sequence":
        changes["expected_sequence"] = 2

    elif mode == "missing-claim":
        connection.execute(
            "DELETE FROM component_operation_claims "
            "WHERE component_id = 'target'"
        )

    elif mode in ("stale-target", "stale-active"):
        component = mode.removeprefix("stale-")

        connection.execute(
            "UPDATE security_components "
            "SET component_generation = component_generation + 1 "
            "WHERE component_id = ?",
            (component,),
        )

    elif mode == "stale-strategy":
        connection.execute(
            "UPDATE defensive_strategy_revisions "
            "SET strategy_generation = strategy_generation + 1, "
            "configuration_digest = ?",
            ("b" * 64,),
        )

    before = _ownership_inventory(connection)

    if mode != "no-transaction":
        connection.execute("BEGIN IMMEDIATE")

    exception = (
        RuntimeError
        if mode in ("no-transaction", "foreign-keys-disabled")
        else PermissionError
    )

    with pytest.raises(exception):
        _persist_failure(
            store, connection, record, **changes
        )

    assert _ownership_inventory(connection) == before

    if mode != "no-transaction":
        assert connection.in_transaction
        connection.rollback()

    if mode == "foreign-keys-disabled":
        connection.execute("PRAGMA foreign_keys = ON")

    _assert_database_integrity(connection)


@pytest.mark.parametrize("failure", [
    "journal-ignore",
    "journal-abort",
    "history-ignore",
    "history-abort",
    "release-ignore",
    "release-abort",
])
def test_terminal_failure_savepoint_atomicity(
    database, failure
):
    import sqlite3

    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    operation = failure.split("-", 1)[0]

    event, table = {
        "journal": ("UPDATE", "remediation_journal"),
        "history": ("INSERT", "remediation_state_history"),
        "release": ("DELETE", "component_operation_claims"),
    }[operation]

    action = (
        "RAISE(IGNORE)"
        if failure.endswith("ignore")
        else "RAISE(ABORT, 'controlled terminal failure')"
    )

    connection.execute(
        f"""
        CREATE TEMP TRIGGER terminal_failure_injection
        BEFORE {event} ON {table}
        BEGIN
            SELECT {action};
        END
        """
    )

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    exception = (
        RuntimeError
        if failure.endswith("ignore")
        else sqlite3.IntegrityError
    )

    with pytest.raises(exception):
        _persist_failure(store, connection, record)

    assert connection.in_transaction
    assert _ownership_inventory(connection) == before

    connection.commit()

    assert _ownership_inventory(connection) == before

    assert store.get_operation_restrictions(
        "target"
    ) == {"target"}

    connection.execute(
        "DROP TRIGGER terminal_failure_injection"
    )

    connection.execute("BEGIN IMMEDIATE")

    failed = _persist_failure(store, connection, record)

    connection.commit()

    assert failed.state is RemediationState.FAILED

    _assert_database_integrity(connection)


def test_terminal_failure_caller_rollback(database):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    failed = _persist_failure(store, connection, record)

    assert failed.state is RemediationState.FAILED

    assert connection.in_transaction

    connection.rollback()

    assert _ownership_inventory(connection) == before

    assert store.get_remediation_record(
        record.remediation_id
    ) == record

    assert store.get_operation_restrictions(
        "target"
    ) == {"target"}

    _assert_database_integrity(connection)


# ============================================================
# STEP 5E: CROSS-OPERATION SECURITY REGRESSION
# ============================================================

@pytest.mark.parametrize("operations", [
    ("failure", "reconciliation"),
    ("progression", "failure"),
    ("progression", "reconciliation"),
])
def test_competing_acrr_lifecycle_operations(
    database, operations
):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    before = _ownership_inventory(connection)

    helpers = {
        "failure": _persist_failure,
        "reconciliation": _persist_uncertainty,
        "progression": _persist_lifecycle,
    }

    expected_states = {
        "failure": RemediationState.FAILED,
        "reconciliation":
            RemediationState.REQUIRES_RECONCILIATION,
        "progression": RemediationState.QUARANTINED,
    }

    stores = (
        _ownership_store(connection),
        _ownership_store(connection),
    )

    barrier = Barrier(2, timeout=15)

    def worker(worker_store, operation):
        barrier.wait()

        with closing(worker_store._connect()) as worker_connection:
            worker_connection.execute("BEGIN IMMEDIATE")

            try:
                result = helpers[operation](
                    worker_store,
                    worker_connection,
                    record,
                )

                worker_connection.commit()

                return operation, "accepted", result

            except PermissionError as exc:
                worker_connection.rollback()

                assert "Stale remediation record" in str(exc)

                return operation, "rejected", None

            except BaseException:
                worker_connection.rollback()
                raise

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(worker, item, operation)
            for item, operation in zip(stores, operations)
        ]

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    accepted = [
        item for item in results
        if item[1] == "accepted"
    ]

    rejected = [
        item for item in results
        if item[1] == "rejected"
    ]

    assert len(accepted) == 1
    assert len(rejected) == 1

    winning_operation, _, winning_record = accepted[0]

    current = store.get_remediation_record(
        record.remediation_id
    )

    assert current == winning_record

    assert current.state is expected_states[
        winning_operation
    ]

    history = store.get_remediation_history(
        record.remediation_id
    )

    assert len(history) == 2

    assert history[0]["new_state"] == "PREPARED"
    assert history[1]["previous_state"] == "PREPARED"
    assert history[1]["new_state"] == current.state.value
    assert history[1]["transition_sequence"] == 2

    after = _ownership_inventory(connection)

    for table in (
        "security_components",
        "recovery_journal",
        "defensive_strategy_revisions",
    ):
        assert after[table] == before[table]

    if winning_operation == "failure":
        assert store.get_operation_restrictions(
            "target"
        ) == set()

        assert not connection.execute(
            "SELECT 1 FROM component_operation_claims "
            "WHERE remediation_id = ?",
            (record.remediation_id,),
        ).fetchall()

    else:
        assert store.get_operation_restrictions(
            "target"
        ) == {"target"}

        assert (
            after["component_operation_claims"]
            == before["component_operation_claims"]
        )

    reopened = _ownership_store(connection)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == current

    assert reopened.get_remediation_history(
        record.remediation_id
    ) == history

    assert reopened.get_operation_restrictions(
        "target"
    ) == (
        set()
        if winning_operation == "failure"
        else {"target"}
    )

    _assert_database_integrity(connection)


@pytest.mark.parametrize(
    "component_id, assignments",
    [
        ("target", "status = 'compromised'"),
        ("target", "status = 'suspected_compromise'"),
        ("target", "status = 'unavailable'"),
        ("target", "status = 'degraded'"),
        ("active", "status = 'degraded'"),
        ("active", "status = 'unavailable'"),
        ("active", "config_verified = 0"),
    ],
)
def test_unsafe_baseline_retains_remediation_ownership(
    database, component_id, assignments
):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    # Simulate a changed authoritative database snapshot.
    # These are controlled test fixtures, not runtime mutations.
    connection.execute(
        f"UPDATE security_components SET {assignments} "
        "WHERE component_id = ?",
        (component_id,),
    )

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        PermissionError,
        match="Remediation component baseline mismatch",
    ):
        _persist_failure(store, connection, record)

    assert connection.in_transaction

    assert _ownership_inventory(connection) == before

    connection.commit()

    assert _ownership_inventory(connection) == before

    assert store.get_remediation_record(
        record.remediation_id
    ) == record

    assert len(store.get_remediation_history(
        record.remediation_id
    )) == 1

    assert store.get_operation_restrictions(
        "target"
    ) == {"target"}

    # Although terminal release is unsafe, conservative
    # recording of uncertainty must remain available.
    connection.execute("BEGIN IMMEDIATE")

    uncertain = _persist_uncertainty(
        store, connection, record
    )

    connection.commit()

    assert (
        uncertain.state
        is RemediationState.REQUIRES_RECONCILIATION
    )

    after = _ownership_inventory(connection)

    for table in (
        "security_components",
        "recovery_journal",
        "defensive_strategy_revisions",
        "component_operation_claims",
    ):
        assert after[table] == before[table]

    reopened = _ownership_store(connection)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == uncertain

    assert reopened.get_operation_restrictions(
        "target"
    ) == {"target"}

    _assert_database_integrity(connection)


def test_failure_rejection_preserves_uncertain_operation(database):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    connection.execute("BEGIN IMMEDIATE")

    uncertain = _persist_uncertainty(
        store, connection, record
    )

    connection.commit()

    connection.execute(
        "UPDATE security_components "
        "SET component_generation = component_generation + 1 "
        "WHERE component_id = 'target'"
    )

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(PermissionError):
        _persist_failure(
            store,
            connection,
            uncertain,
            sequence=2,
        )

    assert connection.in_transaction
    assert _ownership_inventory(connection) == before

    connection.commit()

    assert _ownership_inventory(connection) == before

    reopened = _ownership_store(connection)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == uncertain

    assert len(reopened.get_remediation_history(
        record.remediation_id
    )) == 2

    assert reopened.get_operation_restrictions(
        "target"
    ) == {"target"}

    _assert_database_integrity(connection)


# ============================================================
# STEP 5E: HISTORICAL LIFECYCLE AND READBACK SECURITY
# ============================================================

def _seed_later_lifecycle_history(
    connection, store, record, targets
):
    """Create synthetic later-state histories in test databases.

    This fixture does not establish operational approval,
    verification evidence or reintegration authorization.
    """
    from datetime import datetime, timezone

    for target in targets:
        current = record

        sequence = len(
            store.get_remediation_history(
                current.remediation_id
            )
        )

        timestamp = max(
            datetime.now(timezone.utc),
            current.updated_at,
        ).isoformat()

        reason = "Synthetic later lifecycle fixture"

        connection.execute("BEGIN IMMEDIATE")

        try:
            cursor = connection.execute(
                """
                UPDATE remediation_journal
                SET state = ?,
                    updated_at = ?,
                    failure_reason = NULL
                WHERE remediation_id = ?
                  AND state = ?
                """,
                (
                    target.value,
                    timestamp,
                    current.remediation_id,
                    current.state.value,
                ),
            )

            assert cursor.rowcount == 1

            cursor = connection.execute(
                """
                INSERT INTO remediation_state_history (
                    remediation_id,
                    transition_sequence,
                    previous_state,
                    new_state,
                    reason,
                    actor_id,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    current.remediation_id,
                    sequence + 1,
                    current.state.value,
                    target.value,
                    reason,
                    "synthetic-history-fixture",
                    timestamp,
                ),
            )

            assert cursor.rowcount == 1

            record, history = (
                store._read_validated_remediation(
                    connection,
                    current.remediation_id,
                )
            )

            assert record.state is target
            assert len(history) == sequence + 1

            connection.commit()

        except BaseException:
            connection.rollback()
            raise

    return record


@pytest.mark.parametrize("scenario", [
    "approval-current",
    "reintegration-current",
    "approval-returned-to-verifying",
    "reintegration-reconciliation",
])
def test_later_history_blocks_terminal_failure(
    database, scenario
):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    record = _advance_reconciliation_fixture(
        connection, store, record, 4
    )

    assert record.state is RemediationState.VERIFYING

    targets = [RemediationState.AWAITING_APPROVAL]

    if scenario in (
        "reintegration-current",
        "reintegration-reconciliation",
    ):
        targets.append(RemediationState.REINTEGRATING)

    elif scenario == "approval-returned-to-verifying":
        targets.append(RemediationState.VERIFYING)

    record = _seed_later_lifecycle_history(
        connection,
        store,
        record,
        targets,
    )

    if scenario == "reintegration-reconciliation":
        sequence = len(
            store.get_remediation_history(
                record.remediation_id
            )
        )

        connection.execute("BEGIN IMMEDIATE")

        record = _persist_uncertainty(
            store,
            connection,
            record,
            sequence=sequence,
        )

        connection.commit()

    history = store.get_remediation_history(
        record.remediation_id
    )

    sequence = len(history)

    before = _ownership_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    expected_message = (
        "outside terminal failure scope"
        if scenario in (
            "approval-current",
            "reintegration-current",
        )
        else "history exceeds terminal failure scope"
    )

    with pytest.raises(
        PermissionError,
        match=expected_message,
    ):
        _persist_failure(
            store,
            connection,
            record,
            sequence=sequence,
        )

    assert connection.in_transaction

    assert _ownership_inventory(connection) == before

    connection.commit()

    assert _ownership_inventory(connection) == before

    reopened = _ownership_store(connection)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == record

    assert reopened.get_remediation_history(
        record.remediation_id
    ) == history

    assert reopened.get_operation_restrictions(
        "target"
    ) == {"target"}

    _assert_database_integrity(connection)


@pytest.mark.parametrize("operation", [
    "progression",
    "reconciliation",
    "failure",
])
def test_authoritative_readback_failure_rolls_back(
    database, operation, monkeypatch
):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    before = _ownership_inventory(connection)

    helpers = {
        "progression": _persist_lifecycle,
        "reconciliation": _persist_uncertainty,
        "failure": _persist_failure,
    }

    original_reader = store._read_validated_remediation

    calls = []

    def injected_reader(active_connection, remediation_id):
        result = original_reader(
            active_connection,
            remediation_id,
        )

        calls.append(remediation_id)

        if len(calls) == 2:
            # Fail after the journal and history writes.
            # For terminal failure, claim release has also
            # occurred inside the enclosing savepoint.
            raise RuntimeError(
                "Injected authoritative readback failure"
            )

        return result

    connection.execute("BEGIN IMMEDIATE")

    with monkeypatch.context() as patch:
        patch.setattr(
            store,
            "_read_validated_remediation",
            injected_reader,
        )

        with pytest.raises(
            RuntimeError,
            match="Injected authoritative readback failure",
        ):
            helpers[operation](
                store,
                connection,
                record,
            )

    assert len(calls) == 2

    assert connection.in_transaction

    assert _ownership_inventory(connection) == before

    # A helper-level failure must remain atomic even if
    # the caller subsequently commits its transaction.
    connection.commit()

    assert _ownership_inventory(connection) == before

    reopened = _ownership_store(connection)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == record

    assert len(reopened.get_remediation_history(
        record.remediation_id
    )) == 1

    assert reopened.get_operation_restrictions(
        "target"
    ) == {"target"}

    _assert_database_integrity(connection)

    # Confirm that an ordinary retry succeeds after
    # removal of the controlled fault.
    connection.execute("BEGIN IMMEDIATE")

    updated = helpers[operation](
        store,
        connection,
        record,
    )

    connection.commit()

    expected = {
        "progression": RemediationState.QUARANTINED,
        "reconciliation":
            RemediationState.REQUIRES_RECONCILIATION,
        "failure": RemediationState.FAILED,
    }

    assert updated.state is expected[operation]

    assert len(store.get_remediation_history(
        record.remediation_id
    )) == 2

    _assert_database_integrity(connection)


def test_reconciliation_failure_reason_consistency(database):
    import sqlite3

    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    connection.execute("BEGIN IMMEDIATE")

    uncertain = _persist_uncertainty(
        store,
        connection,
        record,
    )

    connection.commit()

    history = store.get_remediation_history(
        record.remediation_id
    )

    assert history[-1]["reason"] == uncertain.failure_reason

    before = _ownership_inventory(connection)

    # Deliberately create inconsistent metadata in an
    # isolated test database, never in the runtime DB.
    try:
        connection.execute(
            """
            UPDATE remediation_journal
            SET failure_reason = ?
            WHERE remediation_id = ?
            """,
            (
                "Inconsistent replacement failure reason",
                record.remediation_id,
            ),
        )

    except sqlite3.IntegrityError:
        # Schema-level prevention also satisfies the
        # consistency requirement.
        assert _ownership_inventory(connection) == before
        assert store.get_remediation_record(
            record.remediation_id
        ) == uncertain

        return

    try:
        with pytest.raises(RuntimeError):
            store.get_remediation_record(
                record.remediation_id
            )

        with pytest.raises(RuntimeError):
            store.get_remediation_history(
                record.remediation_id
            )

    finally:
        connection.execute(
            """
            UPDATE remediation_journal
            SET failure_reason = ?
            WHERE remediation_id = ?
            """,
            (
                uncertain.failure_reason,
                record.remediation_id,
            ),
        )

    assert _ownership_inventory(connection) == before

    assert store.get_operation_restrictions(
        "target"
    ) == {"target"}

    _assert_database_integrity(connection)


# ============================================================
# STEP 5E: TERMINAL FAILURE REASON CONSISTENCY
# ============================================================

def test_terminal_failure_reason_consistency(database):
    import sqlite3

    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    connection.execute("BEGIN IMMEDIATE")

    failed = _persist_failure(
        store,
        connection,
        record,
    )

    connection.commit()

    assert failed.state is RemediationState.FAILED

    history = store.get_remediation_history(
        record.remediation_id
    )

    assert history[-1]["reason"] == failed.failure_reason

    assert store.get_operation_restrictions(
        "target"
    ) == set()

    before = _ownership_inventory(connection)

    try:
        connection.execute(
            """
            UPDATE remediation_journal
            SET failure_reason = ?
            WHERE remediation_id = ?
            """,
            (
                "Inconsistent terminal failure reason",
                record.remediation_id,
            ),
        )

    except sqlite3.IntegrityError:
        assert _ownership_inventory(connection) == before

        assert store.get_remediation_record(
            record.remediation_id
        ) == failed

        return

    try:
        corrupted = _ownership_inventory(connection)

        with pytest.raises(
            RuntimeError,
            match="Invalid durable remediation journal or history",
        ):
            store.get_remediation_record(
                record.remediation_id
            )

        with pytest.raises(
            RuntimeError,
            match="Invalid durable remediation journal or history",
        ):
            store.get_remediation_history(
                record.remediation_id
            )

        assert _ownership_inventory(connection) == corrupted

    finally:
        connection.execute(
            """
            UPDATE remediation_journal
            SET failure_reason = ?
            WHERE remediation_id = ?
            """,
            (
                failed.failure_reason,
                record.remediation_id,
            ),
        )

    assert _ownership_inventory(connection) == before

    reopened = _ownership_store(connection)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == failed

    assert reopened.get_remediation_history(
        record.remediation_id
    ) == history

    assert reopened.get_operation_restrictions(
        "target"
    ) == set()

    _assert_database_integrity(connection)


# ============================================================
# STEP 6B: TRANSACTIONAL VERIFICATION EVIDENCE PERSISTENCE
# ============================================================

def _prepare_evidence_persistence_fixture(database, progression=4):
    connection, store = _prepare_retrieval_fixture(database)

    record = store.get_remediation_record("retrieval-test")

    record = _advance_reconciliation_fixture(
        connection, store, record, progression
    )

    return connection, store, record


def _verification_evidence_fixture(record, **changes):
    from datetime import datetime, timedelta, timezone
    from backend.app.models.acrr_models import (
        TrustVerificationResult,
        VerificationType,
        VerificationOutcome,
    )

    timestamp = datetime.now(timezone.utc)

    values = {
        "verification_id": "verification-1",
        "verification_run_id": "verification-run-1",
        "remediation_id": record.remediation_id,
        "component_id": record.component_id,
        "active_component_id": record.active_component_id,
        "component_generation": record.component_generation,
        "active_component_generation":
            record.active_component_generation,
        "strategy_generation": record.strategy_generation,
        "verification_type":
            VerificationType.CONFIGURATION_INTEGRITY,
        "verifier_id": "controlled-test-verifier",
        "result": VerificationOutcome.PASSED,
        "configuration_digest": "c" * 64,
        "evidence_digest": "d" * 64,
        "attestation_key_id": "controlled-test-key",
        "attestation": "synthetic-test-attestation",
        "policy_version": record.policy_version,
        "verified_at": timestamp,
        "expires_at": timestamp + timedelta(minutes=10),
        "details": "Synthetic verification evidence fixture",
    }

    values.update(changes)

    return TrustVerificationResult(**values)


def _persist_evidence(
    store,
    connection,
    record,
    evidence,
    **changes,
):
    arguments = {
        "expected_record": record,
        "expected_sequence": 5,
        "evidence": evidence,
        "context": _lifecycle_context(record),
        "expected_verification_run_id": "verification-run-1",
        "expected_configuration_digest": "c" * 64,
    }

    arguments.update(changes)

    return store._persist_verification_evidence(
        connection, **arguments
    )


def _evidence_persistence_inventory(connection):
    inventory = _ownership_inventory(connection)

    for table in (
        "remediation_verification_evidence",
        "remediation_approvals",
    ):
        inventory[table] = sorted(
            (
                tuple(row)
                for row in connection.execute(
                    f"SELECT * FROM {table}"
                )
            ),
            key=repr,
        )

    return inventory


@pytest.mark.parametrize(
    "category",
    [
        "CONFIGURATION_INTEGRITY",
        "SOFTWARE_INTEGRITY",
        "CREDENTIAL_SECURITY",
        "ISOLATION_VERIFICATION",
        "FUNCTIONAL_HEALTH",
        "SECURITY_ASSESSMENT",
    ],
)
@pytest.mark.parametrize(
    "outcome",
    ["PASSED", "FAILED", "INCONCLUSIVE"],
)
def test_evidence_persistence_categories_and_outcomes(
    database, category, outcome
):
    from backend.app.models.acrr_models import (
        VerificationType,
        VerificationOutcome,
    )

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(
        record,
        verification_type=VerificationType(category),
        result=VerificationOutcome(outcome),
    )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    assert _persist_evidence(
        store, connection, record, evidence
    ) == evidence

    assert connection.in_transaction

    with closing(store._connect()) as reader:
        assert reader.execute(
            "SELECT COUNT(*) FROM "
            "remediation_verification_evidence"
        ).fetchone()[0] == 0

    connection.commit()

    after = _evidence_persistence_inventory(connection)

    for table in before:
        if table != "remediation_verification_evidence":
            assert after[table] == before[table]

    assert len(after["remediation_verification_evidence"]) == 1

    with closing(store._connect()) as reader:
        row = reader.execute(
            "SELECT * FROM remediation_verification_evidence "
            "WHERE verification_id = ?",
            (evidence.verification_id,),
        ).fetchone()

        assert row["verification_type"] == category
        assert row["result"] == outcome
        assert row["evidence_digest"] == evidence.evidence_digest
        assert row["configuration_digest"] == evidence.configuration_digest
        assert row["attestation"] == evidence.attestation

    assert store.get_remediation_record(
        record.remediation_id
    ) == record

    assert store.get_operation_restrictions(
        "target"
    ) == {"target"}

    _assert_database_integrity(connection)


@pytest.mark.parametrize("progression", range(4))
def test_evidence_persistence_requires_verifying(
    database, progression
):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(
            database, progression
        )
    )

    evidence = _verification_evidence_fixture(record)

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        PermissionError, match="VERIFYING state"
    ):
        _persist_evidence(
            store,
            connection,
            record,
            evidence,
            expected_sequence=progression + 1,
        )

    assert connection.in_transaction

    assert _evidence_persistence_inventory(connection) == before

    connection.commit()

    assert _evidence_persistence_inventory(connection) == before


@pytest.mark.parametrize("mode", [
    "no-transaction",
    "foreign-keys-disabled",
    "stale-record",
    "stale-sequence",
    "missing-claim",
    "wrong-run",
    "wrong-configuration",
    "wrong-policy",
    "wrong-component",
    "wrong-active-component",
    "wrong-target-generation",
    "wrong-active-generation",
    "wrong-strategy-generation",
    "invalid-identifier",
    "invalid-details",
])
def test_evidence_persistence_rejects_invalid_prerequisites(
    database, mode
):
    from dataclasses import replace

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(record)

    changes = {}

    if mode == "foreign-keys-disabled":
        connection.execute("PRAGMA foreign_keys = OFF")

    elif mode == "stale-record":
        changes["expected_record"] = replace(
            record, reason="Different remediation snapshot"
        )

    elif mode == "stale-sequence":
        changes["expected_sequence"] = 4

    elif mode == "missing-claim":
        connection.execute(
            "DELETE FROM component_operation_claims "
            "WHERE component_id = 'target'"
        )

    elif mode == "wrong-run":
        changes["expected_verification_run_id"] = "wrong-run"

    elif mode == "wrong-configuration":
        changes["expected_configuration_digest"] = "e" * 64

    elif mode == "wrong-policy":
        evidence = replace(
            evidence, policy_version="wrong-policy"
        )

    elif mode == "wrong-component":
        evidence = replace(
            evidence, component_id="wrong-target"
        )

    elif mode == "wrong-active-component":
        evidence = replace(
            evidence, active_component_id="wrong-partner"
        )

    elif mode == "wrong-target-generation":
        evidence = replace(
            evidence,
            component_generation=record.component_generation + 1,
        )

    elif mode == "wrong-active-generation":
        evidence = replace(
            evidence,
            active_component_generation=(
                record.active_component_generation + 1
            ),
        )

    elif mode == "wrong-strategy-generation":
        evidence = replace(
            evidence,
            strategy_generation=record.strategy_generation + 1,
        )

    elif mode == "invalid-identifier":
        evidence = replace(
            evidence, verifier_id="invalid" + chr(0) + "identity"
        )

    elif mode == "invalid-details":
        evidence = replace(
            evidence, details="invalid" + chr(0) + "details"
        )

    before = _evidence_persistence_inventory(connection)

    if mode != "no-transaction":
        connection.execute("BEGIN IMMEDIATE")

    if mode in ("no-transaction", "foreign-keys-disabled"):
        exception = RuntimeError

    elif mode in (
        "stale-record", "stale-sequence", "missing-claim"
    ):
        exception = PermissionError

    else:
        exception = ValueError

    with pytest.raises(exception):
        _persist_evidence(
            store,
            connection,
            record,
            evidence,
            **changes,
        )

    assert _evidence_persistence_inventory(connection) == before

    if mode != "no-transaction":
        assert connection.in_transaction
        connection.rollback()

    if mode == "foreign-keys-disabled":
        connection.execute("PRAGMA foreign_keys = ON")

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "expired",
    "future",
    "before-verifying",
])
def test_evidence_persistence_rejects_invalid_time_window(
    database, mode
):
    from datetime import datetime, timedelta, timezone

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    timestamp = datetime.now(timezone.utc)

    if mode == "expired":
        verified_at = record.updated_at - timedelta(seconds=2)
        expires_at = timestamp - timedelta(seconds=1)

    elif mode == "future":
        verified_at = timestamp + timedelta(minutes=1)
        expires_at = timestamp + timedelta(minutes=10)

    else:
        verified_at = record.updated_at - timedelta(seconds=1)
        expires_at = timestamp + timedelta(minutes=10)

    evidence = _verification_evidence_fixture(
        record,
        verified_at=verified_at,
        expires_at=expires_at,
    )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        PermissionError, match="permitted time window"
    ):
        _persist_evidence(
            store, connection, record, evidence
        )

    assert connection.in_transaction

    assert _evidence_persistence_inventory(connection) == before

    connection.commit()

    assert _evidence_persistence_inventory(connection) == before


@pytest.mark.parametrize(
    "mode",
    ["exact-replay", "conflicting-id", "conflicting-category"],
)
def test_evidence_persistence_rejects_duplicates(database, mode):
    from dataclasses import replace

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(record)

    connection.execute("BEGIN IMMEDIATE")

    _persist_evidence(
        store, connection, record, evidence
    )

    connection.commit()

    if mode == "exact-replay":
        duplicate = evidence

    elif mode == "conflicting-id":
        duplicate = replace(
            evidence, evidence_digest="e" * 64
        )

    else:
        duplicate = replace(
            evidence, verification_id="verification-2"
        )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        PermissionError, match="already exists"
    ):
        _persist_evidence(
            store, connection, record, duplicate
        )

    assert connection.in_transaction

    assert _evidence_persistence_inventory(connection) == before

    connection.commit()

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)


def test_evidence_persistence_caller_rollback(database):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(record)

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    _persist_evidence(
        store, connection, record, evidence
    )

    assert connection.in_transaction

    connection.rollback()

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)


@pytest.mark.parametrize(
    "failure", ["insert-ignore", "insert-abort"]
)
def test_evidence_persistence_savepoint_atomicity(database, failure):
    import sqlite3

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(record)

    action = (
        "RAISE(IGNORE)"
        if failure == "insert-ignore"
        else "RAISE(ABORT, 'controlled evidence insertion failure')"
    )

    connection.execute(
        f"""
        CREATE TEMP TRIGGER verification_evidence_failure
        BEFORE INSERT ON remediation_verification_evidence
        BEGIN
            SELECT {action};
        END
        """
    )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    exception = (
        RuntimeError
        if failure == "insert-ignore"
        else sqlite3.IntegrityError
    )

    with pytest.raises(exception):
        _persist_evidence(
            store, connection, record, evidence
        )

    assert connection.in_transaction

    assert _evidence_persistence_inventory(connection) == before

    connection.commit()

    assert _evidence_persistence_inventory(connection) == before

    connection.execute(
        "DROP TRIGGER verification_evidence_failure"
    )

    connection.execute("BEGIN IMMEDIATE")

    assert _persist_evidence(
        store, connection, record, evidence
    ) == evidence

    connection.commit()

    _assert_database_integrity(connection)


# ============================================================
# STEP 6C: DURABLE VERIFICATION EVIDENCE RETRIEVAL
# ============================================================

def _commit_retrieval_evidence(
    connection, store, record, evidence, **changes
):
    connection.execute("BEGIN IMMEDIATE")

    try:
        result = _persist_evidence(
            store,
            connection,
            record,
            evidence,
            **changes,
        )

        connection.commit()

        return result

    except BaseException:
        connection.rollback()
        raise


def _insert_historical_evidence_fixture(
    connection, evidence, **changes
):
    """Test-only raw fixture; not an operational evidence interface."""
    from dataclasses import asdict

    values = asdict(evidence)

    values["verification_type"] = evidence.verification_type.value
    values["result"] = evidence.result.value
    values["verified_at"] = evidence.verified_at.isoformat()
    values["expires_at"] = evidence.expires_at.isoformat()

    values.update(changes)

    columns = ", ".join(values)
    placeholders = ", ".join("?" for _ in values)

    connection.execute(
        "INSERT INTO remediation_verification_evidence "
        f"({columns}) VALUES ({placeholders})",
        tuple(values.values()),
    )


@pytest.mark.parametrize(
    "outcome",
    ["PASSED", "FAILED", "INCONCLUSIVE"],
)
def test_validated_evidence_retrieval(database, outcome):
    from dataclasses import FrozenInstanceError
    from backend.app.models.acrr_models import VerificationOutcome

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(
        record,
        result=VerificationOutcome(outcome),
    )

    assert _commit_retrieval_evidence(
        connection, store, record, evidence
    ) == evidence

    before = _evidence_persistence_inventory(connection)

    results = store.get_verification_evidence(
        record.remediation_id
    )

    assert type(results) is tuple
    assert results == (evidence,)

    assert store.get_verification_evidence(
        record.remediation_id,
        verification_run_id=evidence.verification_run_id,
    ) == (evidence,)

    with pytest.raises(FrozenInstanceError):
        results[0].details = "Unauthorized modification"

    reopened = _ownership_store(connection)

    assert reopened.get_verification_evidence(
        record.remediation_id
    ) == (evidence,)

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)


def test_empty_evidence_retrieval(database):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    before = _evidence_persistence_inventory(connection)

    assert store.get_verification_evidence(
        record.remediation_id
    ) == ()

    assert store.get_verification_evidence(
        "nonexistent-remediation"
    ) == ()

    assert store.get_verification_evidence(
        record.remediation_id,
        verification_run_id="nonexistent-run",
    ) == ()

    assert _evidence_persistence_inventory(connection) == before


def test_evidence_retrieval_run_filter_and_order(database):
    from backend.app.models.acrr_models import VerificationType

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    first = _verification_evidence_fixture(
        record,
        verification_id="verification-z",
        verification_type=VerificationType.SOFTWARE_INTEGRITY,
    )

    second = _verification_evidence_fixture(
        record,
        verification_id="verification-a",
        verification_type=VerificationType.CONFIGURATION_INTEGRITY,
    )

    third = _verification_evidence_fixture(
        record,
        verification_id="verification-run-two",
        verification_run_id="verification-run-2",
        verification_type=VerificationType.SECURITY_ASSESSMENT,
    )

    for evidence in (first, second, third):
        _commit_retrieval_evidence(
            connection,
            store,
            record,
            evidence,
            expected_verification_run_id=(
                evidence.verification_run_id
            ),
        )

    before = _evidence_persistence_inventory(connection)

    assert store.get_verification_evidence(
        record.remediation_id
    ) == (second, first, third)

    assert store.get_verification_evidence(
        record.remediation_id,
        verification_run_id="verification-run-1",
    ) == (second, first)

    assert store.get_verification_evidence(
        record.remediation_id,
        verification_run_id="verification-run-2",
    ) == (third,)

    assert store.get_verification_evidence(
        record.remediation_id,
        verification_run_id="unknown-run",
    ) == ()

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)


def test_historical_evidence_after_terminal_failure(database):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(record)

    _commit_retrieval_evidence(
        connection, store, record, evidence
    )

    connection.execute("BEGIN IMMEDIATE")

    failed = _persist_failure(
        store,
        connection,
        record,
        sequence=5,
    )

    connection.commit()

    assert failed.state is RemediationState.FAILED

    before = _evidence_persistence_inventory(connection)

    reopened = _ownership_store(connection)

    assert reopened.get_verification_evidence(
        record.remediation_id
    ) == (evidence,)

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == failed

    assert reopened.get_operation_restrictions("target") == set()

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)


def test_expired_historical_evidence_retrieval(database):
    from datetime import datetime, timedelta, timezone

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(
        record,
        verified_at=record.updated_at,
        expires_at=record.updated_at + timedelta(microseconds=1),
    )

    assert evidence.expires_at <= datetime.now(timezone.utc)

    # Deliberately seed historical evidence in the isolated fixture.
    # This does not use or weaken the current submission contract.
    connection.execute("BEGIN IMMEDIATE")

    _insert_historical_evidence_fixture(
        connection, evidence
    )

    connection.commit()

    before = _evidence_persistence_inventory(connection)

    assert store.get_verification_evidence(
        record.remediation_id
    ) == (evidence,)

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "wrong-target-generation",
    "wrong-active-generation",
    "wrong-strategy-generation",
    "wrong-policy",
    "invalid-timestamp",
    "invalid-verifier-identity",
])
def test_retrieval_rejects_inconsistent_durable_evidence(
    database, mode
):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(record)

    changes = {
        "wrong-target-generation": {
            "component_generation":
                record.component_generation + 1,
        },
        "wrong-active-generation": {
            "active_component_generation":
                record.active_component_generation + 1,
        },
        "wrong-strategy-generation": {
            "strategy_generation":
                record.strategy_generation + 1,
        },
        "wrong-policy": {
            "policy_version": "inconsistent-policy",
        },
        "invalid-timestamp": {
            "verified_at": "not-a-utc-timestamp",
        },
        "invalid-verifier-identity": {
            "verifier_id": "invalid" + chr(0) + "identity",
        },
    }[mode]

    connection.execute("BEGIN IMMEDIATE")

    _insert_historical_evidence_fixture(
        connection,
        evidence,
        **changes,
    )

    connection.commit()

    before = _evidence_persistence_inventory(connection)

    for run_id in (
        None,
        evidence.verification_run_id,
        "unrelated-run",
    ):
        with pytest.raises(
            RuntimeError,
            match="Invalid durable verification evidence",
        ):
            store.get_verification_evidence(
                record.remediation_id,
                verification_run_id=run_id,
            )

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "empty-remediation",
    "noncanonical-remediation",
    "invalid-run-type",
    "embedded-nul-run",
])
def test_invalid_evidence_retrieval_identity(database, mode):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    remediation_id = record.remediation_id
    run_id = None

    if mode == "empty-remediation":
        remediation_id = ""

    elif mode == "noncanonical-remediation":
        remediation_id = " " + remediation_id

    elif mode == "invalid-run-type":
        run_id = 42

    else:
        run_id = "run" + chr(0) + "identity"

    before = _evidence_persistence_inventory(connection)

    with pytest.raises(
        ValueError,
        match="Invalid verification retrieval identity",
    ):
        store.get_verification_evidence(
            remediation_id,
            verification_run_id=run_id,
        )

    assert _evidence_persistence_inventory(connection) == before


# ============================================================
# STEP 6D.2: CURRENT VERIFICATION EVIDENCE VALIDATION
# ============================================================

def _validate_current_evidence(
    store, connection, record, **changes
):
    arguments = {
        "expected_record": record,
        "expected_sequence": 5,
        "context": _lifecycle_context(record),
        "expected_verification_run_id": "verification-run-1",
        "expected_configuration_digest": "c" * 64,
    }

    arguments.update(changes)

    return store._validate_current_verification_evidence(
        connection, **arguments
    )


def test_current_evidence_validation_success(database):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(record)

    _commit_retrieval_evidence(
        connection, store, record, evidence
    )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    changes_before = connection.total_changes

    assert _validate_current_evidence(
        store, connection, record
    ) == (evidence,)

    assert connection.in_transaction
    assert connection.total_changes == changes_before
    assert _evidence_persistence_inventory(connection) == before

    connection.commit()

    assert _evidence_persistence_inventory(connection) == before

    assert store.get_remediation_record(
        record.remediation_id
    ) == record

    assert store.get_operation_restrictions("target") == {
        "target",
    }

    _assert_database_integrity(connection)


@pytest.mark.parametrize("progression", range(4))
def test_current_evidence_requires_verifying(database, progression):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(
            database, progression
        )
    )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        PermissionError, match="VERIFYING state"
    ):
        _validate_current_evidence(
            store,
            connection,
            record,
            expected_sequence=progression + 1,
        )

    assert connection.in_transaction
    assert _evidence_persistence_inventory(connection) == before

    connection.rollback()


@pytest.mark.parametrize("mode", [
    "no-transaction",
    "foreign-keys-disabled",
    "stale-record",
    "stale-sequence",
    "invalid-sequence",
    "invalid-context",
    "missing-claim",
    "wrong-policy",
    "wrong-run",
    "wrong-configuration",
    "invalid-run",
    "invalid-configuration",
    "missing-evidence",
])
def test_current_evidence_rejects_invalid_prerequisites(
    database, mode
):
    from dataclasses import replace

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    if mode != "missing-evidence":
        evidence = _verification_evidence_fixture(record)

        _commit_retrieval_evidence(
            connection, store, record, evidence
        )

    changes = {}

    if mode == "foreign-keys-disabled":
        connection.execute("PRAGMA foreign_keys = OFF")

    elif mode == "stale-record":
        changes["expected_record"] = replace(
            record, reason="Stale verification snapshot"
        )

    elif mode == "stale-sequence":
        changes["expected_sequence"] = 4

    elif mode == "invalid-sequence":
        changes["expected_sequence"] = True

    elif mode == "invalid-context":
        changes["context"] = None

    elif mode == "missing-claim":
        connection.execute(
            "DELETE FROM component_operation_claims "
            "WHERE component_id = 'target'"
        )

    elif mode == "wrong-policy":
        changes["context"] = replace(
            _lifecycle_context(record),
            policy_version="wrong-policy",
        )

    elif mode == "wrong-run":
        changes["expected_verification_run_id"] = "wrong-run"

    elif mode == "wrong-configuration":
        changes["expected_configuration_digest"] = "e" * 64

    elif mode == "invalid-run":
        changes["expected_verification_run_id"] = "invalid" + chr(0)

    elif mode == "invalid-configuration":
        changes["expected_configuration_digest"] = "invalid-digest"

    before = _evidence_persistence_inventory(connection)

    if mode != "no-transaction":
        connection.execute("BEGIN IMMEDIATE")

    if mode in (
        "no-transaction",
        "foreign-keys-disabled",
    ):
        exception = RuntimeError

    elif mode in (
        "stale-record",
        "stale-sequence",
        "missing-claim",
        "wrong-run",
        "missing-evidence",
    ):
        exception = PermissionError

    else:
        exception = ValueError

    changes_before = connection.total_changes

    with pytest.raises(exception):
        _validate_current_evidence(
            store, connection, record, **changes
        )

    assert connection.total_changes == changes_before

    assert _evidence_persistence_inventory(connection) == before

    if mode != "no-transaction":
        assert connection.in_transaction
        connection.rollback()

    if mode == "foreign-keys-disabled":
        connection.execute("PRAGMA foreign_keys = ON")

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "target-generation",
    "active-generation",
    "strategy-generation",
    "strategy-identity",
    "strategy-configuration",
    "target-status",
    "active-status",
    "active-configuration",
])
def test_current_evidence_rejects_durable_baseline_drift(
    database, mode
):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(record)

    _commit_retrieval_evidence(
        connection, store, record, evidence
    )

    if mode == "target-generation":
        connection.execute(
            "UPDATE security_components "
            "SET component_generation = component_generation + 1 "
            "WHERE component_id = 'target'"
        )

    elif mode == "active-generation":
        connection.execute(
            "UPDATE security_components "
            "SET component_generation = component_generation + 1 "
            "WHERE component_id = 'active'"
        )

    elif mode == "strategy-generation":
        connection.execute(
            "UPDATE defensive_strategy_revisions "
            "SET strategy_generation = strategy_generation + 1"
        )

    elif mode == "strategy-identity":
        connection.execute(
            "UPDATE defensive_strategy_revisions "
            "SET active_strategy_id = 'changed-strategy', "
            "strategy_generation = strategy_generation + 1"
        )

    elif mode == "strategy-configuration":
        connection.execute(
            "UPDATE defensive_strategy_revisions "
            "SET configuration_digest = ?, "
            "strategy_generation = strategy_generation + 1",
            ("b" * 64,),
        )

    elif mode == "target-status":
        connection.execute(
            "UPDATE security_components "
            "SET status = 'compromised' "
            "WHERE component_id = 'target'"
        )

    elif mode == "active-status":
        connection.execute(
            "UPDATE security_components "
            "SET status = 'degraded' "
            "WHERE component_id = 'active'"
        )

    else:
        connection.execute(
            "UPDATE security_components "
            "SET config_verified = 0 "
            "WHERE component_id = 'active'"
        )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        PermissionError, match="baseline mismatch"
    ):
        _validate_current_evidence(
            store, connection, record
        )

    assert connection.in_transaction
    assert _evidence_persistence_inventory(connection) == before

    connection.commit()

    # Historical retrieval remains available after current drift.
    assert store.get_verification_evidence(
        record.remediation_id
    ) == (evidence,)

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "expired",
    "future",
    "before-current-interval",
])
def test_current_evidence_rejects_invalid_time_window(
    database, mode
):
    from datetime import datetime, timedelta, timezone

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    timestamp = datetime.now(timezone.utc)

    if mode == "expired":
        verified_at = record.updated_at
        expires_at = record.updated_at + timedelta(microseconds=1)

    elif mode == "future":
        verified_at = timestamp + timedelta(minutes=1)
        expires_at = timestamp + timedelta(minutes=10)

    else:
        verified_at = record.created_at
        expires_at = timestamp + timedelta(minutes=10)

        assert verified_at < record.updated_at

    evidence = _verification_evidence_fixture(
        record,
        verified_at=verified_at,
        expires_at=expires_at,
    )

    # Raw insertion is confined to the isolated regression fixture.
    connection.execute("BEGIN IMMEDIATE")

    _insert_historical_evidence_fixture(
        connection, evidence
    )

    connection.commit()

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        PermissionError,
        match="current verification interval",
    ):
        _validate_current_evidence(
            store, connection, record
        )

    assert connection.in_transaction
    assert _evidence_persistence_inventory(connection) == before

    connection.rollback()

    assert store.get_verification_evidence(
        record.remediation_id
    ) == (evidence,)

    _assert_database_integrity(connection)


@pytest.mark.parametrize("outcome", ["FAILED", "INCONCLUSIVE"])
def test_current_evidence_rejects_unsuccessful_outcomes(
    database, outcome
):
    from backend.app.models.acrr_models import VerificationOutcome

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(
        record, result=VerificationOutcome(outcome)
    )

    _commit_retrieval_evidence(
        connection, store, record, evidence
    )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        PermissionError, match="not successful"
    ):
        _validate_current_evidence(
            store, connection, record
        )

    assert connection.in_transaction
    assert _evidence_persistence_inventory(connection) == before

    connection.commit()

    assert store.get_verification_evidence(
        record.remediation_id
    ) == (evidence,)

    _assert_database_integrity(connection)


@pytest.mark.parametrize("outcome", ["reconciliation", "failure"])
def test_current_evidence_rejects_closed_verification_interval(
    database, outcome
):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(record)

    _commit_retrieval_evidence(
        connection, store, record, evidence
    )

    connection.execute("BEGIN IMMEDIATE")

    if outcome == "reconciliation":
        updated = _persist_uncertainty(
            store, connection, record, sequence=5
        )
    else:
        updated = _persist_failure(
            store, connection, record, sequence=5
        )

    connection.commit()

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(
        PermissionError, match="VERIFYING state"
    ):
        _validate_current_evidence(
            store,
            connection,
            updated,
            expected_sequence=6,
        )

    assert connection.in_transaction
    assert _evidence_persistence_inventory(connection) == before

    connection.rollback()

    assert store.get_verification_evidence(
        record.remediation_id
    ) == (evidence,)

    _assert_database_integrity(connection)


def test_current_evidence_does_not_aggregate_unrelated_runs(database):
    from backend.app.models.acrr_models import VerificationType

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    first = _verification_evidence_fixture(record)

    second = _verification_evidence_fixture(
        record,
        verification_id="verification-second-run",
        verification_run_id="verification-run-2",
        verification_type=VerificationType.SOFTWARE_INTEGRITY,
    )

    _commit_retrieval_evidence(
        connection, store, record, first
    )

    _commit_retrieval_evidence(
        connection,
        store,
        record,
        second,
        expected_verification_run_id="verification-run-2",
    )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    assert _validate_current_evidence(
        store, connection, record
    ) == (first,)

    assert _validate_current_evidence(
        store,
        connection,
        record,
        expected_verification_run_id="verification-run-2",
    ) == (second,)

    assert connection.in_transaction
    assert _evidence_persistence_inventory(connection) == before

    connection.commit()

    assert len(store.get_verification_evidence(
        record.remediation_id
    )) == 2

    _assert_database_integrity(connection)


# ============================================================
# STEP 6D.3: COMPLETE VERIFICATION-RUN VALIDATION
# ============================================================

def _validate_complete_run(
    store, connection, record, **changes
):
    arguments = {
        "expected_record": record,
        "expected_sequence": 5,
        "context": _lifecycle_context(record),
        "expected_verification_run_id": "verification-run-1",
        "expected_configuration_digest": "c" * 64,
    }

    arguments.update(changes)

    return store._validate_complete_verification_run(
        connection, **arguments
    )


def _complete_run_evidence_fixture(
    connection,
    store,
    record,
    *,
    missing_category=None,
    split_run=False,
    unsuccessful_outcome=None,
    wrong_configuration=False,
    expired=False,
):
    from datetime import timedelta
    from backend.app.models.acrr_models import (
        VerificationType,
        VerificationOutcome,
    )

    evidence_records = []

    for index, category in enumerate(VerificationType):
        if category.value == missing_category:
            continue

        changes = {
            "verification_id": f"complete-verification-{index}",
            "verification_type": category,
        }

        if split_run and index >= 3:
            changes["verification_run_id"] = "verification-run-2"

        if index == 0:
            if unsuccessful_outcome is not None:
                changes["result"] = VerificationOutcome(
                    unsuccessful_outcome
                )

            if wrong_configuration:
                changes["configuration_digest"] = "e" * 64

            if expired:
                changes["verified_at"] = record.updated_at
                changes["expires_at"] = (
                    record.updated_at + timedelta(microseconds=1)
                )

        evidence = _verification_evidence_fixture(
            record, **changes
        )

        if expired and index == 0:
            # Historical raw insertion is confined to this
            # isolated regression fixture.
            connection.execute("BEGIN IMMEDIATE")

            try:
                _insert_historical_evidence_fixture(
                    connection, evidence
                )
                connection.commit()

            except BaseException:
                connection.rollback()
                raise

        else:
            _commit_retrieval_evidence(
                connection,
                store,
                record,
                evidence,
                expected_verification_run_id=(
                    evidence.verification_run_id
                ),
                expected_configuration_digest=(
                    evidence.configuration_digest
                ),
            )

        evidence_records.append(evidence)

    return tuple(evidence_records)


def _assert_complete_run_rejected_without_mutation(
    connection,
    store,
    record,
    *,
    exception,
    match,
    **changes,
):
    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    try:
        total_changes = connection.total_changes

        with pytest.raises(exception, match=match):
            _validate_complete_run(
                store, connection, record, **changes
            )

        assert connection.in_transaction
        assert connection.total_changes == total_changes

        assert (
            _evidence_persistence_inventory(connection)
            == before
        )

        connection.commit()

    except BaseException:
        connection.rollback()
        raise

    assert _evidence_persistence_inventory(connection) == before

    assert store.get_remediation_record(
        record.remediation_id
    ) == record

    assert store.get_operation_restrictions("target") == {
        "target",
    }

    _assert_database_integrity(connection)


def test_complete_verification_run_success(database):
    from backend.app.models.acrr_models import (
        VerificationType,
        VerificationOutcome,
    )

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    expected = _complete_run_evidence_fixture(
        connection, store, record
    )

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    total_changes = connection.total_changes

    evidence = _validate_complete_run(
        store, connection, record
    )

    assert type(evidence) is tuple
    assert len(evidence) == 6

    assert {
        item.verification_type for item in evidence
    } == set(VerificationType)

    assert {
        item.verification_id for item in evidence
    } == {
        item.verification_id for item in expected
    }

    assert all(
        item.result is VerificationOutcome.PASSED
        for item in evidence
    )

    assert evidence == store._read_validated_verification_evidence(
        connection,
        record.remediation_id,
        verification_run_id="verification-run-1",
    )

    assert connection.in_transaction
    assert connection.total_changes == total_changes

    assert _evidence_persistence_inventory(connection) == before

    connection.commit()

    reopened = _ownership_store(connection)

    assert reopened.get_verification_evidence(
        record.remediation_id
    ) == evidence

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == record

    assert reopened.get_operation_restrictions("target") == {
        "target",
    }

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)


@pytest.mark.parametrize("missing_category", [
    "CONFIGURATION_INTEGRITY",
    "SOFTWARE_INTEGRITY",
    "CREDENTIAL_SECURITY",
    "ISOLATION_VERIFICATION",
    "FUNCTIONAL_HEALTH",
    "SECURITY_ASSESSMENT",
])
def test_complete_run_rejects_missing_category(
    database, missing_category
):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _complete_run_evidence_fixture(
        connection,
        store,
        record,
        missing_category=missing_category,
    )

    assert len(evidence) == 5

    # Existing per-record metadata validation must remain
    # functional independently of the completeness gate.
    connection.execute("BEGIN IMMEDIATE")

    assert len(_validate_current_evidence(
        store, connection, record
    )) == 5

    connection.commit()

    _assert_complete_run_rejected_without_mutation(
        connection,
        store,
        record,
        exception=PermissionError,
        match="incomplete or inconsistent",
    )

    assert len(store.get_verification_evidence(
        record.remediation_id
    )) == 5


def test_complete_run_rejects_cross_run_aggregation(database):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _complete_run_evidence_fixture(
        connection,
        store,
        record,
        split_run=True,
    )

    assert len(evidence) == 6

    assert len(store.get_verification_evidence(
        record.remediation_id,
        verification_run_id="verification-run-1",
    )) == 3

    assert len(store.get_verification_evidence(
        record.remediation_id,
        verification_run_id="verification-run-2",
    )) == 3

    for run_id in (
        "verification-run-1",
        "verification-run-2",
    ):
        _assert_complete_run_rejected_without_mutation(
            connection,
            store,
            record,
            exception=PermissionError,
            match="incomplete or inconsistent",
            expected_verification_run_id=run_id,
        )

    assert len(store.get_verification_evidence(
        record.remediation_id
    )) == 6


@pytest.mark.parametrize(
    "outcome", ["FAILED", "INCONCLUSIVE"]
)
def test_complete_run_rejects_unsuccessful_category(
    database, outcome
):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _complete_run_evidence_fixture(
        connection,
        store,
        record,
        unsuccessful_outcome=outcome,
    )

    assert len(evidence) == 6

    _assert_complete_run_rejected_without_mutation(
        connection,
        store,
        record,
        exception=PermissionError,
        match="not successful",
    )

    assert len(store.get_verification_evidence(
        record.remediation_id
    )) == 6


def test_complete_run_rejects_configuration_mismatch(database):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _complete_run_evidence_fixture(
        connection,
        store,
        record,
        wrong_configuration=True,
    )

    assert len(evidence) == 6

    _assert_complete_run_rejected_without_mutation(
        connection,
        store,
        record,
        exception=ValueError,
        match="configuration_digest mismatch",
    )

    assert len(store.get_verification_evidence(
        record.remediation_id
    )) == 6


def test_complete_run_rejects_expired_category(database):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _complete_run_evidence_fixture(
        connection,
        store,
        record,
        expired=True,
    )

    assert len(evidence) == 6

    _assert_complete_run_rejected_without_mutation(
        connection,
        store,
        record,
        exception=PermissionError,
        match="current verification interval",
    )

    assert len(store.get_verification_evidence(
        record.remediation_id
    )) == 6


# ============================================================
# STEP 6E: PERMANENT SECURITY AND TRANSACTION REGRESSION
# ============================================================

@pytest.mark.parametrize("mode", [
    "exact-duplicate",
    "category-conflict",
    "independent-category",
])
def test_evidence_concurrent_submission_security(database, mode):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from backend.app.models.acrr_models import VerificationType

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    first = _verification_evidence_fixture(record)

    if mode == "exact-duplicate":
        second = first

    elif mode == "category-conflict":
        second = _verification_evidence_fixture(
            record,
            verification_id="conflicting-verification",
            evidence_digest="e" * 64,
        )

    else:
        second = _verification_evidence_fixture(
            record,
            verification_id="independent-verification",
            verification_type=VerificationType.SOFTWARE_INTEGRITY,
        )

    before = _evidence_persistence_inventory(connection)

    barrier = Barrier(2)

    def submit(evidence):
        worker_connection = store._connect()

        try:
            barrier.wait(timeout=10)

            worker_connection.execute("BEGIN IMMEDIATE")

            try:
                persisted = _persist_evidence(
                    store,
                    worker_connection,
                    record,
                    evidence,
                )

                worker_connection.commit()

                return "committed", persisted

            except PermissionError as exc:
                worker_connection.rollback()

                assert "already exists" in str(exc)

                return "rejected", evidence

        finally:
            worker_connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(submit, first),
            executor.submit(submit, second),
        ]

        results = [
            future.result(timeout=30)
            for future in futures
        ]

    committed = [
        evidence for status, evidence in results
        if status == "committed"
    ]

    rejected = [
        evidence for status, evidence in results
        if status == "rejected"
    ]

    if mode == "independent-category":
        assert len(committed) == 2
        assert len(rejected) == 0

    else:
        assert len(committed) == 1
        assert len(rejected) == 1

    durable = store.get_verification_evidence(
        record.remediation_id
    )

    assert len(durable) == len(committed)

    assert {
        evidence.verification_id for evidence in durable
    } == {
        evidence.verification_id for evidence in committed
    }

    assert all(
        evidence in durable
        for evidence in committed
    )

    after = _evidence_persistence_inventory(connection)

    assert len(
        after["remediation_verification_evidence"]
    ) == len(committed)

    for table in before:
        if table != "remediation_verification_evidence":
            assert after[table] == before[table], table

    assert store.get_remediation_record(
        record.remediation_id
    ) == record

    assert store.get_operation_restrictions("target") == {
        "target",
    }

    _assert_database_integrity(connection)


def test_evidence_rollback_and_reader_isolation(database):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _verification_evidence_fixture(record)

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    assert _persist_evidence(
        store,
        connection,
        record,
        evidence,
    ) == evidence

    assert store._read_validated_verification_evidence(
        connection,
        record.remediation_id,
    ) == (evidence,)

    # Independent database connection must not observe
    # the caller's uncommitted evidence.
    assert store.get_verification_evidence(
        record.remediation_id
    ) == ()

    assert connection.in_transaction

    connection.rollback()

    assert store.get_verification_evidence(
        record.remediation_id
    ) == ()

    assert _evidence_persistence_inventory(connection) == before

    # A rolled-back identity must remain available for a
    # subsequent legitimate submission.
    assert _commit_retrieval_evidence(
        connection, store, record, evidence
    ) == evidence

    assert store.get_verification_evidence(
        record.remediation_id
    ) == (evidence,)

    after = _evidence_persistence_inventory(connection)

    for table in before:
        if table != "remediation_verification_evidence":
            assert after[table] == before[table], table

    _assert_database_integrity(connection)


@pytest.mark.parametrize("mode", [
    "lifecycle-closure",
    "generation-drift",
])
def test_evidence_serialized_security_state_change(database, mode):
    import sqlite3
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    existing = _verification_evidence_fixture(record)

    _commit_retrieval_evidence(
        connection, store, record, existing
    )

    from backend.app.models.acrr_models import VerificationType

    pending = _verification_evidence_fixture(
        record,
        verification_id="pending-verification",
        verification_type=VerificationType.SOFTWARE_INTEGRITY,
    )

    attempted = Event()
    released = Event()

    def submit_after_security_change():
        worker = store._connect()

        try:
            worker.execute("PRAGMA busy_timeout = 0")

            # The original connection deliberately owns the
            # write transaction at this point.
            with pytest.raises(sqlite3.OperationalError) as caught:
                worker.execute("BEGIN IMMEDIATE")

            assert (
                caught.value.sqlite_errorcode & 255
            ) == sqlite3.SQLITE_BUSY

            assert not worker.in_transaction

            attempted.set()

            assert released.wait(timeout=15)

            worker.execute("PRAGMA busy_timeout = 10000")

            worker.execute("BEGIN IMMEDIATE")

            try:
                if mode == "lifecycle-closure":
                    expected_message = "Stale remediation record"

                else:
                    expected_message = "baseline mismatch"

                with pytest.raises(
                    PermissionError,
                    match=expected_message,
                ):
                    _persist_evidence(
                        store,
                        worker,
                        record,
                        pending,
                    )

                assert worker.in_transaction

                worker.rollback()

                return "rejected"

            except BaseException:
                worker.rollback()
                raise

        finally:
            worker.close()

    connection.execute("BEGIN IMMEDIATE")

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            submit_after_security_change
        )

        try:
            assert attempted.wait(timeout=10)

            if mode == "lifecycle-closure":
                updated = _persist_failure(
                    store,
                    connection,
                    record,
                    sequence=5,
                )

                assert updated.state is RemediationState.FAILED

            else:
                connection.execute(
                    "UPDATE security_components "
                    "SET component_generation = "
                    "component_generation + 1 "
                    "WHERE component_id = 'target'"
                )

            connection.commit()

        except BaseException:
            connection.rollback()
            raise

        finally:
            released.set()

        assert future.result(timeout=30) == "rejected"

    assert store.get_verification_evidence(
        record.remediation_id
    ) == (existing,)

    assert pending not in store.get_verification_evidence(
        record.remediation_id
    )

    if mode == "lifecycle-closure":
        assert store.get_remediation_record(
            record.remediation_id
        ) == updated

        assert store.get_operation_restrictions(
            "target"
        ) == set()

    else:
        assert store.get_remediation_record(
            record.remediation_id
        ) == record

        assert store.get_operation_restrictions(
            "target"
        ) == {"target"}

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    with pytest.raises(PermissionError):
        _validate_current_evidence(
            store,
            connection,
            record,
        )

    connection.rollback()

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)


@pytest.mark.parametrize("boundary", [
    "current-validation",
    "complete-run-validation",
])
def test_evidence_expiration_during_validation(
    database, monkeypatch, boundary
):
    from datetime import datetime, timedelta, timezone
    import backend.app.core.event_store as event_store_module

    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    evidence = _complete_run_evidence_fixture(
        connection, store, record
    )

    earliest_expiry = min(
        item.expires_at for item in evidence
    )

    valid_time = earliest_expiry - timedelta(
        microseconds=1
    )

    assert all(
        item.verified_at <= valid_time < item.expires_at
        for item in evidence
    )

    if boundary == "current-validation":
        times = [
            valid_time,
            earliest_expiry,
        ]

        expected_message = "expired during current validation"

    else:
        times = [
            valid_time,
            valid_time,
            earliest_expiry,
        ]

        expected_message = "current verification interval"

    calls = []

    class ControlledClock(datetime):
        @classmethod
        def now(cls, tz=None):
            assert tz is timezone.utc

            index = len(calls)

            assert index < len(times)

            value = times[index]
            calls.append(value)

            return value

    before = _evidence_persistence_inventory(connection)

    connection.execute("BEGIN IMMEDIATE")

    total_changes = connection.total_changes

    with monkeypatch.context() as patch:
        patch.setattr(
            event_store_module,
            "datetime",
            ControlledClock,
        )

        with pytest.raises(
            PermissionError,
            match=expected_message,
        ):
            _validate_complete_run(
                store,
                connection,
                record,
            )

    assert calls == times

    assert connection.in_transaction

    assert connection.total_changes == total_changes

    assert _evidence_persistence_inventory(connection) == before

    connection.commit()

    assert _evidence_persistence_inventory(connection) == before

    assert len(store.get_verification_evidence(
        record.remediation_id
    )) == 6

    assert store.get_remediation_record(
        record.remediation_id
    ) == record

    assert store.get_operation_restrictions("target") == {
        "target",
    }

    _assert_database_integrity(connection)


def test_complete_run_reopened_store_security(database):
    connection, store, record = (
        _prepare_evidence_persistence_fixture(database)
    )

    expected = _complete_run_evidence_fixture(
        connection, store, record
    )

    before = _evidence_persistence_inventory(connection)

    reopened = _ownership_store(connection)

    assert reopened is not store

    reopened_connection = reopened._connect()

    try:
        reopened_connection.execute("BEGIN IMMEDIATE")

        total_changes = reopened_connection.total_changes

        evidence = _validate_complete_run(
            reopened,
            reopened_connection,
            record,
        )

        assert len(evidence) == 6

        assert {
            item.verification_id for item in evidence
        } == {
            item.verification_id for item in expected
        }

        assert all(item in evidence for item in expected)

        assert reopened_connection.in_transaction

        assert (
            reopened_connection.total_changes
            == total_changes
        )

        assert (
            _evidence_persistence_inventory(reopened_connection)
            == before
        )

        reopened_connection.commit()

    except BaseException:
        reopened_connection.rollback()
        raise

    finally:
        reopened_connection.close()

    assert reopened.get_remediation_record(
        record.remediation_id
    ) == record

    assert reopened.get_operation_restrictions(
        "target"
    ) == {"target"}

    assert reopened.get_verification_evidence(
        record.remediation_id
    ) == evidence

    assert _evidence_persistence_inventory(connection) == before

    _assert_database_integrity(connection)
