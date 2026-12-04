"""Generation transaction, concurrency and restoration regression.

All databases are isolated pytest temporary fixtures.

Injected failures model selected transaction boundaries.
They do not establish physical crash durability, distributed
operation ownership, or automatic reconciliation.
"""

import json
import sqlite3
import subprocess
import sys

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from hashlib import sha256
from threading import Barrier, Event

import pytest

from backend.app.core.aslfr_engine import ASLFREngine

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.event_store import EventStore


DIGEST_A = sha256(b"strategy-configuration-a").hexdigest()
DIGEST_B = sha256(b"strategy-configuration-b").hexdigest()
DIGEST_C = sha256(b"strategy-configuration-c").hexdigest()

TIMEOUT = 20


@pytest.fixture(params=tuple(Formation))
def formation(request):
    return request.param


@pytest.fixture
def database(tmp_path):
    return tmp_path / "generation-safety.sqlite3"


@pytest.fixture
def store(database):
    return EventStore(database)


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


def establish(store, identity):

    store.initialize_strategy_revision(*identity)

    return advance(
        store, identity, 0, "strategy-a", DIGEST_A
    )


def durable_snapshot(store):

    return {
        "components": store.get_components(),
        "revisions": store.get_strategy_revisions(),
        "recoveries": store.get_recovery_records(),
    }


def assert_reopened(store, database):

    reopened = EventStore(database)

    assert durable_snapshot(reopened) == durable_snapshot(store)

    connection = reopened._connect()

    try:

        rows = connection.execute(
            "PRAGMA quick_check"
        ).fetchall()

        assert [row[0] for row in rows] == ["ok"]

    finally:

        connection.close()


def make_pair(
    manager,
    formation,
    *,
    source_status=ComponentStatus.HEALTHY,
):

    active_id = f"{formation.value}-active"

    standby_id = f"{formation.value}-standby"

    manager.register(
        SecurityComponent(
            component_id=active_id,
            layer_id=1,
            formation=formation,
            function="external_perimeter_defense",
            role=ComponentRole.ACTIVE,
            status=source_status,
            config_verified=True,
            component_generation=0,
        )
    )

    manager.register(
        SecurityComponent(
            component_id=standby_id,
            layer_id=1,
            formation=formation,
            function="external_perimeter_defense",
            role=ComponentRole.STANDBY,
            status=ComponentStatus.HEALTHY,
            standby_for=active_id,
            config_verified=True,
            component_generation=0,
        )
    )

    return active_id, standby_id


def capture_pair(manager, identities):

    return tuple(
        manager.get_component_snapshot(component_id)
        for component_id in identities
    )


def execute_fixture_sql(store, sql):

    connection = store._connect()

    try:

        connection.execute(sql)

        connection.commit()

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


# ==============================================
# 2. STRATEGY TRANSACTION FAILURE INJECTION
# ==============================================

@pytest.mark.parametrize(
    "operation",
    ("initialize", "advance"),
)
@pytest.mark.parametrize(
    "failure_mode",
    (
        "sql-abort",
        "sql-ignore",
        "precommit-exception",
        "lost-commit-acknowledgment",
    ),
)
def test_strategy_transaction_failure_boundaries(
    store,
    database,
    formation,
    operation,
    failure_mode,
    monkeypatch,
):

    identity = (formation.value, 1)

    unrelated_identity = (formation.value, 8)

    unrelated = establish(store, unrelated_identity)

    manager = ComponentManager(event_store=store)

    make_pair(manager, formation)

    if operation == "advance":

        establish(store, identity)

    before = durable_snapshot(store)

    expected_generation = (
        0 if operation == "initialize" else 2
    )

    expected_binding = (
        (None, None)
        if operation == "initialize"
        else ("strategy-b", DIGEST_B)
    )

    def perform_operation():

        if operation == "initialize":

            return store.initialize_strategy_revision(
                *identity
            )

        return advance(
            store, identity, 1, "strategy-b", DIGEST_B
        )

    trigger_installed = False

    if failure_mode in ("sql-abort", "sql-ignore"):

        action = (
            "INSERT"
            if operation == "initialize"
            else "UPDATE"
        )

        failure_sql = (
            "RAISE(ABORT, 'injected strategy write failure')"
            if failure_mode == "sql-abort"
            else "RAISE(IGNORE)"
        )

        # Test-only trigger in the isolated database.

        execute_fixture_sql(
            store,
            f"""
            CREATE TRIGGER test_strategy_failure
            BEFORE {action} ON defensive_strategy_revisions
            BEGIN
                SELECT {failure_sql};
            END
            """,
        )

        trigger_installed = True

    original_connect = store._connect

    connection_calls = []
    commit_calls = []
    rollback_calls = []
    close_calls = []
    staged_snapshots = []

    class ConnectionProxy:

        def __init__(self, connection):

            self.connection = connection

        def __getattr__(self, name):

            return getattr(self.connection, name)

        def commit(self):

            commit_calls.append(True)

            row = self.connection.execute(
                """
                SELECT
                    strategy_generation,
                    active_strategy_id,
                    configuration_digest
                FROM defensive_strategy_revisions
                WHERE formation = ? AND layer_id = ?
                """,
                identity,
            ).fetchone()

            assert row is not None

            staged_snapshots.append(tuple(row))

            if failure_mode == "precommit-exception":

                raise RuntimeError(
                    "injected precommit exception"
                )

            self.connection.commit()

            if failure_mode == "lost-commit-acknowledgment":

                raise RuntimeError(
                    "injected lost commit acknowledgment"
                )

        def rollback(self):

            rollback_calls.append(True)

            return self.connection.rollback()

        def close(self):

            close_calls.append(True)

            return self.connection.close()

    def connect():

        connection_calls.append(True)

        return ConnectionProxy(original_connect())

    try:

        with monkeypatch.context() as fault:

            fault.setattr(store, "_connect", connect)

            if failure_mode == "sql-abort":

                with pytest.raises(
                    sqlite3.IntegrityError,
                    match="injected strategy write failure",
                ):

                    perform_operation()

            elif failure_mode == "sql-ignore":

                with pytest.raises(
                    RuntimeError,
                    match="was not applied",
                ):

                    perform_operation()

            else:

                with pytest.raises(
                    RuntimeError,
                    match="injected",
                ):

                    perform_operation()

    finally:

        if trigger_installed:

            execute_fixture_sql(
                store,
                "DROP TRIGGER test_strategy_failure",
            )

    # No automatic retry is permitted.

    assert connection_calls == [True]

    assert rollback_calls == [True]

    assert close_calls == [True]

    if failure_mode in ("sql-abort", "sql-ignore"):

        assert commit_calls == []
        assert staged_snapshots == []

    else:

        assert commit_calls == [True]

        assert staged_snapshots == [
            (
                expected_generation,
                *expected_binding,
            )
        ]

    if failure_mode == "lost-commit-acknowledgment":

        # The transaction committed before its caller
        # received the injected exception.

        committed = store.get_strategy_revision(
            *identity
        )

        assert committed["strategy_generation"] == (
            expected_generation
        )

        assert (
            committed["active_strategy_id"],
            committed["configuration_digest"],
        ) == expected_binding

        if operation == "initialize":

            # Explicit reconciliation through idempotent
            # initialization, not an automatic retry.

            assert perform_operation() == committed

        else:

            with pytest.raises(
                ValueError,
                match="(?i)generation mismatch",
            ):

                perform_operation()

            assert store.get_strategy_revision(
                *identity
            ) == committed

    else:

        # Confirmed rollback or rejected write.

        assert durable_snapshot(store) == before

        # Explicit follow-up at the original generation.

        recovered = perform_operation()

        assert recovered["strategy_generation"] == (
            expected_generation
        )

        assert (
            recovered["active_strategy_id"],
            recovered["configuration_digest"],
        ) == expected_binding

    assert store.get_strategy_revision(
        *unrelated_identity
    ) == unrelated

    assert store.get_components() == before["components"]

    assert store.get_recovery_records() == before["recoveries"]

    assert_reopened(store, database)


# ==============================================
# 3. CONCURRENT STRATEGY OPERATIONS
# ==============================================

def run_competing(first, second):
    """Release two worker requests through a common barrier."""

    barrier = Barrier(2, timeout=TIMEOUT)

    def worker(operation):

        barrier.wait()

        try:

            return ("success", operation())

        except ValueError as exc:

            return ("rejected", str(exc))

    with ThreadPoolExecutor(max_workers=2) as executor:

        futures = (
            executor.submit(worker, first),
            executor.submit(worker, second),
        )

        return tuple(
            future.result(timeout=TIMEOUT * 2)
            for future in futures
        )


@pytest.mark.parametrize(
    "operation",
    ("initialize", "advance"),
)
@pytest.mark.parametrize(
    "shared_store",
    (
        pytest.param(True, id="shared-store"),
        pytest.param(False, id="independent-stores"),
    ),
)
@pytest.mark.parametrize(
    "same_identity",
    (
        pytest.param(True, id="same-identity"),
        pytest.param(False, id="disjoint-identities"),
    ),
)
def test_concurrent_strategy_generations(
    store,
    database,
    formation,
    operation,
    shared_store,
    same_identity,
):

    first_identity = (formation.value, 1)

    second_identity = (
        first_identity
        if same_identity
        else (formation.value, 2)
    )

    identities = {
        first_identity, second_identity
    }

    if operation == "advance":

        for identity in sorted(identities):

            establish(store, identity)

    second_store = (
        store
        if shared_store
        else EventStore(database)
    )

    before = durable_snapshot(store)

    def request(writer, identity, strategy_id, digest):

        if operation == "initialize":

            return writer.initialize_strategy_revision(
                *identity
            )

        return advance(
            writer,
            identity,
            1,
            strategy_id,
            digest,
        )

    results = run_competing(
        lambda: request(
            store,
            first_identity,
            "strategy-b",
            DIGEST_B,
        ),
        lambda: request(
            second_store,
            second_identity,
            "strategy-c",
            DIGEST_C,
        ),
    )

    if operation == "initialize":

        assert all(
            state == "success"
            for state, _ in results
        )

        for identity in identities:

            revision = store.get_strategy_revision(
                *identity
            )

            assert revision["strategy_generation"] == 0

            assert revision["active_strategy_id"] is None

            assert revision["configuration_digest"] is None

        if same_identity:

            # Both callers receive the exact same
            # initialized revision and timestamp.

            assert results[0][1] == results[1][1]

        for identity, result in zip(
            (first_identity, second_identity),
            results,
        ):

            assert result[1] == store.get_strategy_revision(
                *identity
            )

    elif same_identity:

        states = sorted(
            state for state, _ in results
        )

        assert states == ["rejected", "success"]

        rejected = next(
            value
            for state, value in results
            if state == "rejected"
        )

        assert "generation mismatch" in rejected.lower()

        winner = next(
            value
            for state, value in results
            if state == "success"
        )

        assert winner["strategy_generation"] == 2

        expected_winner_binding = (
            ("strategy-b", DIGEST_B)
            if results[0][0] == "success"
            else ("strategy-c", DIGEST_C)
        )

        assert (
            winner["active_strategy_id"],
            winner["configuration_digest"],
        ) == expected_winner_binding

        assert store.get_strategy_revision(
            *first_identity
        ) == winner

    else:

        for index, identity in enumerate(
            (first_identity, second_identity)
        ):

            state, result = results[index]

            assert state == "success"

            assert result["strategy_generation"] == 2

            assert (
                result["active_strategy_id"],
                result["configuration_digest"],
            ) == (
                ("strategy-b", DIGEST_B)
                if index == 0
                else ("strategy-c", DIGEST_C)
            )

            assert store.get_strategy_revision(
                *identity
            ) == result

    assert len(store.get_strategy_revisions()) == (
        len(identities)
    )

    assert store.get_components() == before["components"]

    assert store.get_recovery_records() == before["recoveries"]

    assert_reopened(store, database)


# ==============================================
# 4. CONCURRENT COMPONENT GENERATION UPDATES
# ==============================================

@pytest.mark.parametrize(
    "shared_store",
    (
        pytest.param(True, id="shared-store"),
        pytest.param(False, id="independent-stores"),
    ),
)
@pytest.mark.parametrize(
    "same_identity",
    (
        pytest.param(True, id="same-component"),
        pytest.param(False, id="disjoint-components"),
    ),
)
def test_concurrent_component_generations(
    store,
    database,
    formation,
    shared_store,
    same_identity,
):

    manager = ComponentManager(event_store=store)

    identities = make_pair(manager, formation)

    active, standby = capture_pair(
        manager, identities
    )

    first = replace(
        active,
        status=ComponentStatus.DEGRADED,
    )

    second = replace(
        active if same_identity else standby,
        status=ComponentStatus.UNAVAILABLE,
    )

    candidates = (first, second)

    originals = tuple(
        asdict(candidate)
        for candidate in candidates
    )

    second_store = (
        store
        if shared_store
        else EventStore(database)
    )

    before = durable_snapshot(store)

    results = run_competing(
        lambda: store.store_component(
            first,
            allow_update=True,
            require_existing=True,
        ),
        lambda: second_store.store_component(
            second,
            allow_update=True,
            require_existing=True,
        ),
    )

    rows = {
        row["component_id"]: row
        for row in store.get_components()
    }

    if same_identity:

        assert sorted(
            state for state, _ in results
        ) == ["rejected", "success"]

        winner_index = (
            0 if results[0][0] == "success" else 1
        )

        loser_index = 1 - winner_index

        winner = candidates[winner_index]

        assert results[winner_index][1] is True

        assert "generation mismatch" in (
            results[loser_index][1].lower()
        )

        assert asdict(
            candidates[loser_index]
        ) == originals[loser_index]

        assert winner.component_generation == 1

        assert rows[active.component_id]["status"] == (
            winner.status.value
        )

        assert rows[active.component_id][
            "component_generation"
        ] == 1

        standby_before = next(
            row
            for row in before["components"]
            if row["component_id"] == standby.component_id
        )

        assert rows[standby.component_id] == standby_before

    else:

        assert results == (
            ("success", True),
            ("success", True),
        )

        for candidate in candidates:

            assert candidate.component_generation == 1

            row = rows[candidate.component_id]

            assert row["status"] == candidate.status.value

            assert row["component_generation"] == 1

            assert row["config_verified"] is True

    # Direct EventStore operations do not automatically
    # synchronize an existing ComponentManager registry.

    assert capture_pair(
        manager, identities
    ) == (active, standby)

    assert store.get_strategy_revisions() == before["revisions"]

    assert store.get_recovery_records() == before["recoveries"]

    assert_reopened(store, database)


# ==============================================
# 5. ACTUAL SQL BATCH ROLLBACK
# ==============================================

def test_late_sql_batch_failure_rolls_back_all_writes(
    store,
    database,
    formation,
):

    manager = ComponentManager(event_store=store)

    identities = make_pair(manager, formation)

    active, standby = capture_pair(
        manager, identities
    )

    first = replace(
        active,
        status=ComponentStatus.DEGRADED,
    )

    second = replace(
        standby,
        status=ComponentStatus.UNAVAILABLE,
    )

    before = durable_snapshot(store)

    candidates_before = (
        asdict(first), asdict(second)
    )

    # The trigger explicitly checks that the first
    # component update was already staged when the
    # second write failed.

    execute_fixture_sql(
        store,
        f"""
        CREATE TRIGGER test_late_batch_failure
        BEFORE UPDATE ON security_components
        WHEN OLD.component_id = '{standby.component_id}'
        BEGIN
            SELECT CASE
                WHEN (
                    SELECT component_generation
                    FROM security_components
                    WHERE component_id = '{active.component_id}'
                ) = 1
                THEN RAISE(ABORT, 'injected late batch failure')
                ELSE RAISE(ABORT, 'first update not staged')
            END;
        END
        """,
    )

    try:

        with pytest.raises(
            sqlite3.IntegrityError,
            match="injected late batch failure",
        ):

            store.store_components(
                [first, second],
                allow_update=True,
            )

    finally:

        execute_fixture_sql(
            store,
            "DROP TRIGGER test_late_batch_failure",
        )

    assert durable_snapshot(store) == before

    assert (
        asdict(first), asdict(second)
    ) == candidates_before

    assert capture_pair(
        manager, identities
    ) == (active, standby)

    assert_reopened(store, database)

    # Explicit retry after confirmed rollback.

    assert store.store_components(
        [first, second],
        allow_update=True,
    ) is True

    assert first.component_generation == 1

    assert second.component_generation == 1

    assert_reopened(store, database)


# ==============================================
# 6. CONCURRENT ASLFR RECOVERY SERIALIZATION
# ==============================================

@pytest.mark.parametrize(
    "durable",
    (
        pytest.param(False, id="memory"),
        pytest.param(True, id="durable"),
    ),
)
@pytest.mark.parametrize(
    "shared_engine",
    (
        pytest.param(True, id="shared-engine"),
        pytest.param(False, id="separate-engines"),
    ),
)
@pytest.mark.parametrize(
    "first_promotes",
    (
        pytest.param(True, id="first-promotes"),
        pytest.param(False, id="first-aborts"),
    ),
)
def test_same_manager_serializes_competing_recoveries(
    database,
    formation,
    durable,
    shared_engine,
    first_promotes,
):

    store = (
        EventStore(database)
        if durable
        else None
    )

    manager = ComponentManager(event_store=store)

    active_id, standby_id = make_pair(
        manager,
        formation,
        source_status=ComponentStatus.UNAVAILABLE,
    )

    first_engine = ASLFREngine(manager)

    second_engine = (
        first_engine
        if shared_engine
        else ASLFREngine(manager)
    )

    entered = Event()
    release = Event()
    second_started = Event()

    first_callbacks = []
    second_callbacks = []

    def first_health(candidate):

        first_callbacks.append(candidate.component_id)

        entered.set()

        assert release.wait(TIMEOUT)

        return first_promotes

    def second_health(candidate):

        second_callbacks.append(candidate.component_id)

        return True

    def second_request():

        second_started.set()

        return second_engine.failover(
            active_id,
            health_check=second_health,
        )

    with ThreadPoolExecutor(max_workers=2) as executor:

        first_future = executor.submit(
            first_engine.failover,
            active_id,
            health_check=first_health,
        )

        try:

            assert entered.wait(TIMEOUT)

            second_future = executor.submit(
                second_request
            )

            assert second_started.wait(TIMEOUT)

        finally:

            release.set()

        if first_promotes:

            result = first_future.result(
                timeout=TIMEOUT
            )

            assert result.component_id == standby_id

            with pytest.raises(
                (RuntimeError, ValueError),
                match="(?i)source component is not active",
            ):

                second_future.result(timeout=TIMEOUT)

            assert second_callbacks == []

        else:

            with pytest.raises(
                RuntimeError,
                match="replacement health check failed",
            ):

                first_future.result(timeout=TIMEOUT)

            result = second_future.result(
                timeout=TIMEOUT
            )

            assert result.component_id == standby_id

            assert second_callbacks == [standby_id]

    assert first_callbacks == [standby_id]

    active = manager.get_component_snapshot(active_id)

    standby = manager.get_component_snapshot(standby_id)

    assert active.role is ComponentRole.STANDBY

    assert active.standby_for == standby_id

    assert active.status is ComponentStatus.UNAVAILABLE

    assert active.component_generation == 1

    assert standby.role is ComponentRole.ACTIVE

    assert standby.standby_for is None

    assert standby.status is ComponentStatus.HEALTHY

    assert standby.config_verified is True

    assert standby.component_generation == 1

    assert manager._recovery_in_progress is False

    manager.assert_recovery_unrestricted(
        active_id, standby_id
    )

    if store is not None:

        states = sorted(
            record["state"]
            for record in store.get_recovery_records()
        )

        assert states == (
            ["COMPLETED"]
            if first_promotes
            else ["ABORTED", "COMPLETED"]
        )

        rows = {
            row["component_id"]: row
            for row in store.get_components()
        }

        assert rows[active_id]["role"] == "standby"

        assert rows[standby_id]["role"] == "active"

        assert rows[active_id]["component_generation"] == 1

        assert rows[standby_id]["component_generation"] == 1

        assert_reopened(store, database)


# ==============================================
# 7. INDEPENDENT-PROCESS DURABLE RESTORATION
# ==============================================

def assert_fresh_process_restoration(store, database):

    child_source = """
import json
import sys
from pathlib import Path

from backend.app.core.event_store import EventStore

store = EventStore(Path(sys.argv[1]))

components = store.get_components()

revisions = store.get_strategy_revisions()

recoveries = store.get_recovery_records()

for formation in ("primary", "secondary"):
    for layer in range(1, 9):
        expected = [
            row for row in revisions
            if row["formation"] == formation
            and row["layer_id"] == layer
        ]
        actual = store.get_strategy_revision(
            formation, layer
        )
        assert actual == (expected[0] if expected else None)

        if actual is not None:
            actual["strategy_generation"] = 999
            assert store.get_strategy_revision(
                formation, layer
            ) == expected[0]

connection = store._connect()

try:
    assert [
        row[0] for row in connection.execute(
            "PRAGMA quick_check"
        ).fetchall()
    ] == ["ok"]
finally:
    connection.close()

print(json.dumps({
    "components": components,
    "revisions": revisions,
    "recoveries": recoveries,
}, sort_keys=True))
"""

    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            child_source,
            str(database),
        ],
        capture_output=True,
        text=True,
        timeout=TIMEOUT * 2,
    )

    assert result.returncode == 0, result.stderr

    expected = json.loads(
        json.dumps(durable_snapshot(store))
    )

    assert json.loads(result.stdout) == expected


def test_mixed_generation_restoration_in_fresh_process(
    store,
    database,
    formation,
):

    manager = ComponentManager(event_store=store)

    active_id, standby_id = make_pair(
        manager,
        formation,
        source_status=ComponentStatus.UNAVAILABLE,
    )

    ASLFREngine(manager).failover(
        active_id,
        health_check=lambda candidate: True,
    )

    for current_formation in (
        "primary",
        "secondary",
    ):

        # Layer 1: absent.

        assert store.get_strategy_revision(
            current_formation, 1
        ) is None

        # Layer 2: initialized and unknown.

        store.initialize_strategy_revision(
            current_formation, 2
        )

        # Layer 3: established.

        establish(
            store, (current_formation, 3)
        )

        # Layer 4: established and invalidated.

        identity = (current_formation, 4)

        establish(store, identity)

        advance(
            store, identity, 1, None, None
        )

        # Layer 5: historical strategy recurrence.

        identity = (current_formation, 5)

        establish(store, identity)

        advance(
            store, identity, 1, "strategy-b", DIGEST_B
        )

        advance(
            store, identity, 2, "strategy-a", DIGEST_A
        )

        # Layer 6: forced unknown revision.

        identity = (current_formation, 6)

        store.initialize_strategy_revision(*identity)

        advance(
            store, identity, 0, None, None,
            force=True,
        )

        # Layer 7: forced established revision.

        identity = (current_formation, 7)

        establish(store, identity)

        advance(
            store, identity, 1, "strategy-a", DIGEST_A,
            force=True,
        )

        # Layer 8: changed configuration digest.

        identity = (current_formation, 8)

        establish(store, identity)

        advance(
            store, identity, 1, "strategy-a", DIGEST_B
        )

    assert len(store.get_strategy_revisions()) == 14

    assert len(store.get_recovery_records()) == 1

    assert store.get_recovery_records()[0]["state"] == (
        "COMPLETED"
    )

    # First independent interpreter.

    assert_fresh_process_restoration(
        store, database
    )

    # Make additional durable changes after the first
    # independent process has exited.

    updated = advance(
        store,
        (formation.value, 3),
        1,
        "strategy-b",
        DIGEST_B,
    )

    assert updated["strategy_generation"] == 2

    initialized = store.initialize_strategy_revision(
        formation.value, 1
    )

    assert initialized["strategy_generation"] == 0

    changed = manager.update_component_status(
        standby_id,
        ComponentStatus.DEGRADED,
        expected_generation=1,
    )

    assert changed.component_generation == 2

    assert len(store.get_strategy_revisions()) == 15

    # Second independent interpreter.

    assert_fresh_process_restoration(
        store, database
    )

    assert_reopened(store, database)
