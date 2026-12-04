"""Permanent strategy-generation persistence regression tests."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256

import pytest

from backend.app.core.component_manager import Formation

from backend.app.core.event_store import (
    EventStore,
    MAX_STRATEGY_GENERATION,
)


MAX = (1 << 63) - 1

DIGEST_A = sha256(b"strategy-configuration-a").hexdigest()

DIGEST_B = sha256(b"strategy-configuration-b").hexdigest()

TIMESTAMP = "2026-01-01T12:00:00+00:00"


@pytest.fixture(params=("primary", "secondary"))
def formation(request):
    return request.param


@pytest.fixture(params=range(1, 9))
def layer_id(request):
    return request.param


@pytest.fixture
def store(tmp_path):
    return EventStore(
        tmp_path / "strategy-generations.sqlite3"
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


def establish(store, identity):

    baseline = store.initialize_strategy_revision(
        *identity
    )

    assert baseline["strategy_generation"] == 0

    return advance(
        store,
        identity,
        0,
        "strategy-a",
        DIGEST_A,
    )


def assert_revision(
    store,
    identity,
    generation,
    strategy_id,
    digest,
):

    revision = store.get_strategy_revision(*identity)

    assert revision is not None

    assert set(revision) == {
        "formation",
        "layer_id",
        "strategy_generation",
        "active_strategy_id",
        "configuration_digest",
        "updated_at",
    }

    assert revision["formation"] == identity[0]

    assert revision["layer_id"] == identity[1]

    assert type(revision["strategy_generation"]) is int

    assert revision["strategy_generation"] == generation

    assert revision["active_strategy_id"] == strategy_id

    assert revision["configuration_digest"] == digest

    timestamp = datetime.fromisoformat(
        revision["updated_at"]
    )

    assert timestamp.utcoffset() == timedelta(0)

    return revision


def assert_reopened(store, tmp_path):

    reopened = EventStore(
        tmp_path / "strategy-generations.sqlite3"
    )

    assert reopened.get_strategy_revisions() == (
        store.get_strategy_revisions()
    )

    assert reopened.get_components() == store.get_components()

    assert reopened.get_recovery_records() == (
        store.get_recovery_records()
    )


def assert_rejected(
    store,
    operation,
    *,
    error=ValueError,
    match=None,
):

    before = store.get_strategy_revisions()

    components_before = store.get_components()

    journal_before = store.get_recovery_records()

    with pytest.raises(error, match=match):

        operation()

    assert store.get_strategy_revisions() == before

    assert store.get_components() == components_before

    assert store.get_recovery_records() == journal_before


def seed_revision(
    store,
    identity,
    generation,
    strategy_id,
    digest,
    timestamp=TIMESTAMP,
):
    """Seed an isolated boundary fixture using normal SQL constraints."""

    connection = store._connect()

    try:

        connection.execute("BEGIN IMMEDIATE")

        cursor = connection.execute(
            """
            INSERT INTO defensive_strategy_revisions (
                formation,
                layer_id,
                strategy_generation,
                active_strategy_id,
                configuration_digest,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                identity[0],
                identity[1],
                generation,
                strategy_id,
                digest,
                timestamp,
            ),
        )

        assert cursor.rowcount == 1

        connection.commit()

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


def raw_revisions(store):

    connection = store._connect()

    try:

        return [
            tuple(row)
            for row in connection.execute(
                """
                SELECT *
                FROM defensive_strategy_revisions
                ORDER BY formation, layer_id
                """
            ).fetchall()
        ]

    finally:

        connection.close()


# ==============================================
# 2. MISSING REVISION AND INITIALIZATION
# ==============================================

def test_strategy_revision_initialization(
    store,
    formation,
    layer_id,
    tmp_path,
):

    identity = (formation, layer_id)

    assert store.get_strategy_revision(*identity) is None

    assert store.get_strategy_revisions() == []

    assert_rejected(
        store,
        lambda: advance(
            store,
            identity,
            0,
            "strategy-a",
            DIGEST_A,
        ),
        match="(?i)does not exist",
    )

    baseline = store.initialize_strategy_revision(
        *identity
    )

    assert baseline == assert_revision(
        store,
        identity,
        0,
        None,
        None,
    )

    assert store.initialize_strategy_revision(
        *identity
    ) == baseline

    assert advance(
        store,
        identity,
        0,
        None,
        None,
    ) == baseline

    # Returned revisions must be detached dictionaries.

    detached = store.get_strategy_revision(*identity)

    detached["strategy_generation"] = 999

    detached["active_strategy_id"] = "locally-modified"

    assert store.get_strategy_revision(
        *identity
    ) == baseline

    detached_list = store.get_strategy_revisions()

    detached_list[0]["configuration_digest"] = DIGEST_B

    assert store.get_strategy_revisions() == [baseline]

    assert_reopened(store, tmp_path)


# ==============================================
# 3. ADVANCEMENT, RECURRENCE AND INVALIDATION
# ==============================================

def test_strategy_generation_lifecycle(
    store,
    formation,
    layer_id,
    tmp_path,
):

    identity = (formation, layer_id)

    opposite = (
        "secondary"
        if formation == "primary"
        else "primary"
    )

    unrelated_identity = (opposite, layer_id)

    unrelated = store.initialize_strategy_revision(
        *unrelated_identity
    )

    first = establish(store, identity)

    assert first == assert_revision(
        store, identity, 1, "strategy-a", DIGEST_A
    )

    # An identical update must preserve the entire record,
    # including its original updated_at timestamp.

    assert advance(
        store,
        identity,
        1,
        "strategy-a",
        DIGEST_A,
    ) == first

    # Change strategy identity while preserving digest.

    advance(
        store,
        identity,
        1,
        "strategy-b",
        DIGEST_A,
    )

    assert_revision(
        store, identity, 2, "strategy-b", DIGEST_A
    )

    # Change digest while preserving strategy identity.

    advance(
        store,
        identity,
        2,
        "strategy-b",
        DIGEST_B,
    )

    assert_revision(
        store, identity, 3, "strategy-b", DIGEST_B
    )

    # Restore the historical strategy identity and digest.
    # Its generation must not return to the old value.

    recurrent = advance(
        store,
        identity,
        3,
        "strategy-a",
        DIGEST_A,
    )

    assert recurrent == assert_revision(
        store, identity, 4, "strategy-a", DIGEST_A
    )

    assert recurrent["active_strategy_id"] == (
        first["active_strategy_id"]
    )

    assert recurrent["configuration_digest"] == (
        first["configuration_digest"]
    )

    assert recurrent["strategy_generation"] != (
        first["strategy_generation"]
    )

    # Forced advancement preserves the binding but
    # invalidates historical generation eligibility.

    advance(
        store,
        identity,
        4,
        "strategy-a",
        DIGEST_A,
        force=True,
    )

    assert_revision(
        store, identity, 5, "strategy-a", DIGEST_A
    )

    invalidated = advance(
        store,
        identity,
        5,
        None,
        None,
    )

    assert invalidated == assert_revision(
        store, identity, 6, None, None
    )

    # Repeated ordinary invalidation is a no-op.

    assert advance(
        store,
        identity,
        6,
        None,
        None,
    ) == invalidated

    # Forced advancement of an unknown binding is valid.

    advance(
        store,
        identity,
        6,
        None,
        None,
        force=True,
    )

    assert_revision(
        store, identity, 7, None, None
    )

    restored = advance(
        store,
        identity,
        7,
        "strategy-a",
        DIGEST_A,
    )

    assert restored == assert_revision(
        store, identity, 8, "strategy-a", DIGEST_A
    )

    assert store.initialize_strategy_revision(
        *identity
    ) == restored

    assert store.get_strategy_revision(
        *unrelated_identity
    ) == unrelated

    assert first["strategy_generation"] == 1

    assert store.get_components() == []

    assert store.get_recovery_records() == []

    assert_reopened(store, tmp_path)


# ==============================================
# 4. STALE AND FUTURE GENERATION REJECTION
# ==============================================

def test_strategy_rejects_stale_and_future_generations(
    store,
    formation,
    layer_id,
    tmp_path,
):

    identity = (formation, layer_id)

    establish(store, identity)

    advance(
        store,
        identity,
        1,
        "strategy-b",
        DIGEST_B,
    )

    current = advance(
        store,
        identity,
        2,
        "strategy-a",
        DIGEST_A,
    )

    assert current["strategy_generation"] == 3

    for incorrect_generation in (0, 1, 2, 4, MAX):

        for strategy_id, digest in (
            ("strategy-a", DIGEST_A),
            ("strategy-b", DIGEST_B),
            (None, None),
        ):

            for force in (False, True):

                assert_rejected(
                    store,
                    lambda: advance(
                        store,
                        identity,
                        incorrect_generation,
                        strategy_id,
                        digest,
                        force=force,
                    ),
                    match="(?i)generation mismatch",
                )

    assert store.get_strategy_revision(
        *identity
    ) == current

    # Positive control at the correct generation.

    assert advance(
        store,
        identity,
        3,
        "strategy-a",
        DIGEST_A,
    ) == current

    assert_reopened(store, tmp_path)


# ==============================================
# 5. GENERATION EXHAUSTION
# ==============================================

def test_strategy_generation_exhaustion(
    store,
    formation,
    layer_id,
    tmp_path,
):

    identity = (formation, layer_id)

    assert MAX_STRATEGY_GENERATION == MAX

    seed_revision(
        store,
        identity,
        MAX - 1,
        "strategy-a",
        DIGEST_A,
    )

    baseline = assert_revision(
        store,
        identity,
        MAX - 1,
        "strategy-a",
        DIGEST_A,
    )

    assert advance(
        store,
        identity,
        MAX - 1,
        "strategy-a",
        DIGEST_A,
    ) == baseline

    maximum = advance(
        store,
        identity,
        MAX - 1,
        "strategy-b",
        DIGEST_B,
    )

    assert maximum == assert_revision(
        store,
        identity,
        MAX,
        "strategy-b",
        DIGEST_B,
    )

    assert advance(
        store,
        identity,
        MAX,
        "strategy-b",
        DIGEST_B,
    ) == maximum

    assert store.initialize_strategy_revision(
        *identity
    ) == maximum

    # Actual changes and forced advancements must
    # fail without wrapping or resetting the generation.

    for strategy_id, digest, force in (
        ("strategy-a", DIGEST_A, False),
        ("strategy-b", DIGEST_B, True),
        (None, None, False),
    ):

        assert_rejected(
            store,
            lambda: advance(
                store,
                identity,
                MAX,
                strategy_id,
                digest,
                force=force,
            ),
            error=OverflowError,
            match="(?i)maximum",
        )

    assert store.get_strategy_revision(
        *identity
    ) == maximum

    assert_reopened(store, tmp_path)


# ==============================================
# 6. INVALID STRATEGY BINDINGS
# ==============================================

INVALID_BINDINGS = (
    pytest.param(
        None, DIGEST_A,
        id="missing-strategy-id",
    ),
    pytest.param(
        "strategy-a", None,
        id="missing-digest",
    ),
    pytest.param(
        "", DIGEST_A,
        id="empty-strategy-id",
    ),
    pytest.param(
        " strategy-a", DIGEST_A,
        id="leading-whitespace",
    ),
    pytest.param(
        "strategy-a ", DIGEST_A,
        id="trailing-whitespace",
    ),
    pytest.param(
        "strategy" + chr(0), DIGEST_A,
        id="embedded-nul",
    ),
    pytest.param(
        b"strategy-a", DIGEST_A,
        id="bytes-identity",
    ),
    pytest.param(
        "strategy-a", "A" * 64,
        id="uppercase-digest",
    ),
    pytest.param(
        "strategy-a", "a" * 63,
        id="short-digest",
    ),
    pytest.param(
        "strategy-a", "a" * 65,
        id="long-digest",
    ),
    pytest.param(
        "strategy-a", "g" * 64,
        id="nonhex-digest",
    ),
    pytest.param(
        "strategy-a", True,
        id="boolean-digest",
    ),
)


@pytest.mark.parametrize(
    "strategy_id,digest",
    INVALID_BINDINGS,
)
def test_strategy_rejects_invalid_binding_before_connection(
    store,
    formation,
    strategy_id,
    digest,
    monkeypatch,
):

    identity = (formation, 1)

    baseline = establish(store, identity)

    def forbidden_connection(*args, **kwargs):

        pytest.fail(
            "Malformed binding attempted database access"
        )

    with monkeypatch.context() as guard:

        guard.setattr(
            store,
            "_connect",
            forbidden_connection,
        )

        with pytest.raises(ValueError):

            advance(
                store,
                identity,
                1,
                strategy_id,
                digest,
            )

    assert store.get_strategy_revision(
        *identity
    ) == baseline


# ==============================================
# 7. INVALID GENERATION AND FORCE ARGUMENTS
# ==============================================

INVALID_ARGUMENTS = (
    pytest.param(
        -1, False, "strategy_generation",
        id="negative",
    ),
    pytest.param(
        MAX + 1, False, "strategy_generation",
        id="overflow",
    ),
    pytest.param(
        True, False, "strategy_generation",
        id="boolean-generation",
    ),
    pytest.param(
        1.0, False, "strategy_generation",
        id="float-generation",
    ),
    pytest.param(
        "1", False, "strategy_generation",
        id="string-generation",
    ),
    pytest.param(
        None, False, "strategy_generation",
        id="null-generation",
    ),
    pytest.param(
        1, 0, "force_advance",
        id="integer-false-force",
    ),
    pytest.param(
        1, 1, "force_advance",
        id="integer-true-force",
    ),
    pytest.param(
        1, None, "force_advance",
        id="null-force",
    ),
)


@pytest.mark.parametrize(
    "generation,force,message",
    INVALID_ARGUMENTS,
)
def test_strategy_rejects_invalid_arguments_before_connection(
    store,
    formation,
    generation,
    force,
    message,
    monkeypatch,
):

    identity = (formation, 1)

    baseline = establish(store, identity)

    def forbidden_connection(*args, **kwargs):

        pytest.fail(
            "Malformed argument attempted database access"
        )

    with monkeypatch.context() as guard:

        guard.setattr(
            store,
            "_connect",
            forbidden_connection,
        )

        with pytest.raises(ValueError, match=message):

            advance(
                store,
                identity,
                generation,
                "strategy-a",
                DIGEST_A,
                force=force,
            )

    assert store.get_strategy_revision(
        *identity
    ) == baseline


# ==============================================
# 8. INVALID FORMATION-LAYER IDENTITIES
# ==============================================

@pytest.mark.parametrize(
    "invalid_identity",
    (
        pytest.param(
            (None, 1),
            id="null-formation",
        ),
        pytest.param(
            ("PRIMARY", 1),
            id="noncanonical-formation",
        ),
        pytest.param(
            ("other", 1),
            id="unknown-formation",
        ),
        pytest.param(
            (Formation.PRIMARY, 1),
            id="formation-enum",
        ),
        pytest.param(
            ("primary", 0),
            id="zero-layer",
        ),
        pytest.param(
            ("secondary", 9),
            id="overflow-layer",
        ),
        pytest.param(
            ("primary", True),
            id="boolean-layer",
        ),
        pytest.param(
            ("secondary", 1.0),
            id="float-layer",
        ),
    ),
)
def test_strategy_rejects_invalid_identity(
    store,
    invalid_identity,
    monkeypatch,
):

    baseline = store.initialize_strategy_revision(
        "primary", 1
    )

    def forbidden_connection(*args, **kwargs):

        pytest.fail(
            "Malformed identity attempted database access"
        )

    operations = (
        lambda: store.get_strategy_revision(
            *invalid_identity
        ),
        lambda: store.initialize_strategy_revision(
            *invalid_identity
        ),
        lambda: advance(
            store,
            invalid_identity,
            0,
            "strategy-a",
            DIGEST_A,
        ),
    )

    with monkeypatch.context() as guard:

        guard.setattr(
            store,
            "_connect",
            forbidden_connection,
        )

        for operation in operations:

            with pytest.raises(ValueError):

                operation()

    assert store.get_strategy_revisions() == [baseline]


# ==============================================
# 9. MALFORMED PERSISTED REVISIONS
# ==============================================

@pytest.mark.parametrize(
    "generation,strategy_id,timestamp,message",
    (
        pytest.param(
            0,
            "strategy-a",
            TIMESTAMP,
            "generation zero cannot contain",
            id="generation-zero-binding",
        ),
        pytest.param(
            1,
            " strategy-a",
            TIMESTAMP,
            "active_strategy_id",
            id="noncanonical-identity",
        ),
        pytest.param(
            1,
            "strategy-a",
            "2026-01-01T12:00:00",
            "timezone-aware UTC",
            id="naive-timestamp",
        ),
    ),
)
def test_invalid_persisted_revision_fails_closed(
    store,
    formation,
    generation,
    strategy_id,
    timestamp,
    message,
):

    identity = (formation, 1)

    opposite = (
        "secondary"
        if formation == "primary"
        else "primary"
    )

    unrelated_identity = (opposite, 8)

    unrelated = store.initialize_strategy_revision(
        *unrelated_identity
    )

    seed_revision(
        store,
        identity,
        generation,
        strategy_id,
        DIGEST_A,
        timestamp,
    )

    before = raw_revisions(store)

    operations = (
        lambda: store.get_strategy_revision(*identity),
        lambda: store.get_strategy_revisions(),
        lambda: store.initialize_strategy_revision(*identity),
        lambda: advance(
            store,
            identity,
            generation,
            None,
            None,
        ),
    )

    for operation in operations:

        with pytest.raises(
            ValueError,
            match=f"(?i){message}",
        ):

            operation()

        # Invalid persisted records must not be silently
        # repaired, reset, replaced, or deleted.

        assert raw_revisions(store) == before

        assert store.get_strategy_revision(
            *unrelated_identity
        ) == unrelated
