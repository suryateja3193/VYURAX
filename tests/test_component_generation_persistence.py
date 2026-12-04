"""Permanent regression tests for component-generation persistence."""

from dataclasses import asdict, replace

import pytest

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.event_store import (
    EventStore,
    MAX_COMPONENT_GENERATION,
)


MAX = (1 << 63) - 1

UNSAFE_STATUSES = (
    ComponentStatus.SUSPECTED_COMPROMISE,
    ComponentStatus.COMPROMISED,
    ComponentStatus.FENCED,
)


@pytest.fixture(params=tuple(Formation))
def formation(request):
    return request.param


@pytest.fixture
def store(tmp_path):
    return EventStore(tmp_path / "component-generations.sqlite3")


def make_component(
    formation,
    *,
    role=ComponentRole.ACTIVE,
    status=ComponentStatus.HEALTHY,
    verified=True,
):
    active_id = f"{formation.value}-active"

    component_id = (
        active_id
        if role is ComponentRole.ACTIVE
        else f"{formation.value}-standby"
    )

    return SecurityComponent(
        component_id=component_id,
        layer_id=1,
        formation=formation,
        function="external_perimeter_defense",
        role=role,
        status=status,
        standby_for=(
            active_id
            if role is ComponentRole.STANDBY
            else None
        ),
        config_verified=verified,
        component_generation=0,
    )


@pytest.fixture
def pair(store, formation):

    active = make_component(formation)

    standby = make_component(
        formation,
        role=ComponentRole.STANDBY,
    )

    assert store.store_components(
        [active, standby],
        allow_update=False,
    ) is True

    return active, standby


@pytest.fixture(params=("active", "standby"))
def subject(pair, request):

    return pair[
        0 if request.param == "active" else 1
    ]


def persisted(store, component):

    rows = store.get_components(
        component.component_id
    )

    assert len(rows) == 1

    return rows[0]


def assert_persisted_component(store, component):

    row = persisted(store, component)

    expected = {
        "component_id": component.component_id,
        "layer_id": component.layer_id,
        "formation": component.formation.value,
        "function": component.function,
        "role": component.role.value,
        "status": component.status.value,
        "standby_for": component.standby_for,
        "config_verified": component.config_verified,
        "component_generation": component.component_generation,
    }

    assert {
        key: row[key]
        for key in expected
    } == expected

    assert type(row["component_generation"]) is int


def assert_reopened(store, tmp_path):

    reopened = EventStore(
        tmp_path / "component-generations.sqlite3"
    )

    assert reopened.get_components() == (
        store.get_components()
    )

    assert reopened.get_recovery_records() == (
        store.get_recovery_records()
    )


def assert_rejected(
    store,
    candidate,
    operation,
    *,
    error=ValueError,
    match=None,
):

    before = store.get_components()

    journal_before = store.get_recovery_records()

    candidate_before = asdict(candidate)

    with pytest.raises(error, match=match):
        operation()

    assert store.get_components() == before

    assert store.get_recovery_records() == journal_before

    assert asdict(candidate) == candidate_before


# ==============================================
# 2. INITIAL GENERATION AND TRUST CONTRACTS
# ==============================================

@pytest.mark.parametrize("status", tuple(ComponentStatus))
@pytest.mark.parametrize("verified", (False, True))
def test_initial_generation_and_trust_normalization(
    store,
    formation,
    status,
    verified,
    tmp_path,
):

    component = make_component(
        formation,
        status=status,
        verified=verified,
    )

    assert store.store_component(
        component,
        allow_update=False,
    ) is True

    assert component.component_generation == 0

    assert component.config_verified is (
        verified and status not in UNSAFE_STATUSES
    )

    assert_persisted_component(store, component)

    assert_reopened(store, tmp_path)


@pytest.mark.parametrize(
    "mode",
    (
        "nonzero-generation",
        "require-existing",
        "invalidate-missing",
    ),
)
def test_invalid_initial_registration(
    store,
    formation,
    mode,
):

    candidate = make_component(formation)

    kwargs = {}

    if mode == "nonzero-generation":
        candidate.component_generation = 1

    elif mode == "require-existing":
        kwargs["require_existing"] = True

    elif mode == "invalidate-missing":
        kwargs["invalidate_trust"] = True

    assert_rejected(
        store,
        candidate,
        lambda: store.store_component(
            candidate,
            **kwargs,
        ),
    )

    assert store.get_components() == []


# ==============================================
# 3. GENERATION ADVANCEMENT AND NO-OP BEHAVIOR
# ==============================================

def test_generation_advancement_and_noop(
    store,
    subject,
    tmp_path,
):

    baseline = persisted(store, subject)

    noop = replace(subject)

    assert store.store_component(noop) is True

    assert noop.component_generation == 0
    assert persisted(store, subject) == baseline

    changed = replace(
        noop,
        status=ComponentStatus.DEGRADED,
    )

    assert store.store_component(
        changed,
        require_existing=True,
    ) is True

    assert changed.component_generation == 1

    assert changed.config_verified is True

    assert_persisted_component(store, changed)

    forced = replace(changed)

    assert store.store_component(
        forced,
        invalidate_trust=True,
        require_existing=True,
    ) is True

    assert forced.component_generation == 2

    assert forced.config_verified is False

    repeated = replace(forced)

    assert store.store_component(
        repeated,
        invalidate_trust=True,
        require_existing=True,
    ) is True

    assert repeated.component_generation == 3

    assert repeated.config_verified is False

    final_row = persisted(store, repeated)

    assert store.store_component(
        replace(repeated)
    ) is True

    assert persisted(store, repeated) == final_row

    assert_reopened(store, tmp_path)


@pytest.mark.parametrize("status", UNSAFE_STATUSES)
def test_unsafe_status_invalidates_configuration_trust(
    store,
    subject,
    status,
    tmp_path,
):

    candidate = replace(
        subject,
        status=status,
    )

    # The supplied candidate initially retains trust.
    assert candidate.config_verified is True

    assert store.store_component(candidate) is True

    assert candidate.component_generation == 1

    assert candidate.config_verified is False

    assert subject.component_generation == 0

    assert subject.config_verified is True

    assert_persisted_component(store, candidate)

    assert_reopened(store, tmp_path)


@pytest.mark.parametrize("expected_generation", (0, 2))
@pytest.mark.parametrize("force", (False, True))
def test_stale_or_future_generation_rejected(
    store,
    subject,
    expected_generation,
    force,
):

    current = replace(
        subject,
        status=ComponentStatus.DEGRADED,
    )

    assert store.store_component(current) is True

    assert current.component_generation == 1

    candidate = replace(
        current,
        component_generation=expected_generation,
    )

    assert_rejected(
        store,
        candidate,
        lambda: store.store_component(
            candidate,
            invalidate_trust=force,
            require_existing=True,
        ),
        match="(?i)generation mismatch",
    )


# ==============================================
# 4. TOPOLOGY AND TRUST PROTECTION
# ==============================================

@pytest.mark.parametrize(
    "mode",
    ("formation", "layer", "function", "role"),
)
def test_ordinary_update_cannot_change_topology(
    store,
    subject,
    mode,
):

    candidate = replace(subject)

    if mode == "formation":

        candidate.formation = (
            Formation.SECONDARY
            if subject.formation is Formation.PRIMARY
            else Formation.PRIMARY
        )

    elif mode == "layer":

        candidate.layer_id = 2

    elif mode == "function":

        candidate.function = "different-function"

    elif mode == "role":

        if subject.role is ComponentRole.ACTIVE:

            candidate.role = ComponentRole.STANDBY

            candidate.standby_for = "different-active"

        else:

            candidate.role = ComponentRole.ACTIVE

            candidate.standby_for = None

    assert_rejected(
        store,
        candidate,
        lambda: store.store_component(candidate),
    )


def test_ordinary_update_cannot_reassign_standby(
    store,
    pair,
):

    _, standby = pair

    candidate = replace(
        standby,
        standby_for="different-active",
    )

    assert_rejected(
        store,
        candidate,
        lambda: store.store_component(candidate),
    )


def test_ordinary_update_cannot_restore_trust(
    store,
    subject,
):

    untrusted = replace(subject)

    assert store.store_component(
        untrusted,
        invalidate_trust=True,
    ) is True

    assert untrusted.component_generation == 1

    assert untrusted.config_verified is False

    candidate = replace(
        untrusted,
        config_verified=True,
    )

    assert_rejected(
        store,
        candidate,
        lambda: store.store_component(candidate),
        match="(?i)trust restoration",
    )


@pytest.mark.parametrize("status", UNSAFE_STATUSES)
def test_ordinary_update_cannot_exit_unsafe_status(
    store,
    subject,
    status,
):

    unsafe = replace(
        subject,
        status=status,
    )

    assert store.store_component(unsafe) is True

    assert unsafe.config_verified is False

    candidate = replace(
        unsafe,
        status=ComponentStatus.HEALTHY,
    )

    assert_rejected(
        store,
        candidate,
        lambda: store.store_component(candidate),
    )


def test_expected_snapshot_mismatch_rejected(
    store,
    subject,
):

    incorrect_baseline = replace(
        subject,
        status=ComponentStatus.DEGRADED,
    )

    candidate = replace(
        subject,
        status=ComponentStatus.UNAVAILABLE,
    )

    # Same generation, but different expected state.
    assert incorrect_baseline.component_generation == (
        subject.component_generation
    )

    assert_rejected(
        store,
        candidate,
        lambda: store.store_component(
            candidate,
            require_existing=True,
            expected_snapshot=incorrect_baseline,
        ),
    )

    # Positive control with the correct baseline.
    assert store.store_component(
        candidate,
        require_existing=True,
        expected_snapshot=subject,
    ) is True

    assert candidate.component_generation == 1

    assert_persisted_component(store, candidate)


# ==============================================
# 5. GENERATION EXHAUSTION
# ==============================================

def test_generation_exhaustion_preserves_durable_state(
    store,
    subject,
    tmp_path,
):

    assert MAX_COMPONENT_GENERATION == MAX

    # Seed a near-maximum generation in this temporary
    # database. No schema constraints are disabled.

    connection = store._connect()

    try:

        connection.execute("BEGIN IMMEDIATE")

        cursor = connection.execute(
            """
            UPDATE security_components
            SET component_generation = ?
            WHERE component_id = ?
            """,
            (MAX - 1, subject.component_id),
        )

        assert cursor.rowcount == 1

        connection.commit()

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()

    near_maximum = replace(
        subject,
        component_generation=MAX - 1,
    )

    candidate = replace(
        near_maximum,
        status=ComponentStatus.DEGRADED,
    )

    assert store.store_component(candidate) is True

    assert candidate.component_generation == MAX

    assert_persisted_component(store, candidate)

    before = persisted(store, candidate)

    assert store.store_component(
        replace(candidate)
    ) is True

    assert persisted(store, candidate) == before

    overflowing = replace(
        candidate,
        status=ComponentStatus.UNAVAILABLE,
    )

    assert_rejected(
        store,
        overflowing,
        lambda: store.store_component(overflowing),
        error=OverflowError,
    )

    forced = replace(candidate)

    assert_rejected(
        store,
        forced,
        lambda: store.store_component(
            forced,
            invalidate_trust=True,
        ),
        error=OverflowError,
    )

    assert_reopened(store, tmp_path)


# ==============================================
# 6. ATOMIC BATCH PERSISTENCE
# ==============================================

@pytest.mark.parametrize(
    "mode",
    (
        "stale-second-component",
        "invalid-second-topology",
        "duplicate-component",
    ),
)
def test_invalid_batch_preserves_all_components(
    store,
    pair,
    mode,
    tmp_path,
):

    active, standby = pair

    first = replace(
        active,
        status=ComponentStatus.DEGRADED,
    )

    if mode == "stale-second-component":

        newer_standby = replace(
            standby,
            status=ComponentStatus.DEGRADED,
        )

        assert store.store_component(
            newer_standby
        ) is True

        assert newer_standby.component_generation == 1

        second = replace(standby)

    elif mode == "invalid-second-topology":

        second = replace(
            standby,
            function="different-function",
        )

    else:

        second = replace(first)

    before = store.get_components()

    journal_before = store.get_recovery_records()

    original_candidates = (
        asdict(first),
        asdict(second),
    )

    with pytest.raises(ValueError):

        store.store_components(
            [first, second],
            allow_update=True,
        )

    assert store.get_components() == before

    assert store.get_recovery_records() == journal_before

    assert (
        asdict(first),
        asdict(second),
    ) == original_candidates

    assert_reopened(store, tmp_path)


def test_successful_batch_publishes_committed_generations(
    store,
    pair,
    tmp_path,
):

    active, standby = pair

    first = replace(
        active,
        status=ComponentStatus.DEGRADED,
    )

    second = replace(
        standby,
        status=ComponentStatus.COMPROMISED,
    )

    assert store.store_components(
        [first, second],
        allow_update=True,
    ) is True

    assert first.component_generation == 1

    assert second.component_generation == 1

    assert first.config_verified is True

    assert second.config_verified is False

    assert_persisted_component(store, first)

    assert_persisted_component(store, second)

    # The original caller snapshots remain unchanged.
    assert active.component_generation == 0
    assert standby.component_generation == 0
    assert standby.config_verified is True

    assert_reopened(store, tmp_path)
