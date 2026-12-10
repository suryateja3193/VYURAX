"""Isolated durable security-event persistence regression."""

import hashlib
import json
import sqlite3

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from threading import Barrier

import pytest

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_security_event import (
    EventEvidenceState as Evidence,
    AlertPurpose as Purpose,
)

from backend.app.core.layer2_event_persistence import (
    PERSISTENCE_SCHEMA_VERSION,
    MAX_SERIALIZED_BYTES,
    PersistenceDisposition as Disposition,
    PersistenceIntegrityError,
    SecurityEventPersistence,
    serialize_security_event,
    deserialize_security_event,
)

from test_layer2_security_event import fixture, NOW

from test_layer2_event_conversion import prepare


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "isolated-events.sqlite3"

    with closing(sqlite3.connect(path)) as connection:
        repository = SecurityEventPersistence(connection)
        repository.initialize()

    return path


def records(state=Evidence.CURRENT_REFERENCE, revision=1):
    event, alert, _ = fixture(state)

    return (
        replace(
            event,
            event_revision=revision,
            review_revision=revision,
        ),
        replace(
            alert,
            event_revision=revision,
            alert_revision=revision,
        ),
    )


def count(connection):
    return connection.execute(
        "SELECT COUNT(*) FROM layer2_security_event_records"
    ).fetchone()[0]


def denied(record):
    assert record.execution_authorized is False
    assert record.reference_decision is ReferenceDecision.DENY
    assert record.human_review_required is True


@pytest.mark.parametrize("state", tuple(Evidence))
@pytest.mark.parametrize("revision", (1, 2, 3, 8, 2**63-1))
def test_canonical_serialization_roundtrip(state, revision):
    event, alert = records(state, revision)

    payload = serialize_security_event(event, alert)

    assert type(payload) is bytes
    assert len(payload) <= MAX_SERIALIZED_BYTES

    assert deserialize_security_event(payload) == (event, alert)

    assert serialize_security_event(
        *deserialize_security_event(payload)
    ) == payload


@pytest.mark.parametrize("state", tuple(Evidence))
def test_persistence_restart(database, state):
    event, alert = records(state)

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)
        repository.initialize()

        result = repository.store(event, alert)

        assert result.disposition is Disposition.INSERTED
        assert result.record.event == event
        assert result.record.alert == alert
        assert count(connection) == 1

        denied(result)
        denied(result.record)

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)
        repository.initialize()

        retrieved = repository.retrieve(event.event_id)

        assert retrieved == result.record
        assert retrieved.event == event
        assert retrieved.alert == alert

        assert retrieved.source_authenticated is False
        assert retrieved.threat_confirmed is False
        assert retrieved.delivery_verified is False

        denied(retrieved)


@pytest.mark.parametrize("state", tuple(Evidence))
@pytest.mark.parametrize("revision", (1, 2, 8, 2**63-1))
def test_identical_replay(database, state, revision):
    event, alert = records(state, revision)

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        first = repository.store(event, alert)

        assert first.disposition is Disposition.INSERTED

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        repeated = repository.store(event, alert)

        assert repeated.disposition is Disposition.DUPLICATE
        assert repeated.record == first.record
        assert count(connection) == 1

        denied(repeated)


@pytest.mark.parametrize("state", tuple(Evidence))
@pytest.mark.parametrize("field,value", (
    ("reason_codes", ("DIFFERENT_REASON",)),
    ("correlation_id", "different-correlation"),
))
def test_same_revision_conflict(database, state, field, value):
    event, alert = records(state)

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        first = repository.store(event, alert)

        changed = replace(event, **{field: value})

        result = repository.store(changed, alert)

        assert result.disposition is Disposition.CONFLICTING
        assert result.record is None
        assert repository.retrieve(event.event_id) == first.record
        assert count(connection) == 1

        denied(result)


@pytest.mark.parametrize("state", tuple(Evidence))
@pytest.mark.parametrize("new_revision", (2, 3, 8, 100))
def test_increasing_revisions(database, state, new_revision):
    first_event, first_alert = records(state, 1)
    next_event, next_alert = records(state, new_revision)

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        first = repository.store(first_event, first_alert)
        second = repository.store(next_event, next_alert)

        assert first.disposition is Disposition.INSERTED
        assert second.disposition is Disposition.INSERTED

        assert repository.retrieve(first_event.event_id, 1) == first.record
        assert repository.retrieve(first_event.event_id) == second.record

        assert count(connection) == 2


@pytest.mark.parametrize("state", tuple(Evidence))
@pytest.mark.parametrize("older", (1, 2, 3, 7))
def test_unseen_stale_revision(database, state, older):
    latest_event, latest_alert = records(state, 8)
    older_event, older_alert = records(state, older)

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        latest = repository.store(latest_event, latest_alert)
        result = repository.store(older_event, older_alert)

        assert result.disposition is Disposition.STALE
        assert result.record is None

        assert repository.retrieve(latest_event.event_id) == latest.record
        assert repository.retrieve(latest_event.event_id, older) is None
        assert count(connection) == 1

        denied(result)


@pytest.mark.parametrize("state", tuple(Evidence))
def test_exact_older_revision_replay(database, state):
    first_event, first_alert = records(state, 1)
    latest_event, latest_alert = records(state, 5)

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        first = repository.store(first_event, first_alert)
        latest = repository.store(latest_event, latest_alert)

        replay = repository.store(first_event, first_alert)

        assert replay.disposition is Disposition.DUPLICATE
        assert replay.record == first.record
        assert repository.retrieve(first_event.event_id) == latest.record
        assert count(connection) == 2


@pytest.mark.parametrize("field,value", (
    ("event_id", "another-event"),
    ("event_revision", 2),
    ("alert_revision", 2),
    ("purpose", Purpose.EVIDENCE_REFRESH),
    ("created_at", NOW-timedelta(seconds=1)),
    ("alert_id", "security-event-one"),
))
def test_invalid_alert_binding(database, field, value):
    event, alert = records()

    changed = replace(alert, **{field: value})

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        with pytest.raises(ValueError):
            repository.store(event, changed)

        assert count(connection) == 0


def test_review_revision_mismatch(database):
    event, alert = records()
    event = replace(event, review_revision=2)

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        with pytest.raises(ValueError):
            repository.store(event, alert)

        assert count(connection) == 0


@pytest.mark.parametrize("target", ("alert", "review"))
def test_cross_event_identity_conflict(database, target):
    event, alert = records()

    other_event = replace(
        event,
        event_id="second-event",
        review_id=(
            event.review_id if target == "review"
            else "second-review"
        ),
    )

    other_alert = replace(
        alert,
        event_id=other_event.event_id,
        alert_id=(
            alert.alert_id if target == "alert"
            else "second-alert"
        ),
    )

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        repository.store(event, alert)

        result = repository.store(other_event, other_alert)

        assert result.disposition is Disposition.CONFLICTING
        assert repository.retrieve(other_event.event_id) is None
        assert count(connection) == 1


@pytest.mark.parametrize("field", ("alert_id", "review_id"))
def test_cross_revision_binding_conflict(database, field):
    first_event, first_alert = records()
    event, alert = records(revision=2)

    if field == "alert_id":
        alert = replace(alert, alert_id="different-alert")

    else:
        event = replace(event, review_id="different-review")

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        repository.store(first_event, first_alert)

        result = repository.store(event, alert)

        assert result.disposition is Disposition.CONFLICTING
        assert count(connection) == 1


@pytest.mark.parametrize("payload", (
    b"",
    b"{}",
    b"null",
    b"[]",
    b'{"persistence_schema":1,"persistence_schema":1}',
    b'{"persistence_schema":NaN}',
    b"\xff",
    b"x"*(MAX_SERIALIZED_BYTES+1),
    "not bytes",
    None,
))
def test_invalid_serialized_payload(payload):
    with pytest.raises(PersistenceIntegrityError):
        deserialize_security_event(payload)


@pytest.mark.parametrize("field,value", (
    ("persistence_schema", 2),
    ("persistence_schema", True),
    ("unexpected", "field"),
))
def test_incompatible_serialization_schema(field, value):
    data = json.loads(serialize_security_event(*records()))
    data[field] = value

    payload = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")

    with pytest.raises(PersistenceIntegrityError):
        deserialize_security_event(payload)


def test_noncanonical_serialization_rejected():
    payload = serialize_security_event(*records())

    with pytest.raises(PersistenceIntegrityError):
        deserialize_security_event(payload+b"\n")


@pytest.mark.parametrize("target", (
    "payload",
    "fingerprint",
    "event_id",
    "event_revision",
    "alert_id",
    "alert_revision",
    "review_id",
))
def test_stored_integrity_failure(database, target):
    event, alert = records()

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)
        repository.store(event, alert)

        if target == "payload":
            connection.execute(
                """
                UPDATE layer2_security_event_records
                SET payload = ?
                """,
                (b"{}",),
            )

        elif target == "fingerprint":
            connection.execute(
                """
                UPDATE layer2_security_event_records
                SET payload_sha256 = ?
                """,
                ("0"*64,),
            )

        else:
            # Column names are restricted by the fixed test
            # parameter inventory above.
            value = (
                2 if target.endswith("revision")
                else "tampered-identity"
            )

            connection.execute(
                f"""
                UPDATE layer2_security_event_records
                SET {target} = ?
                """,
                (value,),
            )

        connection.commit()

        lookup = (
            "tampered-identity"
            if target == "event_id"
            else event.event_id
        )

        with pytest.raises(PersistenceIntegrityError):
            repository.retrieve(lookup)


def test_invalid_payload_with_matching_fingerprint(database):
    event, alert = records()

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)
        repository.store(event, alert)

        payload = b"{}"

        connection.execute(
            """
            UPDATE layer2_security_event_records
            SET payload = ?, payload_sha256 = ?
            """,
            (payload, hashlib.sha256(payload).hexdigest()),
        )

        connection.commit()

        with pytest.raises(PersistenceIntegrityError):
            repository.retrieve(event.event_id)


def test_unrelated_schema_not_modified(tmp_path):
    path = tmp_path / "unrelated.sqlite3"

    with closing(sqlite3.connect(path)) as connection:
        connection.execute("CREATE TABLE existing_data (value TEXT)")
        connection.execute(
            "INSERT INTO existing_data VALUES (?)",
            ("preserve",),
        )
        connection.commit()

        repository = SecurityEventPersistence(connection)

        with pytest.raises(PersistenceIntegrityError):
            repository.initialize()

        assert connection.execute(
            "SELECT value FROM existing_data"
        ).fetchall() == [("preserve",)]

        assert connection.execute(
            """
            SELECT name FROM sqlite_schema
            WHERE name = 'layer2_security_event_records'
            """
        ).fetchone() is None


def test_missing_schema_rejected(tmp_path):
    path = tmp_path / "uninitialized.sqlite3"

    with closing(sqlite3.connect(path)) as connection:
        repository = SecurityEventPersistence(connection)

        with pytest.raises(PersistenceIntegrityError):
            repository.store(*records())

        assert not connection.in_transaction


def test_schema_version_conflict(database):
    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        connection.execute("PRAGMA user_version = 2")

        with pytest.raises(PersistenceIntegrityError):
            repository.initialize()

        assert connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0] == 2


def test_existing_transaction_preserved(database):
    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        connection.execute("BEGIN")

        with pytest.raises(ValueError):
            repository.store(*records())

        assert connection.in_transaction

        connection.rollback()
        assert count(connection) == 0


def test_atomic_rollback_after_insert(database, monkeypatch):
    event, alert = records()

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)
        original = repository._select

        def fail_after_insert(event_id, revision=None):
            result = original(event_id, revision)

            if result is not None:
                raise PersistenceIntegrityError(
                    "Synthetic post-insert failure"
                )

            return result

        monkeypatch.setattr(
            repository,
            "_select",
            fail_after_insert,
        )

        with pytest.raises(PersistenceIntegrityError):
            repository.store(event, alert)

        assert not connection.in_transaction
        assert count(connection) == 0

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        assert repository.retrieve(event.event_id) is None

        assert repository.store(
            event, alert,
        ).disposition is Disposition.INSERTED


@pytest.mark.parametrize("state", tuple(Evidence))
def test_concurrent_identical_insert(database, state):
    event, alert = records(state)
    barrier = Barrier(2)

    def worker():
        with closing(
            sqlite3.connect(database, timeout=10)
        ) as connection:
            repository = SecurityEventPersistence(connection)
            barrier.wait(timeout=10)

            return repository.store(
                event, alert,
            ).disposition

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(worker)
        second = executor.submit(worker)

        dispositions = {
            first.result(timeout=20),
            second.result(timeout=20),
        }

    assert dispositions == {
        Disposition.INSERTED,
        Disposition.DUPLICATE,
    }

    with closing(sqlite3.connect(database)) as connection:
        assert count(connection) == 1


@pytest.mark.parametrize("state", tuple(Evidence))
def test_concurrent_conflicting_insert(database, state):
    event, alert = records(state)

    changed = replace(
        event,
        reason_codes=("CONFLICTING_PAYLOAD",),
    )

    barrier = Barrier(2)

    def worker(value):
        with closing(
            sqlite3.connect(database, timeout=10)
        ) as connection:
            repository = SecurityEventPersistence(connection)
            barrier.wait(timeout=10)

            return repository.store(
                value, alert,
            ).disposition

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(worker, event)
        second = executor.submit(worker, changed)

        dispositions = {
            first.result(timeout=20),
            second.result(timeout=20),
        }

    assert dispositions == {
        Disposition.INSERTED,
        Disposition.CONFLICTING,
    }

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        assert count(connection) == 1

        stored = repository.retrieve(event.event_id)

        assert stored.event in (event, changed)
        assert stored.alert == alert


@pytest.mark.parametrize("value", (
    "", " ", "invalid identity",
    "x"*257, None, True, 1,
))
def test_invalid_retrieval_identity(database, value):
    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        with pytest.raises(ValueError):
            repository.retrieve(value)


@pytest.mark.parametrize("revision", (
    0, -1, True, False, "1", 1.0, 2**63,
))
def test_invalid_retrieval_revision(database, revision):
    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        with pytest.raises(ValueError):
            repository.retrieve("event-one", revision)


def test_missing_record(database):
    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        assert repository.retrieve("missing-event") is None


def test_insufficient_durability_rejected(database):
    with closing(sqlite3.connect(database)) as connection:
        connection.execute("PRAGMA synchronous = OFF")

        with pytest.raises(ValueError):
            SecurityEventPersistence(connection)


def test_in_memory_database_rejected():
    with closing(sqlite3.connect(":memory:")) as connection:
        with pytest.raises(ValueError):
            SecurityEventPersistence(connection)


def test_real_conversion_persistence(database):
    first = prepare()

    later = prepare(
        evaluated_at=NOW+timedelta(seconds=1),
    )

    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        inserted = repository.store(first.event, first.alert)
        duplicate = repository.store(first.event, first.alert)
        conflicting = repository.store(later.event, later.alert)

        assert inserted.disposition is Disposition.INSERTED
        assert duplicate.disposition is Disposition.DUPLICATE
        assert conflicting.disposition is Disposition.CONFLICTING
        assert count(connection) == 1

        denied(inserted)
        denied(duplicate)
        denied(conflicting)


def test_persistence_does_not_grant_response_authority(database):
    with closing(sqlite3.connect(database)) as connection:
        repository = SecurityEventPersistence(connection)

        result = repository.store(*records())

        assert PERSISTENCE_SCHEMA_VERSION == 1
        assert result.disposition is Disposition.INSERTED

        denied(result)
        denied(result.record)

        assert result.record.source_authenticated is False
        assert result.record.threat_confirmed is False
        assert result.record.automatic_response_authorized is False
        assert result.record.delivery_verified is False
