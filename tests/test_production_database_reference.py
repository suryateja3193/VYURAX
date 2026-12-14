import sqlite3
import pytest
from backend.app.core.production_database_reference import V1, migrate_reference, validate_reference

def db():
    return sqlite3.connect(':memory:')

def test_fresh_migration():
    with db() as c:
        migrate_reference(c)
        validate_reference(c)
        assert c.execute('PRAGMA user_version').fetchone() == (2,)

def test_preserves_version_one_rows():
    with db() as c:
        c.execute(V1)
        c.execute('PRAGMA user_version=1')
        c.execute('INSERT INTO reference_items VALUES (?,?)', ('a','b'))
        c.commit()
        migrate_reference(c)
        assert c.execute('SELECT * FROM reference_items').fetchall() == [('a','b')]

def test_idempotent():
    with db() as c:
        migrate_reference(c)
        migrate_reference(c)
        validate_reference(c)

def test_unknown_schema_preserved():
    with db() as c:
        c.execute('CREATE TABLE unrelated (x)')
        with pytest.raises(ValueError): migrate_reference(c)
        assert c.execute('SELECT name FROM sqlite_master').fetchall() == [('unrelated',)]
        assert not c.in_transaction

def test_unknown_version():
    with db() as c:
        c.execute('PRAGMA user_version=9')
        with pytest.raises(ValueError): migrate_reference(c)
        assert c.execute('PRAGMA user_version').fetchone() == (9,)

def test_active_transaction_refused():
    with db() as c:
        c.execute('BEGIN')
        with pytest.raises(ValueError): migrate_reference(c)
        assert c.in_transaction
        c.rollback()

def test_persistent_database_refused(tmp_path):
    with sqlite3.connect(tmp_path/'fixture.sqlite') as c:
        with pytest.raises(ValueError): migrate_reference(c)
        assert c.execute('PRAGMA user_version').fetchone() == (0,)

def test_foreign_key_enforced():
    with db() as c:
        migrate_reference(c)
        with pytest.raises(sqlite3.IntegrityError):
            c.execute('INSERT INTO reference_metadata VALUES (?,?)', ('missing',1))
        c.rollback()

def test_disabled_foreign_keys_rejected():
    with db() as c:
        migrate_reference(c)
        c.execute('PRAGMA foreign_keys=OFF')
        with pytest.raises(ValueError): validate_reference(c)

def test_tampered_schema_rejected():
    with db() as c:
        migrate_reference(c)
        c.execute('CREATE TABLE extra (x)')
        with pytest.raises(ValueError): validate_reference(c)
