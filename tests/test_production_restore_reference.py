import sqlite3
import pytest
from backend.app.core.production_database_reference import migrate_reference
from backend.app.core.production_restore_reference import reference_digest, copy_reference

def source():
    c=sqlite3.connect(':memory:')
    migrate_reference(c)
    c.execute('INSERT INTO reference_items VALUES (?,?)', ('a','b'))
    c.execute('INSERT INTO reference_metadata VALUES (?,?)', ('a',1))
    c.commit()
    return c

def test_backup_and_restore_round_trip():
    with source() as c, sqlite3.connect(':memory:') as b, sqlite3.connect(':memory:') as r:
        d=reference_digest(c)
        assert copy_reference(c,b,d)==d
        assert copy_reference(b,r,d)==d
        assert r.execute('SELECT * FROM reference_metadata').fetchall()==[('a',1)]

def test_restore_rejects_wrong_digest():
    with source() as c, sqlite3.connect(':memory:') as t:
        with pytest.raises(ValueError): copy_reference(c,t,'0'*64)
        assert t.execute('SELECT count(*) FROM sqlite_master').fetchone()==(0,)

def test_same_target_refused():
    with source() as c:
        with pytest.raises(ValueError): copy_reference(c,c,reference_digest(c))

def test_nonempty_target_refused():
    with source() as c, source() as t:
        with pytest.raises(ValueError): copy_reference(c,t,reference_digest(c))

def test_active_source_refused():
    with source() as c, sqlite3.connect(':memory:') as t:
        d=reference_digest(c)
        c.execute('BEGIN')
        with pytest.raises(ValueError): copy_reference(c,t,d)
        c.rollback()

def test_active_target_refused():
    with source() as c, sqlite3.connect(':memory:') as t:
        t.execute('BEGIN')
        with pytest.raises(ValueError): copy_reference(c,t,reference_digest(c))
        t.rollback()

def test_changed_data_digest():
    with source() as c:
        d=reference_digest(c)
        c.execute('UPDATE reference_items SET value=?', ('c',))
        c.commit()
        assert reference_digest(c)!=d

def test_persistent_target_refused(tmp_path):
    with source() as c, sqlite3.connect(tmp_path/'fixture.sqlite') as t:
        with pytest.raises(ValueError): copy_reference(c,t,reference_digest(c))

def test_nonempty_target_version_refused():
    with source() as c, sqlite3.connect(':memory:') as t:
        t.execute('PRAGMA user_version=1')
        with pytest.raises(ValueError): copy_reference(c,t,reference_digest(c))

def test_unexpected_data_type_rejected():
    with source() as c:
        c.execute('UPDATE reference_items SET value=?', (b'not text',))
        c.commit()
        with pytest.raises(ValueError): reference_digest(c)
