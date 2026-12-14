"""Isolated reference schema; never a migration for the live EventStore."""
import sqlite3

V1 = "CREATE TABLE reference_items (item_id TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL)"
V2 = "CREATE TABLE reference_metadata (item_id TEXT PRIMARY KEY NOT NULL REFERENCES reference_items(item_id), revision INTEGER NOT NULL CHECK(revision > 0))"

def _objects(db):
    return dict(db.execute("SELECT name, sql FROM main.sqlite_master WHERE sql IS NOT NULL"))

def _integrity(db):
    if db.execute("PRAGMA quick_check").fetchall() != [('ok',)]:
        raise ValueError('integrity check failed')
    if db.execute("PRAGMA foreign_key_check").fetchall():
        raise ValueError('foreign key integrity failed')

def validate_reference(db):
    if not isinstance(db, sqlite3.Connection) or db.in_transaction:
        raise ValueError('active transaction')
    if any(name not in ('main','temp') or filename for _, name, filename in db.execute('PRAGMA database_list')) or db.execute('SELECT count(*) FROM temp.sqlite_master').fetchone() != (0,):
        raise ValueError('only isolated memory database allowed')
    if db.execute('PRAGMA foreign_keys').fetchone() != (1,):
        raise ValueError('foreign keys disabled')
    if db.execute('PRAGMA user_version').fetchone() != (2,) or _objects(db) != {'reference_items': V1, 'reference_metadata': V2}:
        raise ValueError('unexpected reference schema')
    _integrity(db)

def migrate_reference(db):
    if not isinstance(db, sqlite3.Connection) or db.in_transaction:
        raise ValueError('expected idle SQLite connection')
    # This reference explicitly refuses persistent databases, including the live EventStore.
    if any(name not in ('main','temp') or filename for _, name, filename in db.execute('PRAGMA database_list')) or db.execute('SELECT count(*) FROM temp.sqlite_master').fetchone() != (0,):
        raise ValueError('only isolated in-memory reference supported')
    db.execute('PRAGMA foreign_keys=ON')
    if db.execute('PRAGMA foreign_keys').fetchone() != (1,):
        raise ValueError('foreign keys disabled')
    db.execute('BEGIN IMMEDIATE')
    try:
        version = db.execute('PRAGMA user_version').fetchone()[0]
        objects = _objects(db)
        if version == 0 and not objects:
            db.execute(V1)
            version = 1
        elif version == 1 and objects == {'reference_items': V1}:
            pass
        elif version == 2 and objects == {'reference_items': V1, 'reference_metadata': V2}:
            pass
        else:
            raise ValueError('unknown schema or version')
        if version == 1:
            db.execute(V2)
            db.execute('PRAGMA user_version=2')
        _integrity(db)
        db.commit()
    except BaseException:
        db.rollback()
        raise
    validate_reference(db)
