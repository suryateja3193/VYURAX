"""In-memory reference backup/restore; no production encryption or key handling."""
import sqlite3
import json
import hashlib
from backend.app.core.production_database_reference import validate_reference

def _isolated(db):
    if not isinstance(db, sqlite3.Connection) or db.in_transaction:
        raise ValueError('idle reference connection required')
    if any(name not in ('main','temp') or filename for _, name, filename in db.execute('PRAGMA database_list')) or db.execute('SELECT count(*) FROM temp.sqlite_master').fetchone() != (0,):
        raise ValueError('only isolated memory databases allowed')

def reference_digest(db):
    _isolated(db)
    validate_reference(db)
    rows = [db.execute('SELECT item_id, value FROM reference_items ORDER BY item_id').fetchall(),
            db.execute('SELECT item_id, revision FROM reference_metadata ORDER BY item_id').fetchall()]
    if any(type(a) is not str or type(b) is not str for a,b in rows[0]) or any(type(a) is not str or type(b) is not int for a,b in rows[1]):
        raise ValueError('invalid reference data types')
    return hashlib.sha256(json.dumps(rows, ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()

def copy_reference(source, target, expected_digest):
    _isolated(source)
    _isolated(target)
    if source is target or target.execute("SELECT count(*) FROM sqlite_master").fetchone() != (0,) or target.execute('PRAGMA user_version').fetchone() != (0,):
        raise ValueError('fresh distinct target required')
    if reference_digest(source) != expected_digest:
        raise ValueError('source digest mismatch')
    target.execute('PRAGMA foreign_keys=ON')
    source.backup(target)
    if reference_digest(target) != expected_digest:
        raise ValueError('restored digest mismatch; discard target')
    return expected_digest
