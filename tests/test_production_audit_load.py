import sqlite3
import time
from datetime import timedelta
import pytest
from backend.app.core.production_audit_load import exercise_audit_batch
from backend.app.core.production_ai_observability import inspect_audit_records
from backend.app.core.ai_audit_records import initialize_audit_ledger
from backend.app.core.ai_telemetry import normalize_telemetry
from backend.app.core.ai_privacy import project_telemetry
from backend.app.models.ai_security_models import AnalysisTask
from test_ai_telemetry import NOW,row
from test_ai_privacy import KEY
from test_ai_prioritization import cfg


def load(n):
    return tuple(project_telemetry(normalize_telemetry(f'load-{i}',AnalysisTask.PRIORITIZATION,NOW,(row(),)),KEY) for i in range(n))


def open_ledger(path):
    c=sqlite3.connect(path); c.execute('BEGIN'); initialize_audit_ledger(c); return c

@pytest.mark.parametrize('n',[1,16,64])
def test_load_restart(tmp_path,n):
    path=tmp_path/'reference-ledger.sqlite3'; p=load(n); c=open_ledger(path)
    start=time.monotonic_ns()
    try:
        ids,alerts=exercise_audit_batch(c,p,cfg(),NOW); c.commit()
    finally: c.close()
    elapsed=time.monotonic_ns()-start
    assert elapsed>=0 and len(ids)==n and all(a[1]=='MANUAL_REVIEW' for a in alerts)
    c=open_ledger(path)
    try:
        assert inspect_audit_records(c,ids)==alerts
        assert exercise_audit_batch(c,p,cfg(),NOW)==(ids,alerts)
        assert c.execute('SELECT count(*) FROM ai_analysis_records').fetchone()==(n,)
    finally: c.close()


def test_rollback(tmp_path):
    path=tmp_path/'rollback.sqlite3'; c=open_ledger(path); c.commit(); c.execute('BEGIN')
    try:
        ids,_=exercise_audit_batch(c,load(4),cfg(),NOW); c.rollback()
    finally: c.close()
    c=open_ledger(path)
    try: assert all(a[1]=='MISSING_RECORD' for a in inspect_audit_records(c,ids))
    finally: c.close()


def test_tamper_restart(tmp_path):
    path=tmp_path/'tamper.sqlite3'; c=open_ledger(path)
    try:
        ids,_=exercise_audit_batch(c,load(2),cfg(),NOW); c.execute("UPDATE ai_analysis_records SET payload='{}'"); c.commit()
    finally: c.close()
    c=open_ledger(path)
    try:
        with pytest.raises(ValueError): inspect_audit_records(c,ids)
    finally: c.close()


def test_conflicting_replay(tmp_path):
    c=open_ledger(tmp_path/'conflict.sqlite3')
    try:
        p=load(2); exercise_audit_batch(c,p,cfg(),NOW)
        with pytest.raises(ValueError): exercise_audit_batch(c,p,cfg(),NOW+timedelta(seconds=1))
    finally: c.close()


def test_duplicate_rollback(tmp_path):
    c=open_ledger(tmp_path/'duplicate.sqlite3'); c.commit(); c.execute('BEGIN')
    try:
        p=load(1)
        with pytest.raises(ValueError): exercise_audit_batch(c,p+p,cfg(),NOW)
        c.rollback(); assert c.execute('SELECT count(*) FROM ai_analysis_records').fetchone()==(0,)
    finally: c.close()

@pytest.mark.parametrize('size',[0,65])
def test_bounds(size):
    c=open_ledger(':memory:')
    try:
        with pytest.raises(ValueError): exercise_audit_batch(c,load(size),cfg(),NOW)
    finally: c.close()


def test_closed_connection():
    c=open_ledger(':memory:'); c.close()
    with pytest.raises(sqlite3.ProgrammingError): exercise_audit_batch(c,load(1),cfg(),NOW)
