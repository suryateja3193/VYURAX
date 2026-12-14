"""Bounded caller-transaction audit batch reference; no operational database access."""
from backend.app.core.ai_audit_records import append_analysis_record
from backend.app.core.production_ai_observability import inspect_audit_records


def exercise_audit_batch(connection, projections, configuration, evaluated_at):
    if type(projections) is not tuple or not 1<=len(projections)<=64:
        raise ValueError('Invalid reference workload size')
    # Caller owns transaction and rollback if any item fails.
    records=tuple(append_analysis_record(connection,p,configuration,evaluated_at) for p in projections)
    ids=tuple(r.record_id for r in records)
    if len(set(ids))!=len(ids):
        raise ValueError('Duplicate reference workload identity')
    alerts=inspect_audit_records(connection,ids)
    return ids,alerts
