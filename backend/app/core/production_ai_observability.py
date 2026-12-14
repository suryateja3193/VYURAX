"""Read-only audit ledger consistency and alert routing reference."""
from backend.app.core.ai_audit_records import read_analysis_record
from backend.app.models.ai_security_models import AdvisoryOutcome


def inspect_audit_records(connection, record_ids):
    if type(record_ids) is not tuple or not 1<=len(record_ids)<=64 or any(type(x) is not str for x in record_ids) or len(set(record_ids))!=len(record_ids):
        raise ValueError('Invalid bounded audit inventory')
    alerts=[]
    for identifier in record_ids:
        record=read_analysis_record(connection,identifier)
        if record is None:
            alerts.append((identifier,'MISSING_RECORD'))
        elif record.operational_execution_authorized is not False:
            raise ValueError('Unexpected authority')
        elif record.outcome is AdvisoryOutcome.REVIEW_REQUIRED:
            alerts.append((identifier,'MANUAL_REVIEW'))
        else:
            alerts.append((identifier,'WITHHOLD_'+record.outcome.value.upper()))
    return tuple(alerts)
