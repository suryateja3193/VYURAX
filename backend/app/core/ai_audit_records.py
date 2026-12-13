"""Dedicated SQLite reference ledger; no runtime EventStore or execution integration.

The caller owns database selection, file permissions, transaction and retention.
Hash validation detects inconsistency, not malicious rewriting or provenance.
"""
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import sqlite3
from backend.app.core.ai_policy_boundary import assess_policy_boundary, ReviewDisposition
from backend.app.core.ai_provider_lifecycle import detached_configuration, known_descriptors, MAX_CONFIG_REVISION
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, RiskLevel, MAX_EVIDENCE, digest_reference, utc

_SCHEMA = ('CREATE TABLE ai_analysis_records (record_id TEXT PRIMARY KEY NOT NULL, '
           'payload TEXT NOT NULL, payload_sha256 TEXT NOT NULL) STRICT')
_ENGINE_TASKS = {AnalysisTask.ASLFR_REVIEW, AnalysisTask.CADR_REVIEW, AnalysisTask.ACRR_REVIEW}
_MAX_PAYLOAD = 2048


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def _digest(domain, value):
    return hashlib.sha256(domain + b'\0' + value.encode('ascii')).hexdigest()


def _cursor(connection):
    if type(connection) is not sqlite3.Connection or not connection.in_transaction:
        raise ValueError('Dedicated caller-owned SQLite transaction required')
    cursor = connection.cursor()
    cursor.row_factory = None
    if any(row[1] not in ('main','temp') for row in cursor.execute('PRAGMA database_list')):
        raise ValueError('Attached database not supported')
    if cursor.execute('SELECT 1 FROM temp.sqlite_schema LIMIT 1').fetchone() is not None:
        raise ValueError('Temporary schema must be empty')
    return cursor


def _verify_schema(cursor, *, allow_empty=False):
    rows = cursor.execute("SELECT type,name,sql FROM main.sqlite_schema ORDER BY name LIMIT 3").fetchall()
    if not rows and allow_empty:
        return False
    if rows != [('table','ai_analysis_records',_SCHEMA), ('index','sqlite_autoindex_ai_analysis_records_1',None)]:
        raise ValueError('Dedicated AI audit schema mismatch')
    return True


def initialize_audit_ledger(connection):
    cursor = _cursor(connection)
    if not _verify_schema(cursor,allow_empty=True):
        cursor.execute(_SCHEMA)
    _verify_schema(cursor)


@dataclass(frozen=True, slots=True)
class AuditRecord:
    record_id: str
    payload_sha256: str
    metadata_sha256: str
    configuration_revision: int
    provider_id: str
    provider_revision: str
    provider_kind: str
    provider_enabled: bool
    task: AnalysisTask
    outcome: AdvisoryOutcome
    disposition: ReviewDisposition
    layer: int | None
    review_evidence_count: int
    evaluated_at: datetime
    risk: RiskLevel = field(default=RiskLevel.UNKNOWN, init=False)
    reference_only: bool = field(default=True, init=False)
    human_approval_verified: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    source_provenance_authenticated: bool = field(default=False, init=False)


def _decode(record_id, payload, payload_sha256):
    digest_reference(record_id); digest_reference(payload_sha256)
    if type(payload) is not str or len(payload) > _MAX_PAYLOAD or not payload.isascii():
        raise ValueError('Invalid audit payload size or encoding')
    if _digest(b'VYURAX-AI-AUDIT-PAYLOAD-v1',payload) != payload_sha256:
        raise ValueError('Audit payload mismatch')
    try:
        fields = json.loads(payload)
        keys = {'metadata_sha256','configuration_revision','provider_id','provider_revision','provider_kind','provider_enabled','task','outcome','disposition','layer','review_evidence_count','evaluated_at'}
        if type(fields) is not dict or set(fields) != keys or _canonical(fields) != payload:
            raise ValueError('Invalid audit schema')
        digest_reference(fields['metadata_sha256'])
        revision = fields['configuration_revision']
        provider = (fields['provider_id'], fields['provider_revision'], fields['provider_kind'])
        enabled = fields['provider_enabled']
        count = fields['review_evidence_count']
        layer = fields['layer']
        if type(revision) is not int or not 1 <= revision <= MAX_CONFIG_REVISION:
            raise ValueError('Invalid audit revision')
        if provider not in {(d.provider_id,d.revision,d.kind.value) for d in known_descriptors()} or type(enabled) is not bool:
            raise ValueError('Invalid audit provider')
        if type(count) is not int or not 0 <= count <= MAX_EVIDENCE:
            raise ValueError('Invalid audit count')
        task = AnalysisTask(fields['task']); outcome = AdvisoryOutcome(fields['outcome'])
        disposition = ReviewDisposition(fields['disposition'])
        if task in _ENGINE_TASKS:
            if type(layer) is not int or not 1 <= layer <= 8:
                raise ValueError('Invalid audit layer')
        elif layer is not None:
            raise ValueError('Unexpected audit layer')
        manual = disposition is ReviewDisposition.MANUAL_REVIEW
        if manual != (outcome is AdvisoryOutcome.REVIEW_REQUIRED) or manual != (count > 0):
            raise ValueError('Invalid audit review count')
        if not enabled and outcome is not AdvisoryOutcome.UNAVAILABLE:
            raise ValueError('Disabled provider cannot report review')
        stamp = datetime.fromisoformat(fields['evaluated_at']); utc(stamp)
        if stamp.isoformat() != fields['evaluated_at']:
            raise ValueError('Noncanonical audit timestamp')
        identity = _canonical([fields['metadata_sha256'],revision])
        if _digest(b'VYURAX-AI-AUDIT-ID-v1',identity) != record_id:
            raise ValueError('Audit identity mismatch')
    except (TypeError,KeyError,OverflowError) as error:
        raise ValueError('Invalid audit payload') from error
    return AuditRecord(record_id,payload_sha256,fields['metadata_sha256'],revision,*provider,enabled,
                       task,outcome,disposition,layer,count,stamp)


def read_analysis_record(connection, record_id):
    digest_reference(record_id)
    cursor = _cursor(connection); _verify_schema(cursor)
    row = cursor.execute('SELECT record_id, CASE WHEN length(payload)<=? THEN payload ELSE NULL END, '
                         'payload_sha256 FROM main.ai_analysis_records WHERE record_id=?',(_MAX_PAYLOAD,record_id)).fetchone()
    return None if row is None else _decode(*row)


def append_analysis_record(connection, projection, configuration, evaluated_at, *, layer=None):
    """Recompute policy; exact replay is idempotent, changed replay is rejected.

    No raw identifiers, text, credentials or source evidence are written. Caller
    must commit explicitly. A new evaluation time requires a new request or
    revision if it changes the existing audit payload.
    """
    cursor = _cursor(connection); _verify_schema(cursor)
    cfg = detached_configuration(configuration)
    report = assess_policy_boundary(projection,cfg,evaluated_at,layer=layer)
    fields = dict(metadata_sha256=report.metadata_sha256,configuration_revision=cfg.revision,
                  provider_id=cfg.descriptor.provider_id,provider_revision=cfg.descriptor.revision,
                  provider_kind=cfg.descriptor.kind.value,provider_enabled=cfg.enabled,
                  task=report.task.value,outcome=report.outcome.value,disposition=report.disposition.value,
                  layer=report.layer,review_evidence_count=report.review_evidence_count,evaluated_at=evaluated_at.isoformat())
    payload = _canonical(fields)
    record_id = _digest(b'VYURAX-AI-AUDIT-ID-v1',_canonical([report.metadata_sha256,cfg.revision]))
    checksum = _digest(b'VYURAX-AI-AUDIT-PAYLOAD-v1',payload)
    expected = _decode(record_id,payload,checksum)
    old = read_analysis_record(connection,record_id)
    if old is not None:
        if old != expected:
            raise ValueError('Conflicting audit replay')
        return old
    cursor.execute('INSERT INTO main.ai_analysis_records (record_id,payload,payload_sha256) VALUES (?,?,?)',
                   (record_id,payload,checksum))
    if read_analysis_record(connection,record_id) != expected:
        raise ValueError('Audit insertion mismatch')
    return expected
